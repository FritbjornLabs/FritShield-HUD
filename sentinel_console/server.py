"""Strictly local-only HTTP + SSE API server and web UI host for Sentinel Console."""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import math
import mimetypes
import os
import queue
import secrets
import shlex
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse
import urllib.error
import urllib.request
from .safe_http import safe_urlopen

from . import __app_name__, __version__
from .actions import ActionRegistry
from .bridge_client import BridgeClient, HiveSnapshotClient, UpdaterSnapshotClient
from .collectors import HostTelemetryCollector, collect_network_tunnels
from .config import ConsoleConfig
from .genui_engine import (
    WIDGET_TYPES,
    OllamaGenUIEngine,
    normalize_blueprint,
    preset_blueprints,
)
from .journal_watcher import JournalWatcher
from .storage import TelemetryStore

STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_POST_BYTES = 262144
GENUI_COOLDOWN_SEC = 2.0
ACTION_COOLDOWN_SEC = 2.0
ACTIONS_RATE_LIMIT_MAX = 60
ACTIONS_RATE_LIMIT_WINDOW_SEC = 60.0
BREAKER_AUTH_THRESHOLD = 10
BREAKER_RATE_THRESHOLD = 5
BREAKER_COOLDOWN_SEC = 60.0


class EphemeralTokenRotator:
    """In-memory ephemeral session token manager with periodic rotation and short grace window."""

    def __init__(self, rotation_interval_sec: float = 1800.0, grace_sec: float = 120.0) -> None:
        self._lock = threading.Lock()
        self._rotation_interval_sec = max(60.0, float(rotation_interval_sec))
        self._grace_sec = max(10.0, float(grace_sec))
        self._current_token = secrets.token_urlsafe(32)
        self._previous_token: str | None = None
        self._previous_expires_at: float = 0.0
        self._rotated_at_mono: float = time.monotonic()
        self._rotated_at_wall: float = time.time()

    @property
    def current_token(self) -> str:
        with self._lock:
            return self._current_token

    @property
    def rotated_at(self) -> float:
        with self._lock:
            return self._rotated_at_wall

    def rotate(self) -> str:
        now_m = time.monotonic()
        now_w = time.time()
        new_tok = secrets.token_urlsafe(32)
        with self._lock:
            self._previous_token = self._current_token
            self._previous_expires_at = now_m + self._grace_sec
            self._current_token = new_tok
            self._rotated_at_mono = now_m
            self._rotated_at_wall = now_w
            return self._current_token

    def maybe_rotate(self) -> bool:
        now_m = time.monotonic()
        with self._lock:
            if now_m - self._rotated_at_mono < self._rotation_interval_sec:
                return False
        self.rotate()
        return True

    def verify(self, candidate: str) -> bool:
        if not candidate:
            return False
        now_m = time.monotonic()
        with self._lock:
            if secrets.compare_digest(candidate, self._current_token):
                return True
            if self._previous_token and now_m <= self._previous_expires_at:
                if secrets.compare_digest(candidate, self._previous_token):
                    return True
            elif self._previous_token and now_m > self._previous_expires_at:
                self._previous_token = None
        return False


class TokenSocketServer:
    """User-private Unix domain socket exposing the ephemeral in-memory token to same-UID processes."""

    def __init__(self, socket_path: Path, rotator: EphemeralTokenRotator) -> None:
        self.socket_path = Path(socket_path)
        self.rotator = rotator
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        if self.socket_path.is_symlink():
            raise RuntimeError(f"Refusing symlink token socket path: {self.socket_path}")
        if self.socket_path.exists():
            self.socket_path.unlink()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(self.socket_path))
        os.chmod(str(self.socket_path), 0o600)
        srv.listen(8)
        srv.settimeout(0.5)
        self._sock = srv
        self._thread = threading.Thread(target=self._serve_loop, daemon=True, name="token-unix-sock")
        self._thread.start()

    def _serve_loop(self) -> None:
        expected_uid = os.getuid()
        while not self._stop.is_set() and self._sock is not None:
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with conn:
                    if hasattr(socket, "SO_PEERCRED"):
                        raw_cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                        _, peer_uid, _ = struct.unpack("3i", raw_cred)
                        if peer_uid != expected_uid:
                            continue
                    payload = json.dumps(
                        {
                            "token": self.rotator.current_token,
                            "pid": os.getpid(),
                            "rotated_at": self.rotator.rotated_at,
                        },
                        separators=(",", ":"),
                    ).encode("utf-8") + b"\n"
                    conn.sendall(payload)
            except OSError:
                pass

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        try:
            if self.socket_path.exists() and not self.socket_path.is_symlink():
                self.socket_path.unlink()
        except OSError:
            pass


class SlidingWindowRateLimiter:
    """Per-fingerprint sliding-window rate limiter with brute-force circuit breaker."""

    def __init__(
        self,
        max_requests: int = ACTIONS_RATE_LIMIT_MAX,
        window_sec: float = ACTIONS_RATE_LIMIT_WINDOW_SEC,
        breaker_auth_threshold: int = BREAKER_AUTH_THRESHOLD,
        breaker_rate_threshold: int = BREAKER_RATE_THRESHOLD,
        breaker_cooldown_sec: float = BREAKER_COOLDOWN_SEC,
    ) -> None:
        self.max_requests = max(1, int(max_requests))
        self.window_sec = max(1.0, float(window_sec))
        self.breaker_auth_threshold = max(1, int(breaker_auth_threshold))
        self.breaker_rate_threshold = max(1, int(breaker_rate_threshold))
        self.breaker_cooldown_sec = max(1.0, float(breaker_cooldown_sec))
        self._lock = threading.Lock()
        self._windows: dict[str, collections.deque[float]] = {}
        self._auth_failures: dict[str, collections.deque[float]] = {}
        self._rate_strikes: dict[str, int] = {}
        self._breaker_until: dict[str, float] = {}

    def _prune_locked(self, now: float) -> None:
        if len(self._windows) > 512:
            cutoff = now - self.window_sec
            stale = [k for k, dq in self._windows.items() if not dq or dq[-1] < cutoff]
            for k in stale:
                self._windows.pop(k, None)
                self._rate_strikes.pop(k, None)
        if len(self._breaker_until) > 512:
            expired = [k for k, until in self._breaker_until.items() if now >= until]
            for k in expired:
                self._breaker_until.pop(k, None)

    def check(self, fingerprint: str) -> tuple[bool, int, bool]:
        """Return (allowed, retry_after_sec, circuit_breaker_tripped)."""
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            until = self._breaker_until.get(fingerprint, 0.0)
            if now < until:
                return False, max(1, int(math.ceil(until - now))), True

            dq = self._windows.setdefault(fingerprint, collections.deque())
            cutoff = now - self.window_sec
            while dq and dq[0] <= cutoff:
                dq.popleft()

            if len(dq) >= self.max_requests:
                strikes = self._rate_strikes.get(fingerprint, 0) + 1
                self._rate_strikes[fingerprint] = strikes
                if strikes >= self.breaker_rate_threshold:
                    self._breaker_until[fingerprint] = now + self.breaker_cooldown_sec
                    self._rate_strikes[fingerprint] = 0
                    return False, max(1, int(math.ceil(self.breaker_cooldown_sec))), True
                retry_after = max(1, int(math.ceil((dq[0] + self.window_sec) - now)))
                return False, retry_after, False

            dq.append(now)
            self._rate_strikes[fingerprint] = 0
            return True, 0, False

    def record_auth_failure(self, fingerprint: str) -> bool:
        """Track failed auth attempts; returns True if brute-force circuit breaker tripped."""
        now = time.monotonic()
        with self._lock:
            dq = self._auth_failures.setdefault(fingerprint, collections.deque())
            cutoff = now - self.window_sec
            while dq and dq[0] <= cutoff:
                dq.popleft()
            dq.append(now)
            if len(dq) >= self.breaker_auth_threshold:
                self._breaker_until[fingerprint] = now + self.breaker_cooldown_sec
                dq.clear()
                return True
            return False

    def is_circuit_open(self, fingerprint: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            until = self._breaker_until.get(fingerprint, 0.0)
            if now < until:
                return True, max(1, int(math.ceil(until - now)))
            return False, 0


def _resolve_loopback_peer_pid(peer_ip: str, peer_port: int, local_port: int) -> int | None:
    """Best-effort Linux /proc/net/tcp lookup to identify the local peer PID for a loopback socket."""
    proc_file = "/proc/net/tcp6" if ":" in peer_ip else "/proc/net/tcp"
    try:
        target_port_hex = f"{int(peer_port):04X}"
        local_port_hex = f"{int(local_port):04X}"
        inode: str | None = None
        with open(proc_file, "r", encoding="utf-8") as fh:
            next(fh, None)
            for line in fh:
                parts = line.split()
                if len(parts) < 10:
                    continue
                loc_addr, rem_addr = parts[1], parts[2]
                if loc_addr.endswith(f":{target_port_hex}") and rem_addr.endswith(f":{local_port_hex}"):
                    inode = parts[9]
                    break
        if not inode or inode == "0":
            return None
        needle = f"socket:[{inode}]"
        with os.scandir("/proc") as proc_entries:
            for entry in proc_entries:
                if not entry.name.isdigit():
                    continue
                fd_dir = f"/proc/{entry.name}/fd"
                try:
                    with os.scandir(fd_dir) as fd_entries:
                        for fd_entry in fd_entries:
                            try:
                                if os.readlink(fd_entry.path) == needle:
                                    return int(entry.name)
                            except OSError:
                                continue
                except OSError:
                    continue
    except OSError:
        return None
    return None


class SSEBroker:
    """Fan-out pub/sub broker for Server-Sent Events clients."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: set[queue.Queue[tuple[str, dict[str, Any]]]] = set()

    def subscribe(self) -> queue.Queue[tuple[str, dict[str, Any]]]:
        q: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue(maxsize=128)
        with self._lock:
            self._subscribers.add(q)
        return q

    def unsubscribe(self, q: queue.Queue[tuple[str, dict[str, Any]]]) -> None:
        with self._lock:
            self._subscribers.discard(q)

    def publish(self, event_name: str, payload: dict[str, Any]) -> None:
        with self._lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait((event_name, payload))
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait((event_name, payload))
                except Exception:
                    pass

    @property
    def client_count(self) -> int:
        with self._lock:
            return len(self._subscribers)


class ConsoleRuntime:
    """Coordinates telemetry sampling, journal watching, SQLite history, actions, and SSE publishing."""

    def __init__(self, config: ConsoleConfig, enable_journal_watcher: bool = True) -> None:
        self.config = config
        self.started_at = time.time()
        self.token_rotator = EphemeralTokenRotator(
            rotation_interval_sec=config.token_rotation_interval_sec
        )
        self._purge_legacy_token_file()
        self._token_socket: TokenSocketServer | None = (
            TokenSocketServer(config.token_socket_path, self.token_rotator)
            if config.token_socket_path
            else None
        )
        self.actions_rate_limiter = SlidingWindowRateLimiter()

        self.store = TelemetryStore(config.db_path, retention_hours=config.history_retention_hours)
        self.collector = HostTelemetryCollector(
            services=config.services,
            user_timers=config.user_timers,
            ollama_url=config.ollama_url,
            sentinel_stack_dir=config.sentinel_stack_dir,
            user_state_dir=config.state_dir,
        )
        self.bridge = BridgeClient(
            bridge_snapshot_path=config.bridge_snapshot_path,
            local_cache_path=config.local_snapshot_cache_path,
        )
        self.hive = HiveSnapshotClient(
            hive_snapshot_path=config.hive_snapshot_path,
            user_snapshot_path=config.user_hive_snapshot_path,
        )
        self.updater = UpdaterSnapshotClient(
            status_path=config.updater_status_path,
            user_status_path=config.user_updater_status_path,
        )
        self.actions = ActionRegistry(
            sentinel_stack_dir=config.sentinel_stack_dir,
            console_repo_dir=config.console_repo_dir,
            local_cache_path=config.local_snapshot_cache_path,
            custom_actions_path=config.custom_actions_path,
        )
        self.genui = OllamaGenUIEngine(
            ollama_url=config.ollama_url,
            default_model=config.ollama_default_model,
            workspaces_path=config.workspaces_path,
            timeout_sec=config.ollama_timeout_sec,
        )
        self.broker = SSEBroker()
        self.watcher = JournalWatcher(self.store, on_event=self._on_live_event)
        self._enable_journal_watcher = enable_journal_watcher

        self._stop = threading.Event()
        self._latest_lock = threading.Lock()
        self._latest_snapshot: dict[str, Any] = {}
        self._cooldown_override: dict[str, Any] | None = None
        self._sampler_thread: threading.Thread | None = None

        self._health_lock = threading.Lock()
        self._degraded: bool = False
        self._last_sample_error: str | None = None
        self._consecutive_sample_errors: int = 0

        self._genui_sem = threading.Semaphore(1)
        self._genui_cooldown_lock = threading.Lock()
        self._last_genui_ts: float = -10.0
        self._pkexec_lock = threading.Lock()
        self._action_cooldown_lock = threading.Lock()
        self._action_last_ts: dict[str, float] = {}

    @property
    def api_token(self) -> str:
        return self.token_rotator.current_token

    def get_child_env(self, base_env: dict[str, str] | None = None) -> dict[str, str]:
        """Return an environment dict exposing the ephemeral token only to spawned child UI processes."""
        env = dict(base_env if base_env is not None else os.environ)
        env["SENTINEL_CONSOLE_TOKEN"] = self.token_rotator.current_token
        return env

    def _purge_legacy_token_file(self) -> None:
        """Eliminate any static on-disk api.token file from prior versions."""
        path = self.config.token_path
        try:
            if path.is_file() and not path.is_symlink():
                path.unlink()
        except OSError:
            pass

    def _on_live_event(self, event: dict[str, Any]) -> None:
        self.broker.publish("event", event)

    def start(self) -> None:
        if self._token_socket is not None:
            try:
                self._token_socket.start()
            except OSError as exc:
                print(f"[sentinel-console] Token socket warning: {exc}", file=sys.stderr)
        if self._enable_journal_watcher:
            self.watcher.start()
        # Prime an immediate sample so the very first HTTP request is populated
        self._run_sample_safely()
        self._sampler_thread = threading.Thread(
            target=self._sampler_loop,
            daemon=True,
            name="telemetry-sampler",
        )
        self._sampler_thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._token_socket is not None:
            self._token_socket.stop()
        self.watcher.stop()
        if self._sampler_thread and self._sampler_thread.is_alive():
            self._sampler_thread.join(timeout=2.0)
        self.store.close()

    def _sample_once(self) -> dict[str, Any]:
        sample = self.collector.sample()
        pulse = self.watcher.consume_pulse()
        bridge_data = self.bridge.read()
        journal_summary = self.watcher.get_summary()

        gpu = sample.get("gpu") or {}
        metric_row = {
            "ts": sample["ts"],
            "cpu_pct": sample["cpu"]["percent"],
            "load_1m": sample["cpu"]["load_1m"],
            "mem_pct": sample["memory"]["percent"],
            "mem_used_mb": sample["memory"]["used_mb"],
            "swap_pct": sample["memory"]["swap_percent"],
            "disk_pct": sample["disk"]["percent"],
            "disk_read_kbs": sample["disk"]["read_kbs"],
            "disk_write_kbs": sample["disk"]["write_kbs"],
            "net_rx_kbs": sample["network"]["rx_kbs"],
            "net_tx_kbs": sample["network"]["tx_kbs"],
            "gpu_pct": gpu.get("utilization_pct"),
            "gpu_mem_pct": gpu.get("memory_pct"),
            "gpu_temp_c": gpu.get("temp_c"),
            "cpu_temp_c": sample["cpu"].get("temp_c"),
            "anomalies_seen": pulse["anomalies_seen"],
            "edr_events": pulse["edr_events"],
            "scans_seen": pulse["scans_seen"],
        }
        self.store.record_metric(metric_row)

        full_payload = {
            **sample,
            "pulse": pulse,
            "sentinel_summary": journal_summary,
            "bridge": bridge_data,
            "ai_cooldown": self.get_ai_cooldown_state(bridge_data=bridge_data, journal_summary=journal_summary),
            "monitoring": self.get_monitoring_state(services=sample.get("services")),
            "knowledge_loop": self.get_knowledge_loop_state(
                raw_local=sample.get("knowledge_loop_raw"),
                ollama=sample.get("ollama"),
                bridge_data=bridge_data,
                journal_summary=journal_summary,
            ),
            "event_counts_1h": self.store.event_counts_since(time.time() - 3600),
        }
        with self._latest_lock:
            self._latest_snapshot = full_payload

        self.broker.publish("telemetry", full_payload)
        return full_payload

    def _run_sample_safely(self) -> None:
        try:
            self._sample_once()
            with self._health_lock:
                self._degraded = False
                self._last_sample_error = None
                self._consecutive_sample_errors = 0
        except Exception as exc:
            err_msg = f"{type(exc).__name__}: {exc}"
            print(f"[sentinel-console] Telemetry sampler error: {err_msg}", file=sys.stderr, flush=True)
            with self._health_lock:
                self._degraded = True
                self._last_sample_error = err_msg[:300]
                self._consecutive_sample_errors += 1

    def get_health_status(self) -> dict[str, Any]:
        with self._health_lock:
            return {
                "degraded": self._degraded,
                "last_sample_error": self._last_sample_error,
                "consecutive_sample_errors": self._consecutive_sample_errors,
            }

    def _sampler_loop(self) -> None:
        while not self._stop.is_set():
            t0 = time.monotonic()
            self.token_rotator.maybe_rotate()
            self._run_sample_safely()
            elapsed = time.monotonic() - t0
            wait_s = max(0.2, self.config.sample_interval_sec - elapsed)
            self._stop.wait(wait_s)

    def current_snapshot(self) -> dict[str, Any]:
        with self._latest_lock:
            return dict(self._latest_snapshot)

    def valid_action_ids(self) -> set[str]:
        return {a.id for a in self.actions.list_actions()}

    def record_genui_event(self, prompt: str, model: str, title: str, widget_count: int, elapsed_ms: int) -> None:
        ev = self.store.add_event(
            ts=time.time(),
            source="ollama",
            severity="ok",
            category="ollama_engine",
            title=f"GenUI Composed: {title}",
            message=f"Model `{model}` synthesized {widget_count} live widgets in {elapsed_ms}ms for prompt: \"{prompt[:120]}\"",
            details={"model": model, "widget_count": widget_count, "elapsed_ms": elapsed_ms},
            dedup_key=None,
        )
        if ev:
            self.broker.publish("event", ev)

    def get_knowledge_loop_state(
        self,
        raw_local: dict[str, Any] | None = None,
        ollama: dict[str, Any] | None = None,
        bridge_data: dict[str, Any] | None = None,
        journal_summary: dict[str, Any] | None = None,
        hive_data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        snap = self.current_snapshot() if (raw_local is None or ollama is None) else {}
        local = raw_local if isinstance(raw_local, dict) else (snap.get("knowledge_loop_raw") or {})
        ol = ollama if isinstance(ollama, dict) else (snap.get("ollama") or {})
        b = bridge_data if isinstance(bridge_data, dict) else self.bridge.read()
        js = journal_summary if isinstance(journal_summary, dict) else self.watcher.get_summary()
        if isinstance(hive_data, dict):
            h = hive_data
        elif getattr(self, "hive", None) is not None:
            h = self.hive.read()
        else:
            h = {}

        installed_names = [str(m.get("name", "")) for m in (ol.get("installed_models") or [])]
        gemma_profiles = [n for n in installed_names if n.startswith(("gemma4-fast", "gemma4-smart"))]

        b_gaps = b.get("knowledge_gaps") if isinstance(b.get("knowledge_gaps"), dict) else None
        opt_art = local.get("optional_artifacts") if isinstance(local.get("optional_artifacts"), dict) else {}

        user_unres = int(local.get("user_unresolved_gaps", 0))
        daemon_unres = int(b_gaps.get("daemon_unresolved_gaps", 0)) if b_gaps is not None else None
        daemon_esc = bool(b_gaps.get("daemon_escalation_active", False)) if b_gaps is not None else False
        journal_esc = bool(js.get("last_gap_escalation_ts"))
        escalation_ready = daemon_esc or journal_esc

        if escalation_ready:
            status = "ESCALATION_READY"
        elif user_unres > 0 or (daemon_unres is not None and daemon_unres > 0):
            status = "GAPS_QUEUED"
        elif local.get("kb_available"):
            status = "NOMINAL"
        else:
            status = "NOT_DETECTED"

        hive_connected = bool(h.get("connected", False))
        raw_fleet_gaps = h.get("fleet_knowledge_gaps") if hive_connected else []
        hive_fleet_gaps = [g for g in raw_fleet_gaps if isinstance(g, dict)] if isinstance(raw_fleet_gaps, list) else []
        fleet_model_quality = h.get("model_quality_summary") if (hive_connected and isinstance(h.get("model_quality_summary"), dict)) else None

        raw_merged: list[dict[str, Any]] = []
        if b_gaps and isinstance(b_gaps.get("recent_gaps"), list):
            raw_merged.extend(item for item in b_gaps["recent_gaps"] if isinstance(item, dict))
        if isinstance(local.get("recent_user_gaps"), list):
            raw_merged.extend(item for item in local["recent_user_gaps"] if isinstance(item, dict))
        if hive_fleet_gaps:
            raw_merged.extend(hive_fleet_gaps)

        recent_topics: list[dict[str, Any]] = []
        seen_gap_keys: set[tuple[str, str, str, str]] = set()
        for item in raw_merged:
            ts_utc = str(item.get("timestamp_utc") or "")[:40]
            ts_norm = ""
            if ts_utc:
                try:
                    dt = datetime.fromisoformat(ts_utc.replace("Z", "+00:00"))
                    if dt.tzinfo is not None:
                        dt = dt.astimezone(timezone.utc)
                    ts_norm = dt.strftime("%Y-%m-%dT%H:%M:%S")
                except ValueError:
                    ts_norm = ts_utc[:19]
            src_node = item.get("source_node")
            src_node_str = src_node.strip()[:64] if isinstance(src_node, str) and src_node.strip() else ""
            anomaly_code = str(item.get("anomaly_code") or "")[:80]
            topic = str(item.get("topic") or "unknown")[:120]
            dedup_key = (ts_norm, src_node_str, anomaly_code, topic)
            if dedup_key in seen_gap_keys:
                continue
            seen_gap_keys.add(dedup_key)

            entry: dict[str, Any] = {
                "topic": topic,
                "anomaly_code": anomaly_code,
                "source": str(item.get("source") or "unknown")[:60],
                "timestamp_utc": ts_utc,
            }
            if src_node_str:
                entry["source_node"] = src_node_str
            active_model = item.get("active_model")
            if isinstance(active_model, str):
                stripped_model = active_model.strip()
                if stripped_model:
                    entry["active_model"] = stripped_model[:80]
                elif active_model == "":
                    entry["active_model"] = ""
            raw_skills = item.get("skill_refs")
            if isinstance(raw_skills, list):
                entry["skill_refs"] = [s[:64] for s in raw_skills if isinstance(s, str) and s.strip()][:16]
            hw_tier = item.get("hardware_tier")
            if isinstance(hw_tier, int) and not isinstance(hw_tier, bool):
                entry["hardware_tier"] = hw_tier
            recent_topics.append(entry)

        return {
            "status": status,
            "required": {
                "kb_available": bool(local.get("kb_available", False)),
                "kb_version": local.get("kb_version"),
                "skill_count": int(local.get("skill_count", 0)),
                "drill_count": int(local.get("drill_count", 0)),
                "user_unresolved_gaps": user_unres,
                "user_resolved_gaps": int(local.get("user_resolved_gaps", 0)),
                "session_gaps_logged": int(js.get("session_knowledge_gaps", 0)),
                "gemma_profiles": gemma_profiles,
                "last_drill": local.get("last_drill"),
                "escalation_triggered": escalation_ready,
            },
            "optional": {
                "bridge_connected": bool(b.get("connected", False) and b_gaps is not None),
                "daemon_unresolved_gaps": daemon_unres,
                "daemon_resolved_gaps": int(b_gaps.get("daemon_resolved_gaps", 0)) if b_gaps is not None else None,
                "daemon_escalation_active": daemon_esc if b_gaps is not None else None,
                "daemon_escalation_ts": b_gaps.get("daemon_escalation_ts") if b_gaps is not None else None,
                "daemon_escalation_skills": b_gaps.get("daemon_escalation_skills", []) if b_gaps is not None else [],
                "escalate_threshold": b_gaps.get("escalate_threshold") if b_gaps is not None else None,
                "escalate_target": b_gaps.get("escalate_target") if b_gaps is not None else None,
                "last_gap_escalation_ts": js.get("last_gap_escalation_ts"),
                "last_gap_escalation_message": js.get("last_gap_escalation_message") or "",
                "agent_handoff_ready": bool(opt_art.get("agent_handoff_ready", False)),
                "agent_handoff_ts": opt_art.get("agent_handoff_ts"),
                "cloud_proposal_ready": bool(opt_art.get("cloud_proposal_ready", False)),
                "cloud_proposal_valid_count": int(opt_art.get("cloud_proposal_valid_count", 0)),
                "cloud_proposal_rejected_count": int(opt_art.get("cloud_proposal_rejected_count", 0)),
                "cloud_proposal_ts": opt_art.get("cloud_proposal_ts"),
                "cloud_proposal_error": str(opt_art.get("cloud_proposal_error") or ""),
                "fleet_gaps_count": len(hive_fleet_gaps) if hive_connected else None,
                "fleet_model_quality": fleet_model_quality,
                "recent_gaps": recent_topics[-12:],
            },
        }

    def get_ai_cooldown_state(
        self,
        bridge_data: dict[str, Any] | None = None,
        journal_summary: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        helper_path = str(self.config.console_repo_dir / "bridge" / "sentinel_cooldown_ctl.py")
        b = bridge_data if bridge_data is not None else self.bridge.read()
        js = journal_summary if journal_summary is not None else self.watcher.get_summary()

        candidates: list[tuple[float, dict[str, Any]]] = []
        if self._cooldown_override is not None:
            candidates.append((float(self._cooldown_override.get("updated_at") or 0), dict(self._cooldown_override)))

        b_status = b.get("status") if isinstance(b, dict) else None
        if isinstance(b_status, dict) and "ai_advisor_cooldown_enabled" in b_status:
            b_ts = float(b.get("collected_at") or 0)
            b_en = bool(b_status.get("ai_advisor_cooldown_enabled"))
            b_sec = int(b_status.get("ai_advisor_cooldown_seconds") or 0)
            candidates.append(
                (
                    b_ts,
                    {
                        "known": True,
                        "enabled": b_en,
                        "seconds": b_sec,
                        "source": "bridge",
                        "updated_at": b_ts or None,
                    },
                )
            )

        if isinstance(js, dict) and js.get("ai_cooldown_enabled") is not None:
            j_ts = float(js.get("ai_cooldown_ts") or 0)
            candidates.append(
                (
                    j_ts,
                    {
                        "known": True,
                        "enabled": bool(js.get("ai_cooldown_enabled")),
                        "seconds": int(js.get("ai_cooldown_seconds") or 0),
                        "source": "journal",
                        "updated_at": j_ts or None,
                    },
                )
            )

        if candidates:
            candidates.sort(key=lambda pair: pair[0], reverse=True)
            chosen = candidates[0][1]
            chosen["helper_path"] = helper_path
            return chosen

        return {
            "known": False,
            "enabled": None,
            "seconds": None,
            "source": "unknown",
            "updated_at": None,
            "helper_path": helper_path,
        }

    def apply_ai_cooldown(
        self,
        enabled: bool,
        seconds: int | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        if not isinstance(enabled, bool):
            raise ValueError("'enabled' must be a boolean.")
        if seconds is not None:
            if not isinstance(seconds, int) or isinstance(seconds, bool):
                raise ValueError("'seconds' must be an integer.")
            if seconds < 0 or seconds > 7 * 86400:
                raise ValueError("'seconds' must be between 0 and 604800 (7 days).")

        helper_path = self.config.console_repo_dir / "bridge" / "sentinel_cooldown_ctl.py"
        if not helper_path.is_file():
            raise RuntimeError(f"Cooldown helper script not found: {helper_path}")

        argv = [
            "/usr/bin/pkexec",
            "/usr/bin/python3",
            str(helper_path),
            "--enabled",
            "true" if enabled else "false",
        ]
        if seconds is not None:
            argv.extend(["--seconds", str(seconds)])
        argv.extend(
            [
                "--refresh-cache",
                str(self.config.local_snapshot_cache_path),
                "--chown-uid",
                str(os.getuid()),
                "--chown-gid",
                str(os.getgid()),
            ]
        )

        cmd_str = shlex.join(argv)
        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "cooldown_enabled": enabled,
                "cooldown_seconds": seconds,
                "command": cmd_str,
                "argv": argv,
            }

        env = ActionRegistry.build_terminal_env()
        proc = subprocess.run(
            argv,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )

        stdout_str = (proc.stdout or "").strip()
        stderr_str = (proc.stderr or "").strip()
        if proc.returncode in (126, 127) or "dismissed" in stderr_str.lower() or "not authorized" in stderr_str.lower():
            return {
                "ok": False,
                "cancelled": True,
                "error": "Authentication cancelled or dismissed.",
            }

        parsed: dict[str, Any] = {}
        if stdout_str:
            for line in reversed(stdout_str.splitlines()):
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        parsed = obj
                        break
                except Exception:
                    continue

        if proc.returncode != 0 or not parsed.get("ok"):
            err_msg = parsed.get("error") or stderr_str or stdout_str or f"Helper exited with code {proc.returncode}"
            return {"ok": False, "error": err_msg}

        eff_enabled = bool(parsed.get("effective_cooldown_enabled", enabled))
        eff_seconds = int(parsed.get("effective_cooldown_seconds", seconds or 0))
        now = time.time()
        self._cooldown_override = {
            "known": True,
            "enabled": eff_enabled,
            "seconds": eff_seconds,
            "source": "console-update",
            "updated_at": now,
        }

        state_label = f"ENABLED ({eff_seconds}s)" if eff_enabled else "DISABLED"
        ev = self.store.add_event(
            ts=now,
            source="actions",
            severity="ok",
            category="ai_advisor",
            title=f"AI Advisor Cooldown: {state_label}",
            message=f"Updated /etc/sentinel-healer/sentinel_config.json (cooldown_enabled={enabled}, cooldown_seconds_per_anomaly={parsed.get('cooldown_seconds')}) and restarted sentinel-healer.service.",
            details={"cooldown_enabled": eff_enabled, "cooldown_seconds": eff_seconds},
            dedup_key=None,
        )
        if ev:
            self.broker.publish("event", ev)

        try:
            self._sample_once()
        except Exception:
            pass

        return {
            **parsed,
            "command": cmd_str,
            "ai_cooldown": self.get_ai_cooldown_state(),
        }

    def _read_pause_state(self) -> dict[str, Any]:
        path = self.config.pause_state_path
        if not path.is_file():
            return {}
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except Exception:
            return {}

    def _write_pause_state(self, payload: dict[str, Any]) -> None:
        self.config.state_dir.mkdir(parents=True, exist_ok=True)
        path = self.config.pause_state_path
        tmp = path.with_suffix(".json.tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
            fh.write("\n")
        os.replace(tmp, path)

    def discover_hive_host(self, port: int = 8790, candidate: str = "") -> dict[str, Any]:
        """Auto-discovers a reachable Fritnet Host Hive on LAN, mDNS, or Tailscale."""
        port = max(1024, min(65535, int(port)))
        probes: list[str] = []
        if candidate.strip():
            probes.append(candidate.strip())
        try:
            out = subprocess.check_output(["tailscale", "status", "--json"], text=True, timeout=2, stderr=subprocess.DEVNULL)
            ts = json.loads(out)
            for peer in (ts.get("Peer") or {}).values():
                for ip in peer.get("TailscaleIPs", []):
                    if ":" not in str(ip) and str(ip) not in probes:
                        probes.append(str(ip))
        except Exception:
            pass

        def _probe(host: str, timeout: float = 0.45) -> dict[str, Any] | None:
            url = f"http://{host}:{port}/hive/v1/discover"
            try:
                req = urllib.request.Request(url, method="GET")
                with safe_urlopen(req, timeout=timeout) as resp:
                    if resp.status == 200:
                        data = json.loads(resp.read(8192).decode("utf-8"))
                        if isinstance(data, dict) and data.get("service") == "fritnet-host-hive":
                            return {
                                "url": f"http://{host}:{port}",
                                "host": host,
                                "port": port,
                                "hostname": data.get("hostname", host),
                                "schema_version": data.get("schema_version"),
                            }
            except Exception:
                return None
            return None

        for h in probes:
            found = _probe(h, timeout=0.8)
            if found:
                return {"ok": True, "found": True, "host": found}

        subnet_ips: list[str] = []
        try:
            out = subprocess.check_output(["ip", "-j", "addr", "show"], text=True, timeout=2, stderr=subprocess.DEVNULL)
            for iface in json.loads(out):
                if iface.get("ifname") == "lo":
                    continue
                for addr in iface.get("addr_info", []):
                    if addr.get("family") != "inet":
                        continue
                    net = ipaddress.ip_network(f"{addr.get('local')}/{addr.get('prefixlen')}", strict=False)
                    if net.is_private and net.prefixlen >= 24:
                        for ip in net.hosts():
                            s = str(ip)
                            if s not in probes:
                                subnet_ips.append(s)
        except Exception:
            pass

        if subnet_ips:
            with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
                futs = [pool.submit(_probe, ip, 0.35) for ip in subnet_ips[:254]]
                for fut in concurrent.futures.as_completed(futs):
                    res = fut.result()
                    if res:
                        return {"ok": True, "found": True, "host": res}

        return {"ok": True, "found": False, "host": None}

    def pair_hive_workstation(
        self,
        pair_code: str,
        host_url: str = "",
        node_id: str = "",
        port: int = 8790,
    ) -> dict[str, Any]:
        """Redeems a single-use pairing code with the Host Hive and saves the 0600 token locally."""
        code = str(pair_code or "").strip().upper()
        if not code:
            raise ValueError("Pairing key is required.")
        nid = "".join(ch for ch in (node_id or socket.gethostname()).strip() if ch.isalnum() or ch in ("-", "_", "."))
        nid = nid.strip(".")[:64]
        if not nid:
            raise ValueError("Invalid node_id.")

        target_url = host_url.strip()
        if target_url and not target_url.startswith(("http://", "https://")):
            target_url = f"http://{target_url}:{int(port)}"
        if not target_url:
            disc = self.discover_hive_host(port=port)
            if not disc.get("found") or not disc.get("host"):
                raise ValueError("Could not auto-discover Fritnet Host on LAN/Tailscale.")
            target_url = str(disc["host"]["url"])

        parsed = urlparse(target_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("Invalid Host URL.")

        token_path = Path.home() / ".config" / "fritshield-net" / "node.token"
        if token_path.is_symlink():
            raise ValueError(f"Refusing symlink token path: {token_path}")

        req = urllib.request.Request(
            f"{target_url.rstrip('/')}/hive/v1/pair",
            data=json.dumps({"pair_code": code, "node_id": nid}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with safe_urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read(16384).decode("utf-8"))
        except urllib.error.HTTPError as exc:
            err_body = exc.read(4096).decode("utf-8", errors="replace")
            try:
                err_json = json.loads(err_body)
                msg = err_json.get("error", err_body)
            except Exception:
                msg = err_body or str(exc)
            raise ValueError(f"Host rejected pairing ({exc.code}): {msg}") from exc

        token = data.get("token")
        if not data.get("ok") or not isinstance(token, str) or len(token) < 32:
            raise ValueError(str(data.get("error", "Invalid pairing response from Host.")))

        token_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(token_path), flags, 0o600)
        try:
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(token.strip() + "\n")
                fh.flush()
        except Exception:
            raise

        return {
            "ok": True,
            "node_id": nid,
            "host_url": target_url.rstrip("/"),
            "token_path": str(token_path),
            "message": f"Paired '{nid}' with {target_url.rstrip('/')}",
        }

    def get_monitoring_state(self, services: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        helper_path = str(self.config.console_repo_dir / "bridge" / "sentinel_pause_ctl.py")
        if services is None:
            with self._latest_lock:
                services = list(self._latest_snapshot.get("services") or [])

        svc_map: dict[str, dict[str, Any]] = {
            str(s.get("name")): s for s in services if isinstance(s, dict) and s.get("name")
        }

        unit_specs = (
            ("healer", "sentinel-healer.service", "system"),
            ("client_ai", "fritnet-client-ai.service", "system"),
            ("updater", "fritshield-updater.service", "system"),
            ("website", "website-sentinel.timer", "user"),
            ("ollama", "ollama.service", "system"),
            ("clamav", "clamav-daemon.service", "system"),
        )
        units_info: dict[str, dict[str, Any]] = {}
        stopped_units: list[str] = []
        for key, unit_name, scope in unit_specs:
            item = svc_map.get(unit_name) or {}
            load_state = str(item.get("load_state") or "unknown")
            active_state = str(item.get("active_state") or "unknown")
            sub_state = str(item.get("sub_state") or "unknown")
            has_unit_file = any(
                (not p.is_symlink() or os.readlink(p) != "/dev/null") and p.is_file()
                for p in (
                    Path(f"/usr/lib/systemd/system/{unit_name}"),
                    Path(f"/lib/systemd/system/{unit_name}"),
                    Path(f"/etc/systemd/system/{unit_name}"),
                    Path.home() / ".config" / "systemd" / "user" / unit_name,
                )
            )
            if load_state == "not-found":
                installed = False
            elif load_state == "masked":
                installed = unit_name in (
                    "sentinel-healer.service",
                    "fritnet-client-ai.service",
                    "fritshield-updater.service",
                ) and has_unit_file
                if installed:
                    active_state = "masked"
            elif load_state == "unknown":
                installed = has_unit_file
            else:
                installed = True
            is_active = active_state in ("active", "activating")
            if installed and active_state in ("inactive", "failed", "dead", "deactivating", "masked"):
                stopped_units.append(unit_name)
            units_info[key] = {
                "unit": unit_name,
                "scope": scope,
                "active": is_active,
                "active_state": active_state,
                "sub_state": sub_state,
                "installed": installed,
            }

        saved = self._read_pause_state()
        saved_paused = bool(saved.get("paused"))
        saved_units = [str(u) for u in (saved.get("paused_units") or []) if isinstance(u, str)]

        # Filter saved_units down to those still stopped if systemd telemetry is populated
        if saved_paused and saved_units and svc_map:
            still_stopped = [
                u for u in saved_units
                if (svc_map.get(u) or {}).get("active_state") not in ("active", "activating")
            ]
            if not still_stopped:
                saved_paused = False
                saved_units = []

        core_units = ("sentinel-healer.service", "fritnet-client-ai.service", "website-sentinel.timer", "ollama.service")
        core_known = [u for u in core_units if u in svc_map and (svc_map[u].get("load_state") != "not-found")]
        core_stopped = [u for u in core_known if u in stopped_units]

        if saved_paused:
            paused = True
            status = "paused"
        elif core_known and (
            "sentinel-healer.service" in core_stopped and "website-sentinel.timer" in core_stopped
        ):
            paused = True
            status = "paused"
        elif core_stopped:
            paused = False
            status = "partial"
        else:
            paused = False
            status = "active"

        return {
            "paused": paused,
            "status": status,
            "paused_at": saved.get("paused_at") if paused else None,
            "resumed_at": saved.get("resumed_at"),
            "paused_units": saved_units if saved_paused else core_stopped,
            "stopped_units": stopped_units,
            "units": units_info,
            "helper_path": helper_path,
        }

    def apply_monitoring_mode(
        self,
        action: str,
        healer: bool | None = None,
        website: bool | None = None,
        ollama: bool | None = None,
        clamav: bool | None = None,
        client_ai: bool | None = None,
        updater: bool | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        if action not in ("pause", "resume"):
            raise ValueError("Field 'action' must be 'pause' or 'resume'.")

        for name, val in (
            ("healer", healer),
            ("website", website),
            ("ollama", ollama),
            ("clamav", clamav),
            ("client_ai", client_ai),
            ("updater", updater),
        ):
            if val is not None and not isinstance(val, bool):
                raise ValueError(f"Field '{name}' must be a boolean.")

        if action == "pause":
            use_healer = True if healer is None else healer
            use_website = True if website is None else website
            use_ollama = True if ollama is None else ollama
            use_clamav = False if clamav is None else clamav
            use_client_ai = False if client_ai is None else client_ai
            use_updater = False if updater is None else updater
        else:
            if (
                healer is None
                and website is None
                and ollama is None
                and clamav is None
                and client_ai is None
                and updater is None
            ):
                state_now = self.get_monitoring_state()
                target_set = set(state_now.get("paused_units") or []) | set(state_now.get("stopped_units") or [])
                if not target_set:
                    target_set = {"sentinel-healer.service", "website-sentinel.timer", "ollama.service"}
                use_healer = "sentinel-healer.service" in target_set
                use_website = "website-sentinel.timer" in target_set
                use_ollama = "ollama.service" in target_set
                use_clamav = "clamav-daemon.service" in target_set
                use_client_ai = "fritnet-client-ai.service" in target_set
                use_updater = "fritshield-updater.service" in target_set
            else:
                use_healer = bool(healer)
                use_website = bool(website)
                use_ollama = bool(ollama)
                use_clamav = bool(clamav)
                use_client_ai = bool(client_ai)
                use_updater = bool(updater)

        system_units: list[str] = []
        if use_healer:
            system_units.append("sentinel-healer.service")
        if use_client_ai:
            system_units.append("fritnet-client-ai.service")
        if use_updater:
            system_units.append("fritshield-updater.service")
        if use_ollama:
            system_units.append("ollama.service")
        if use_clamav:
            system_units.append("clamav-daemon.service")

        user_units: list[str] = []
        if use_website:
            user_units.append("website-sentinel.timer")

        if not system_units and not user_units:
            raise ValueError("Select at least one service to pause or resume.")

        helper_path = self.config.console_repo_dir / "bridge" / "sentinel_pause_ctl.py"
        if system_units and not helper_path.is_file():
            raise RuntimeError(f"Monitoring control helper script not found: {helper_path}")

        pkexec_argv: list[str] = []
        cmd_parts: list[str] = []
        if system_units:
            pkexec_argv = [
                "/usr/bin/pkexec",
                "/usr/bin/python3",
                str(helper_path),
                "--action",
                action,
                "--units",
                ",".join(system_units),
            ]
            cmd_parts.append(shlex.join(pkexec_argv))

        user_argv: list[str] = []
        if user_units:
            if action == "pause":
                user_argv = [
                    "/usr/bin/systemctl",
                    "--user",
                    "stop",
                    "website-sentinel.timer",
                    "website-sentinel.service",
                ]
            else:
                user_argv = ["/usr/bin/systemctl", "--user", "start", "website-sentinel.timer"]
            cmd_parts.append(shlex.join(user_argv))

        cmd_str = " && ".join(cmd_parts)
        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "action": action,
                "system_units": system_units,
                "user_units": user_units,
                "command": cmd_str,
                "argv": pkexec_argv or user_argv,
            }

        system_parsed: dict[str, Any] = {}
        if pkexec_argv:
            env = ActionRegistry.build_terminal_env()
            proc = subprocess.run(
                pkexec_argv,
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            stdout_str = (proc.stdout or "").strip()
            stderr_str = (proc.stderr or "").strip()
            if proc.returncode in (126, 127) or "dismissed" in stderr_str.lower() or "not authorized" in stderr_str.lower():
                return {
                    "ok": False,
                    "cancelled": True,
                    "error": "Authentication cancelled or dismissed.",
                }
            if stdout_str:
                for line in reversed(stdout_str.splitlines()):
                    try:
                        obj = json.loads(line)
                        if isinstance(obj, dict):
                            system_parsed = obj
                            break
                    except Exception:
                        continue
            if proc.returncode != 0 or not system_parsed.get("ok"):
                err_msg = (
                    system_parsed.get("error")
                    or ("; ".join(system_parsed.get("errors") or []))
                    or stderr_str
                    or stdout_str
                    or f"Helper exited with code {proc.returncode}"
                )
                return {"ok": False, "error": err_msg, "system": system_parsed}

        user_result: dict[str, Any] = {"ok": True, "skipped": True}
        if user_argv:
            chk = subprocess.run(
                ["/usr/bin/systemctl", "--user", "show", "website-sentinel.timer", "--property=LoadState", "--value"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if (chk.stdout or "").strip() not in ("", "not-found"):
                uproc = subprocess.run(
                    user_argv,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                if uproc.returncode != 0:
                    udetail = (uproc.stderr or uproc.stdout or f"exit {uproc.returncode}").strip()
                    user_result = {"ok": False, "error": udetail}
                    return {"ok": False, "error": f"website-sentinel.timer: {udetail}", "system": system_parsed, "user": user_result}
                user_result = {"ok": True, "skipped": False}
            user_result = {"ok": True, "units": user_units}

        now = time.time()
        all_targeted = [*system_units, *user_units]
        prev = self._read_pause_state()
        prev_units = set(str(u) for u in (prev.get("paused_units") or []) if isinstance(u, str))

        if action == "pause":
            merged_units = sorted(prev_units | set(all_targeted))
            self._write_pause_state(
                {
                    "paused": True,
                    "paused_at": prev.get("paused_at") or now,
                    "resumed_at": prev.get("resumed_at"),
                    "paused_units": merged_units,
                }
            )
            ev_title = "Sentinel Monitoring PAUSED (Game Mode)"
            ev_sev = "warn"
            ev_msg = f"Paused services for gaming/performance: {', '.join(all_targeted)}."
        else:
            remaining = sorted(prev_units - set(all_targeted))
            self._write_pause_state(
                {
                    "paused": bool(remaining),
                    "paused_at": prev.get("paused_at") if remaining else None,
                    "resumed_at": now,
                    "paused_units": remaining,
                }
            )
            ev_title = "Sentinel Monitoring RESUMED"
            ev_sev = "ok"
            ev_msg = f"Resumed services: {', '.join(all_targeted)}."

        ev = self.store.add_event(
            ts=now,
            source="actions",
            severity=ev_sev,
            category="monitoring",
            title=ev_title,
            message=ev_msg,
            details={"action": action, "system_units": system_units, "user_units": user_units},
            dedup_key=None,
        )
        if ev:
            self.broker.publish("event", ev)

        try:
            self._sample_once()
        except Exception:
            pass

        return {
            "ok": True,
            "action": action,
            "system_units": system_units,
            "user_units": user_units,
            "command": cmd_str,
            "system": system_parsed,
            "user": user_result,
            "monitoring": self.get_monitoring_state(),
        }

    def record_action_event(self, action_label: str, action_id: str, command: str, terminal: str) -> dict[str, Any] | None:
        ev = self.store.add_event(
            ts=time.time(),
            source="actions",
            severity="info",
            category="operator",
            title=f"Launched: {action_label}",
            message=f"Opened {terminal} running `{command}`",
            details={"action_id": action_id, "terminal": terminal, "command": command},
            dedup_key=None,
        )
        if ev:
            self.broker.publish("event", ev)
        return ev


def build_openapi_spec(host: str, port: int) -> dict[str, Any]:
    return {
        "openapi": "3.0.3",
        "info": {
            "title": "Sentinel Console Local API",
            "version": __version__,
            "description": (
                "Strictly local-only telemetry, timeline history, running event stream, and "
                "terminal command launcher API for Sentinel Stack hosts."
            ),
        },
        "servers": [{"url": f"http://{host}:{port}"}],
        "paths": {
            "/api/v1/health": {"get": {"summary": "API health, uptime, bind address, and SSE client count"}},
            "/api/v1/telemetry/current": {"get": {"summary": "Current host, GPU, service, Ollama, and Sentinel snapshot"}},
            "/api/v1/telemetry/history": {
                "get": {
                    "summary": "Time-series metric history from local SQLite store",
                    "parameters": [
                        {"name": "window", "in": "query", "schema": {"type": "integer", "default": 300}},
                        {"name": "max_points", "in": "query", "schema": {"type": "integer", "default": 360}},
                    ],
                }
            },
            "/api/v1/events": {
                "get": {
                    "summary": "Running-style report feed from sentinel-healer, website-sentinel, ollama, and operator launches with technician triage filters",
                    "parameters": [
                        {"name": "limit", "in": "query", "schema": {"type": "integer", "default": 150}},
                        {
                            "name": "source",
                            "in": "query",
                            "schema": {
                                "type": "string",
                                "default": "all",
                                "enum": [
                                    "all",
                                    "sentinel-healer",
                                    "website-sentinel",
                                    "fritnet-hive",
                                    "ollama",
                                    "actions",
                                    "agent-escalations",
                                    "gemini",
                                    "gemma",
                                    "ai-advisor",
                                    "knowledge-gap",
                                ],
                            },
                        },
                        {
                            "name": "category",
                            "in": "query",
                            "schema": {
                                "type": "string",
                                "default": "all",
                                "enum": [
                                    "all",
                                    "hive",
                                    "escalation",
                                    "ai_advisor",
                                    "knowledge_gap",
                                    "ollama_engine",
                                    "edr",
                                    "anomaly",
                                    "remediation",
                                    "website",
                                    "usb",
                                    "network",
                                    "malware",
                                    "vault_ledger",
                                    "scan",
                                    "alerting",
                                    "lifecycle",
                                    "operator",
                                    "issues",
                                ],
                            },
                        },
                        {
                            "name": "severity",
                            "in": "query",
                            "schema": {
                                "type": "string",
                                "default": "all",
                                "enum": ["all", "alert", "warn_alert", "warn", "info", "ok", "non_ok"],
                            },
                        },
                        {"name": "since_sec", "in": "query", "schema": {"type": "integer"}},
                        {"name": "q", "in": "query", "schema": {"type": "string"}},
                    ],
                }
            },
            "/api/v1/stream": {"get": {"summary": "Server-Sent Events (SSE) real-time telemetry and event stream"}},
            "/api/v1/bridge": {"get": {"summary": "Optional read-only Sentinel Stack deep bridge snapshot"}},
            "/api/v1/hive/status": {"get": {"summary": "Read-only Fritnet Host Hive posture, correlation alerts, and website-sentinel feed"}},
            "/api/v1/updater/status": {"get": {"summary": "Read-only FritShield Suite Auto-Update Daemon status & commit SHAs"}},
            "/api/v1/hive/discover": {"post": {"summary": "Auto-discover a reachable Fritnet Host Hive on LAN/Tailscale (requires X-Console-Token)"}},
            "/api/v1/hive/pair": {"post": {"summary": "Redeem a single-use Host pairing key and save 0600 node token locally (requires X-Console-Token)"}},
            "/api/v1/knowledge-loop": {
                "get": {
                    "summary": "Required and optional Self-Improving AI & Knowledge-Gap escalation metrics (Knowledgebank, drills, ledgers, escalation readiness)"
                }
            },
            "/api/v1/ai-advisor/cooldown": {
                "get": {"summary": "Current detected AI Advisor cooldown state (enabled & duration)"},
                "post": {
                    "summary": "Toggle AI Advisor cooldown ON/OFF and set duration in seconds via pkexec (requires X-Console-Token)"
                },
            },
            "/api/v1/monitoring/state": {
                "get": {"summary": "Current Sentinel monitoring & local AI pause/resume state"},
            },
            "/api/v1/network/tunnels": {
                "get": {"summary": "Live LAN interfaces, Tailscale mesh, WireGuard, SSH tunnels, and Samba status"},
            },
            "/api/v1/monitoring/pause": {
                "post": {
                    "summary": "Pause Sentinel monitoring & local AI services (Game Mode) via pkexec + user systemd (requires X-Console-Token)"
                },
            },
            "/api/v1/monitoring/resume": {
                "post": {
                    "summary": "Resume Sentinel monitoring & local AI services via pkexec + user systemd (requires X-Console-Token)"
                },
            },
            "/api/v1/actions": {"get": {"summary": "Registered interactive terminal actions"}},
            "/api/v1/actions/{id}/launch": {
                "post": {
                    "summary": "Launch a registered command in a local desktop terminal (requires X-Console-Token)"
                }
            },
            "/api/v1/genui/models": {"get": {"summary": "Local Ollama reachability, installed & running models for Generative UI"}},
            "/api/v1/genui/presets": {"get": {"summary": "Built-in instant Generative UI HUD presets and supported live widget types"}},
            "/api/v1/genui/generate": {
                "post": {
                    "summary": "Generate or conversationally refine a live-bound HUD blueprint via local Ollama (requires X-Console-Token)"
                }
            },
            "/api/v1/genui/validate": {
                "post": {
                    "summary": "Validate and normalize a user-edited HUD blueprint JSON payload (requires X-Console-Token)"
                }
            },
            "/api/v1/genui/workspaces": {
                "get": {"summary": "List locally saved Generative UI HUD workspaces"},
                "post": {"summary": "Save a Generative UI HUD blueprint as a named local workspace (requires X-Console-Token)"},
            },
            "/api/v1/genui/workspaces/{id}": {
                "delete": {"summary": "Delete a locally saved Generative UI HUD workspace (requires X-Console-Token)"}
            },
        },
    }


def make_handler(runtime: ConsoleRuntime) -> type[BaseHTTPRequestHandler]:
    allowed_hosts = {
        f"127.0.0.1:{runtime.config.port}",
        f"localhost:{runtime.config.port}",
        f"[::1]:{runtime.config.port}",
        "127.0.0.1",
        "localhost",
        "[::1]",
    }
    allowed_origins = {
        f"http://127.0.0.1:{runtime.config.port}",
        f"http://localhost:{runtime.config.port}",
        f"http://[::1]:{runtime.config.port}",
    }

    class SentinelConsoleHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            # Keep daemon output clean; errors still surface via stderr when needed
            return

        def _is_loopback_peer(self) -> bool:
            peer = self.client_address[0]
            return peer in ("127.0.0.1", "::1", "::ffff:127.0.0.1")

        def _check_local_host(self) -> bool:
            if not self._is_loopback_peer():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Local loopback connections only."})
                return False
            host_hdr = (self.headers.get("Host") or "").strip().lower()
            if self.request_version == "HTTP/1.1":
                if not host_hdr or host_hdr not in allowed_hosts:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "Missing or invalid Host header (DNS rebinding protection)."})
                    return False
            elif host_hdr and host_hdr not in allowed_hosts:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid Host header (DNS rebinding protection)."})
                return False
            return True

        def _client_fingerprint(self) -> str:
            peer_ip = self.client_address[0]
            peer_port = int(self.client_address[1]) if len(self.client_address) > 1 else 0
            peer_pid = _resolve_loopback_peer_pid(peer_ip, peer_port, runtime.config.port)
            ua = (self.headers.get("User-Agent") or "")[:128]
            ua_hash = hashlib.sha256(ua.encode("utf-8", "replace")).hexdigest()[:12]
            if peer_pid is not None:
                return f"{peer_ip}:pid={peer_pid}:{ua_hash}"
            return f"{peer_ip}:{ua_hash}"

        def _check_actions_rate_limit(self) -> bool:
            fp = self._client_fingerprint()
            allowed, retry_after, breaker_tripped = runtime.actions_rate_limiter.check(fp)
            if not allowed:
                msg = (
                    f"Actions circuit breaker tripped; retry after {retry_after}s."
                    if breaker_tripped
                    else f"Actions rate limit exceeded (max {ACTIONS_RATE_LIMIT_MAX}/min); retry after {retry_after}s."
                )
                self._send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {"error": msg, "circuit_breaker": breaker_tripped, "retry_after": retry_after},
                    extra_headers={"Retry-After": str(retry_after)},
                )
                return False
            return True

        def _check_post_auth(self) -> bool:
            fp = self._client_fingerprint()
            is_open, retry_after = runtime.actions_rate_limiter.is_circuit_open(fp)
            if is_open:
                self._send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {"error": f"Brute-force circuit breaker active; retry after {retry_after}s.", "circuit_breaker": True, "retry_after": retry_after},
                    extra_headers={"Retry-After": str(retry_after)},
                )
                return False
            origin = (self.headers.get("Origin") or "").strip().lower()
            if origin and origin not in allowed_origins:
                runtime.actions_rate_limiter.record_auth_failure(fp)
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Cross-origin POST rejected."})
                return False
            token = (self.headers.get("X-Console-Token") or "").strip()
            if not runtime.token_rotator.verify(token):
                runtime.actions_rate_limiter.record_auth_failure(fp)
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Missing or invalid X-Console-Token."})
                return False
            return True

        def _send_common_headers(self, content_type: str, content_length: int | None = None) -> None:
            self.send_header("Content-Type", content_type)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
            )
            if content_length is not None:
                self.send_header("Content-Length", str(content_length))

        def _send_json(
            self,
            status: HTTPStatus,
            payload: Any,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self._send_common_headers("application/json; charset=utf-8", len(body))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _serve_static(self, rel_path: str) -> None:
            if rel_path in ("", "/"):
                rel_path = "index.html"
            rel_path = rel_path.lstrip("/")
            target = (STATIC_DIR / rel_path).resolve()
            if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return
            ctype, _ = mimetypes.guess_type(str(target))
            if target.suffix == ".webmanifest":
                ctype = "application/manifest+json"
            elif target.suffix == ".svg":
                ctype = "image/svg+xml"
            ctype = ctype or "application/octet-stream"
            if ctype.startswith("text/") or ctype in (
                "application/javascript",
                "application/json",
                "application/manifest+json",
            ):
                ctype = f"{ctype}; charset=utf-8"
            raw = target.read_bytes()
            if target.name == "index.html":
                # Inject per-process local CSRF token into meta tag for same-origin UI
                html = raw.decode("utf-8").replace("__CONSOLE_TOKEN__", runtime.api_token)
                raw = html.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self._send_common_headers(ctype, len(raw))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(raw)

        def _handle_sse(self) -> None:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()

            sub = runtime.broker.subscribe()
            try:
                # Immediately push current snapshot
                snap = runtime.current_snapshot()
                if snap:
                    chunk = f"event: telemetry\ndata: {json.dumps(snap, separators=(',', ':'))}\n\n".encode("utf-8")
                    self.wfile.write(chunk)
                    self.wfile.flush()

                while True:
                    try:
                        event_name, payload = sub.get(timeout=15.0)
                        msg = f"event: {event_name}\ndata: {json.dumps(payload, separators=(',', ':'))}\n\n".encode("utf-8")
                        self.wfile.write(msg)
                        self.wfile.flush()
                    except queue.Empty:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                runtime.broker.unsubscribe(sub)

        def _should_redirect_to_unity(self, path: str, qs: dict[str, list[str]]) -> bool:
            if not runtime.config.redirect_to_unity:
                return False
            if path not in ("", "/", "/index.html"):
                return False
            legacy_flag = (qs.get("legacy") or ["0"])[0].strip().lower()
            return legacy_flag not in ("1", "true", "yes")

        def _ensure_unity_hud_awake(self) -> None:
            parsed = urlparse(runtime.config.unity_hud_url)
            u_host = parsed.hostname or "127.0.0.1"
            u_port = parsed.port or 8797
            try:
                with socket.create_connection((u_host, u_port), timeout=0.15):
                    return
            except OSError:
                pass
            if u_port == 8797:
                try:
                    subprocess.Popen(
                        ["systemctl", "--user", "start", "fritshield-unity-hud.service"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    for _ in range(8):
                        time.sleep(0.1)
                        try:
                            with socket.create_connection((u_host, u_port), timeout=0.1):
                                return
                        except OSError:
                            continue
                except OSError:
                    pass

        def _send_unity_redirect(self, *, head_only: bool = False) -> None:
            self._ensure_unity_hud_awake()
            target_url = f"{runtime.config.unity_hud_url.rstrip('/')}/"
            html = (
                "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                f"<meta http-equiv=\"refresh\" content=\"0; url={target_url}\">"
                "<title>Redirecting to FritShield Unity HUD</title></head>"
                "<body style=\"background:#060c17;color:#e2e8f0;font-family:sans-serif;padding:2rem;\">"
                f"<p>Redirecting to <a href=\"{target_url}\" style=\"color:#38bdf8;\">FritShield Unity HUD ({target_url})</a>&hellip;</p>"
                "</body></html>"
            ).encode("utf-8")
            self.send_response(HTTPStatus.FOUND)
            self._send_common_headers("text/html; charset=utf-8", len(html))
            self.send_header("Location", target_url)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if not head_only:
                self.wfile.write(html)

        def do_HEAD(self) -> None:
            if not self._check_local_host():
                return
            parsed = urlparse(self.path)
            if self._should_redirect_to_unity(parsed.path, parse_qs(parsed.query)):
                self._send_unity_redirect(head_only=True)
                return
            self.send_response(HTTPStatus.OK)
            self._send_common_headers("text/plain; charset=utf-8", 0)
            self.end_headers()

        def do_GET(self) -> None:
            if not self._check_local_host():
                return
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if self._should_redirect_to_unity(path, qs):
                self._send_unity_redirect(head_only=False)
                return

            if path == "/api/v1/health":
                health_state = runtime.get_health_status()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "degraded": health_state["degraded"],
                        "last_sample_error": health_state["last_sample_error"],
                        "consecutive_sample_errors": health_state["consecutive_sample_errors"],
                        "app": __app_name__,
                        "version": __version__,
                        "bind": f"{runtime.config.host}:{runtime.config.port}",
                        "local_only": True,
                        "genui_enabled": True,
                        "ollama_url": runtime.config.ollama_url,
                        "default_model": runtime.config.ollama_default_model,
                        "uptime_sec": round(time.time() - runtime.started_at, 1),
                        "sse_clients": runtime.broker.client_count,
                        "bridge_connected": runtime.bridge.read().get("connected", False),
                    },
                )
                return

            if path == "/api/v1/openapi.json":
                self._send_json(HTTPStatus.OK, build_openapi_spec(runtime.config.host, runtime.config.port))
                return

            if path == "/api/v1/telemetry/current":
                self._send_json(HTTPStatus.OK, runtime.current_snapshot())
                return

            if path == "/api/v1/telemetry/history":
                try:
                    window = int((qs.get("window") or ["300"])[0])
                    max_points = int((qs.get("max_points") or ["360"])[0])
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Parameters 'window' and 'max_points' must be integers."})
                    return
                if window <= 0 or max_points <= 0:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Parameters 'window' and 'max_points' must be positive integers."})
                    return
                window = min(86400, window)
                max_points = min(2000, max_points)
                points = runtime.store.get_metric_history(window_sec=window, max_points=max_points)
                self._send_json(HTTPStatus.OK, {"window_sec": window, "count": len(points), "points": points})
                return

            if path == "/api/v1/events":
                try:
                    limit = int((qs.get("limit") or ["150"])[0])
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Parameter 'limit' must be an integer."})
                    return
                if limit <= 0:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Parameter 'limit' must be a positive integer."})
                    return
                limit = min(1000, limit)

                source = (qs.get("source") or ["all"])[0]
                category = (qs.get("category") or ["all"])[0]
                severity = (qs.get("severity") or ["all"])[0]
                q_str = (qs.get("q") or [""])[0].strip() or None
                since_ts: float | None = None
                raw_since = (qs.get("since_sec") or [""])[0].strip()
                if raw_since and raw_since != "all":
                    try:
                        since_sec = int(raw_since)
                    except ValueError:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Parameter 'since_sec' must be an integer or 'all'."})
                        return
                    if since_sec < 0:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Parameter 'since_sec' must be non-negative."})
                        return
                    if since_sec > 0:
                        since_ts = time.time() - min(since_sec, 365 * 86400)
                events = runtime.store.list_events(
                    limit=limit,
                    source=source,
                    category=category,
                    severity=severity,
                    search=q_str,
                    since_ts=since_ts,
                )
                self._send_json(HTTPStatus.OK, {"count": len(events), "events": events})
                return

            if path == "/api/v1/bridge":
                self._send_json(HTTPStatus.OK, runtime.bridge.read())
                return

            if path == "/api/v1/hive/status":
                self._send_json(HTTPStatus.OK, runtime.hive.read())
                return

            if path == "/api/v1/updater/status":
                self._send_json(HTTPStatus.OK, runtime.updater.read())
                return

            if path == "/api/v1/knowledge-loop":
                self._send_json(HTTPStatus.OK, runtime.get_knowledge_loop_state())
                return

            if path == "/api/v1/ai-advisor/cooldown":
                self._send_json(HTTPStatus.OK, runtime.get_ai_cooldown_state())
                return

            if path == "/api/v1/monitoring/state":
                self._send_json(HTTPStatus.OK, runtime.get_monitoring_state())
                return

            if path == "/api/v1/network/tunnels":
                self._send_json(HTTPStatus.OK, collect_network_tunnels())
                return

            if path == "/api/v1/actions":
                if not self._check_actions_rate_limit():
                    return
                include_all = qs.get("all", ["0"])[0].lower() in ("1", "true", "yes")
                acts = [a.to_public_dict() for a in runtime.actions.list_actions(include_unavailable=include_all)]
                self._send_json(HTTPStatus.OK, {"count": len(acts), "actions": acts})
                return

            if path == "/api/v1/genui/models":
                self._send_json(HTTPStatus.OK, runtime.genui.list_models())
                return

            if path == "/api/v1/genui/presets":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "widget_types": sorted(WIDGET_TYPES),
                        "presets": preset_blueprints(),
                    },
                )
                return

            if path == "/api/v1/genui/workspaces":
                ws = runtime.genui.list_workspaces()
                self._send_json(HTTPStatus.OK, {"count": len(ws), "workspaces": ws})
                return

            if path == "/api/v1/stream":
                self._handle_sse()
                return

            self._serve_static(path)

        def do_DELETE(self) -> None:
            if not self._check_local_host():
                return
            if not self._check_post_auth():
                return
            path = urlparse(self.path).path
            if path.startswith("/api/v1/genui/workspaces/"):
                wid = path[len("/api/v1/genui/workspaces/") :].strip("/")
                deleted = runtime.genui.delete_workspace(wid)
                if not deleted:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Workspace not found"})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "deleted": wid})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown endpoint"})

        def do_POST(self) -> None:
            if not self._check_local_host():
                return
            if not self._check_post_auth():
                return

            parsed = urlparse(self.path)
            path = parsed.path

            raw_cl = self.headers.get("Content-Length")
            if raw_cl is None or raw_cl.strip() == "":
                content_len = 0
            else:
                try:
                    content_len = int(raw_cl.strip())
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length header."})
                    return

            if content_len < 0:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid negative Content-Length header."})
                return

            body_data: dict[str, Any] = {}
            if content_len > MAX_POST_BYTES:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "Request body too large"})
                return
            if content_len > 0:
                try:
                    raw_bytes = self.rfile.read(content_len)
                    if len(raw_bytes) != content_len:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Incomplete request body"})
                        return
                    raw_body = json.loads(raw_bytes.decode("utf-8"))
                    if not isinstance(raw_body, dict):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "JSON object expected"})
                        return
                    body_data = raw_body
                except Exception:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
                    return

            if path == "/api/v1/genui/generate":
                prompt = str(body_data.get("prompt") or "")
                model = str(body_data.get("model") or "").strip() or None
                mode = str(body_data.get("mode") or "new").strip().lower()
                if mode not in ("new", "refine"):
                    mode = "new"
                think = bool(body_data.get("think", False))
                auto_compose = bool(body_data.get("auto_compose", False))
                current_bp = body_data.get("current_blueprint")
                if not isinstance(current_bp, dict):
                    current_bp = None

                if not auto_compose and not prompt.strip():
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Please enter a HUD prompt or use Auto-Compose."})
                    return

                if not runtime._genui_sem.acquire(blocking=False):
                    self._send_json(
                        HTTPStatus.TOO_MANY_REQUESTS,
                        {"ok": False, "error": "Another GenUI generation request is already running."},
                        extra_headers={"Retry-After": "2"},
                    )
                    return

                try:
                    with runtime._genui_cooldown_lock:
                        elapsed = time.monotonic() - runtime._last_genui_ts
                        if elapsed < GENUI_COOLDOWN_SEC:
                            retry_after = str(max(1, int(math.ceil(GENUI_COOLDOWN_SEC - elapsed))))
                            self._send_json(
                                HTTPStatus.TOO_MANY_REQUESTS,
                                {"ok": False, "error": f"GenUI rate limited; retry after {retry_after}s."},
                                extra_headers={"Retry-After": retry_after},
                            )
                            return

                    snap = runtime.current_snapshot()
                    recent_events = runtime.store.list_events(limit=12)
                    acts = [a.to_public_dict() for a in runtime.actions.list_actions()]
                    try:
                        result = runtime.genui.generate_blueprint(
                            prompt=prompt,
                            snapshot=snap,
                            recent_events=recent_events,
                            actions=acts,
                            model=model,
                            mode=mode,
                            current_blueprint=current_bp,
                            think=think,
                            auto_compose=auto_compose,
                        )
                    except Exception as exc:
                        self._send_json(HTTPStatus.BAD_GATEWAY, {"ok": False, "error": str(exc)})
                        return
                    finally:
                        with runtime._genui_cooldown_lock:
                            runtime._last_genui_ts = time.monotonic()
                finally:
                    runtime._genui_sem.release()

                bp = result["blueprint"]
                meta = result["meta"]
                runtime.record_genui_event(
                    prompt=prompt or "Auto-Compose Live State",
                    model=meta["model"],
                    title=bp["title"],
                    widget_count=len(bp["widgets"]),
                    elapsed_ms=meta["elapsed_ms"],
                )
                self._send_json(HTTPStatus.OK, result)
                return

            if path == "/api/v1/genui/validate":
                raw_bp = body_data.get("blueprint", body_data)
                try:
                    bp = normalize_blueprint(raw_bp, valid_action_ids=runtime.valid_action_ids())
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "blueprint": bp})
                return

            if path == "/api/v1/genui/workspaces":
                name = str(body_data.get("name") or "").strip()
                raw_bp = body_data.get("blueprint")
                if not name or not isinstance(raw_bp, dict):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Fields 'name' and 'blueprint' are required."})
                    return
                entry = runtime.genui.save_workspace(
                    name=name,
                    blueprint=raw_bp,
                    valid_action_ids=runtime.valid_action_ids(),
                    prompt=str(body_data.get("prompt") or ""),
                    model=str(body_data.get("model") or ""),
                )
                self._send_json(HTTPStatus.OK, {"ok": True, "workspace": entry})
                return

            if path.startswith("/api/v1/genui/workspaces/") and path.endswith("/delete"):
                wid = path[len("/api/v1/genui/workspaces/") : -len("/delete")].strip("/")
                deleted = runtime.genui.delete_workspace(wid)
                if not deleted:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Workspace not found"})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "deleted": wid})
                return

            if path == "/api/v1/hive/discover":
                if not self._check_actions_rate_limit():
                    return
                port = int(body_data.get("port", 8790))
                candidate = str(body_data.get("candidate") or "")
                self._send_json(HTTPStatus.OK, runtime.discover_hive_host(port=port, candidate=candidate))
                return

            if path == "/api/v1/hive/pair":
                if not self._check_actions_rate_limit():
                    return
                try:
                    res = runtime.pair_hive_workstation(
                        pair_code=str(body_data.get("pair_code") or ""),
                        host_url=str(body_data.get("host_url") or ""),
                        node_id=str(body_data.get("node_id") or ""),
                        port=int(body_data.get("port", 8790)),
                    )
                    self._send_json(HTTPStatus.OK, res)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_GATEWAY, {"ok": False, "error": str(exc)})
                return

            if path == "/api/v1/ai-advisor/cooldown":
                if "enabled" not in body_data or not isinstance(body_data.get("enabled"), bool):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'enabled' (boolean) is required."})
                    return
                raw_secs = body_data.get("seconds")
                secs_val: int | None = None
                if raw_secs is not None:
                    if isinstance(raw_secs, bool) or not isinstance(raw_secs, int):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'seconds' must be an integer."})
                        return
                    secs_val = raw_secs
                dry_run = bool(body_data.get("dry_run", False))
                if not dry_run and not runtime._pkexec_lock.acquire(blocking=False):
                    self._send_json(
                        HTTPStatus.CONFLICT,
                        {"ok": False, "error": "Another privileged control operation is already in progress."},
                    )
                    return
                try:
                    result = runtime.apply_ai_cooldown(
                        enabled=body_data["enabled"],
                        seconds=secs_val,
                        dry_run=dry_run,
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                    return
                finally:
                    if not dry_run:
                        runtime._pkexec_lock.release()

                if result.get("cancelled"):
                    self._send_json(HTTPStatus.FORBIDDEN, result)
                    return
                if not result.get("ok"):
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, result)
                    return
                self._send_json(HTTPStatus.OK, result)
                return

            if path in ("/api/v1/monitoring/pause", "/api/v1/monitoring/resume"):
                action = "pause" if path.endswith("/pause") else "resume"
                dry_run = bool(body_data.get("dry_run", False))
                if not dry_run and not runtime._pkexec_lock.acquire(blocking=False):
                    self._send_json(
                        HTTPStatus.CONFLICT,
                        {"ok": False, "error": "Another privileged control operation is already in progress."},
                    )
                    return
                try:
                    result = runtime.apply_monitoring_mode(
                        action=action,
                        healer=body_data.get("healer"),
                        website=body_data.get("website"),
                        ollama=body_data.get("ollama"),
                        clamav=body_data.get("clamav"),
                        client_ai=body_data.get("client_ai"),
                        updater=body_data.get("updater"),
                        dry_run=dry_run,
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                    return
                finally:
                    if not dry_run:
                        runtime._pkexec_lock.release()

                if result.get("cancelled"):
                    self._send_json(HTTPStatus.FORBIDDEN, result)
                    return
                if not result.get("ok"):
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, result)
                    return
                self._send_json(HTTPStatus.OK, result)
                return

            if path.startswith("/api/v1/actions/") and path.endswith("/launch"):
                if not self._check_actions_rate_limit():
                    return
                action_id = path[len("/api/v1/actions/") : -len("/launch")].strip("/")
                dry_run = bool(body_data.get("dry_run", False))
                action_obj = runtime.actions.get_action(action_id)
                if not action_obj:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown action id: {action_id}"})
                    return
                if not dry_run and action_obj.requires_capability is not None:
                    from .actions import detect_installed_capabilities
                    avail_caps = detect_installed_capabilities(runtime.actions.sentinel_stack_dir)
                    if action_obj.requires_capability not in avail_caps:
                        self._send_json(
                            HTTPStatus.FORBIDDEN,
                            {"error": f"Action '{action_id}' requires capability '{action_obj.requires_capability}', which is not installed on this node."},
                        )
                        return
                if action_obj.confirm and not dry_run and body_data.get("confirmed") is not True:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": f"Action '{action_id}' requires explicit confirmation (confirmed: true)."},
                    )
                    return

                if not dry_run:
                    with runtime._action_cooldown_lock:
                        now_m = time.monotonic()
                        last_ts = runtime._action_last_ts.get(action_id, -10.0)
                        elapsed = now_m - last_ts
                        if elapsed < ACTION_COOLDOWN_SEC:
                            retry_after = str(max(1, int(math.ceil(ACTION_COOLDOWN_SEC - elapsed))))
                            self._send_json(
                                HTTPStatus.TOO_MANY_REQUESTS,
                                {"error": f"Action '{action_id}' is cooling down; retry after {retry_after}s."},
                                extra_headers={"Retry-After": retry_after},
                            )
                            return
                        if len(runtime._action_last_ts) > 256:
                            runtime._action_last_ts.clear()
                        runtime._action_last_ts[action_id] = now_m

                try:
                    result = runtime.actions.launch(action_id, dry_run=dry_run)
                except KeyError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                    return
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                    return

                if result.get("launched"):
                    runtime.record_action_event(
                        action_label=result["label"],
                        action_id=result["action_id"],
                        command=result["command"],
                        terminal=result["terminal"],
                    )
                self._send_json(HTTPStatus.OK, result)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown endpoint"})

    return SentinelConsoleHandler


def create_server(config: ConsoleConfig, enable_journal_watcher: bool = True) -> tuple[ThreadingHTTPServer, ConsoleRuntime]:
    runtime = ConsoleRuntime(config, enable_journal_watcher=enable_journal_watcher)
    runtime.start()
    handler_cls = make_handler(runtime)

    class ReusableThreadingHTTPServer(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    server = ReusableThreadingHTTPServer((config.host, config.port), handler_cls)
    return server, runtime


def harden_process_memory_dumpable() -> bool:
    """Set Linux PR_SET_DUMPABLE=0 to block same-UID ptrace inspection and core dumps."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        import ctypes
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        prctl = libc.prctl
        prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
        prctl.restype = ctypes.c_int
        return prctl(4, 0, 0, 0, 0) == 0
    except Exception:
        return False


def main(argv: list[str] | None = None) -> int:
    harden_process_memory_dumpable()
    parser = argparse.ArgumentParser(
        prog="sentinel-console",
        description="Sentinel Console — Local-only real-time telemetry HUD and command deck for Sentinel Stack.",
    )
    parser.add_argument("--host", default=None, help="Loopback bind host (default: 127.0.0.1; non-loopback rejected)")
    parser.add_argument("--port", type=int, default=None, help="Local TCP port (default: 8787)")
    parser.add_argument("--config", type=Path, default=None, help="Optional config.json path")
    parser.add_argument("--no-unity-redirect", action="store_true", help="Serve legacy Sentinel Console UI instead of redirecting / to Unity HUD (:8797)")
    parser.add_argument("--version", action="store_true", help="Print version and exit")
    args = parser.parse_args(argv)

    if args.version:
        print(f"{__app_name__} {__version__}")
        return 0

    try:
        cfg = ConsoleConfig.load(host=args.host, port=args.port, config_file=args.config)
        if args.no_unity_redirect:
            cfg.redirect_to_unity = False
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    server, runtime = create_server(cfg)

    def _handle_signal(signum: int, _frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    print(f"[{__app_name__} v{__version__}] Local-only telemetry console active at http://{cfg.host}:{cfg.port}/")
    print(f"[{__app_name__}] Ephemeral in-memory token active (socket: {cfg.token_socket_path or 'disabled'})")
    sys.stdout.flush()

    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
        runtime.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
