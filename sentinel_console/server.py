"""Strictly local-only HTTP + SSE API server and web UI host for Sentinel Console."""

from __future__ import annotations

import argparse
import json
import mimetypes
import os
import queue
import secrets
import shlex
import signal
import subprocess
import sys
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from . import __app_name__, __version__
from .actions import ActionRegistry
from .bridge_client import BridgeClient
from .collectors import HostTelemetryCollector
from .config import ConsoleConfig
from .journal_watcher import JournalWatcher
from .storage import TelemetryStore

STATIC_DIR = Path(__file__).resolve().parent / "static"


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
        self.api_token = secrets.token_urlsafe(32)
        self._write_token_file()

        self.store = TelemetryStore(config.db_path, retention_hours=config.history_retention_hours)
        self.collector = HostTelemetryCollector(
            services=config.services,
            user_timers=config.user_timers,
            ollama_url=config.ollama_url,
        )
        self.bridge = BridgeClient(
            bridge_snapshot_path=config.bridge_snapshot_path,
            local_cache_path=config.local_snapshot_cache_path,
        )
        self.actions = ActionRegistry(
            sentinel_stack_dir=config.sentinel_stack_dir,
            console_repo_dir=config.console_repo_dir,
            local_cache_path=config.local_snapshot_cache_path,
            custom_actions_path=config.custom_actions_path,
        )
        self.broker = SSEBroker()
        self.watcher = JournalWatcher(self.store, on_event=self._on_live_event)
        self._enable_journal_watcher = enable_journal_watcher

        self._stop = threading.Event()
        self._latest_lock = threading.Lock()
        self._latest_snapshot: dict[str, Any] = {}
        self._cooldown_override: dict[str, Any] | None = None
        self._sampler_thread: threading.Thread | None = None

    def _write_token_file(self) -> None:
        self.config.state_dir.mkdir(parents=True, exist_ok=True)
        path = self.config.token_path
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(self.api_token + "\n")

    def _on_live_event(self, event: dict[str, Any]) -> None:
        self.broker.publish("event", event)

    def start(self) -> None:
        if self._enable_journal_watcher:
            self.watcher.start()
        # Prime an immediate sample so the very first HTTP request is populated
        self._sample_once()
        self._sampler_thread = threading.Thread(
            target=self._sampler_loop,
            daemon=True,
            name="telemetry-sampler",
        )
        self._sampler_thread.start()

    def stop(self) -> None:
        self._stop.set()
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
            "event_counts_1h": self.store.event_counts_since(time.time() - 3600),
        }
        with self._latest_lock:
            self._latest_snapshot = full_payload

        self.broker.publish("telemetry", full_payload)
        return full_payload

    def _sampler_loop(self) -> None:
        while not self._stop.is_set():
            t0 = time.monotonic()
            try:
                self._sample_once()
            except Exception:
                pass
            elapsed = time.monotonic() - t0
            wait_s = max(0.2, self.config.sample_interval_sec - elapsed)
            self._stop.wait(wait_s)

    def current_snapshot(self) -> dict[str, Any]:
        with self._latest_lock:
            return dict(self._latest_snapshot)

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
                    "summary": "Running-style report feed from sentinel-healer, website-sentinel, and actions",
                    "parameters": [
                        {"name": "limit", "in": "query", "schema": {"type": "integer", "default": 150}},
                        {"name": "source", "in": "query", "schema": {"type": "string", "default": "all"}},
                        {"name": "severity", "in": "query", "schema": {"type": "string", "default": "all"}},
                        {"name": "q", "in": "query", "schema": {"type": "string"}},
                    ],
                }
            },
            "/api/v1/stream": {"get": {"summary": "Server-Sent Events (SSE) real-time telemetry and event stream"}},
            "/api/v1/bridge": {"get": {"summary": "Optional read-only Sentinel Stack deep bridge snapshot"}},
            "/api/v1/ai-advisor/cooldown": {
                "get": {"summary": "Current detected AI Advisor cooldown state (enabled & duration)"},
                "post": {
                    "summary": "Toggle AI Advisor cooldown ON/OFF and set duration in seconds via pkexec (requires X-Console-Token)"
                },
            },
            "/api/v1/actions": {"get": {"summary": "Registered interactive terminal actions"}},
            "/api/v1/actions/{id}/launch": {
                "post": {
                    "summary": "Launch a registered command in a local desktop terminal (requires X-Console-Token)"
                }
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
            if host_hdr and host_hdr not in allowed_hosts:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid Host header (DNS rebinding protection)."})
                return False
            return True

        def _check_post_auth(self) -> bool:
            origin = (self.headers.get("Origin") or "").strip().lower()
            if origin and origin not in allowed_origins:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Cross-origin POST rejected."})
                return False
            token = (self.headers.get("X-Console-Token") or "").strip()
            if not secrets.compare_digest(token, runtime.api_token):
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

        def _send_json(self, status: HTTPStatus, payload: Any) -> None:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self._send_common_headers("application/json; charset=utf-8", len(body))
            self.send_header("Cache-Control", "no-store")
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

        def do_HEAD(self) -> None:
            if not self._check_local_host():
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

            if path == "/api/v1/health":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "app": __app_name__,
                        "version": __version__,
                        "bind": f"{runtime.config.host}:{runtime.config.port}",
                        "local_only": True,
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
                window = int((qs.get("window") or ["300"])[0])
                max_points = int((qs.get("max_points") or ["360"])[0])
                points = runtime.store.get_metric_history(window_sec=window, max_points=max_points)
                self._send_json(HTTPStatus.OK, {"window_sec": window, "count": len(points), "points": points})
                return

            if path == "/api/v1/events":
                limit = int((qs.get("limit") or ["150"])[0])
                source = (qs.get("source") or ["all"])[0]
                severity = (qs.get("severity") or ["all"])[0]
                q_str = (qs.get("q") or [""])[0].strip() or None
                events = runtime.store.list_events(limit=limit, source=source, severity=severity, search=q_str)
                self._send_json(HTTPStatus.OK, {"count": len(events), "events": events})
                return

            if path == "/api/v1/bridge":
                self._send_json(HTTPStatus.OK, runtime.bridge.read())
                return

            if path == "/api/v1/ai-advisor/cooldown":
                self._send_json(HTTPStatus.OK, runtime.get_ai_cooldown_state())
                return

            if path == "/api/v1/actions":
                acts = [a.to_public_dict() for a in runtime.actions.list_actions()]
                self._send_json(HTTPStatus.OK, {"count": len(acts), "actions": acts})
                return

            if path == "/api/v1/stream":
                self._handle_sse()
                return

            self._serve_static(path)

        def do_POST(self) -> None:
            if not self._check_local_host():
                return
            if not self._check_post_auth():
                return

            parsed = urlparse(self.path)
            path = parsed.path

            content_len = int(self.headers.get("Content-Length") or "0")
            body_data: dict[str, Any] = {}
            if 0 < content_len <= 65536:
                try:
                    body_data = json.loads(self.rfile.read(content_len).decode("utf-8"))
                except Exception:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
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

                if result.get("cancelled"):
                    self._send_json(HTTPStatus.FORBIDDEN, result)
                    return
                if not result.get("ok"):
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, result)
                    return
                self._send_json(HTTPStatus.OK, result)
                return

            if path.startswith("/api/v1/actions/") and path.endswith("/launch"):
                action_id = path[len("/api/v1/actions/") : -len("/launch")].strip("/")
                dry_run = bool(body_data.get("dry_run", False))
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sentinel-console",
        description="Sentinel Console — Local-only real-time telemetry HUD and command deck for Sentinel Stack.",
    )
    parser.add_argument("--host", default=None, help="Loopback bind host (default: 127.0.0.1; non-loopback rejected)")
    parser.add_argument("--port", type=int, default=None, help="Local TCP port (default: 8787)")
    parser.add_argument("--config", type=Path, default=None, help="Optional config.json path")
    parser.add_argument("--version", action="store_true", help="Print version and exit")
    args = parser.parse_args(argv)

    if args.version:
        print(f"{__app_name__} {__version__}")
        return 0

    try:
        cfg = ConsoleConfig.load(host=args.host, port=args.port, config_file=args.config)
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    server, runtime = create_server(cfg)

    def _handle_signal(signum: int, _frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    print(f"[{__app_name__} v{__version__}] Local-only telemetry console active at http://{cfg.host}:{cfg.port}/")
    print(f"[{__app_name__}] API token stored (0600): {cfg.token_path}")
    sys.stdout.flush()

    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
        runtime.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
