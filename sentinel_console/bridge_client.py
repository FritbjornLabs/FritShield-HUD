"""Read-only bridge client for optional privileged Sentinel Stack telemetry snapshots."""

from __future__ import annotations

import json
import math
import os
import stat
import time
from pathlib import Path
from typing import Any

MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024  # 2 MiB upper bound on snapshot JSON reads


def _safe_float(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool):
        return default
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return default
    return parsed if math.isfinite(parsed) else default


class BridgeClient:
    """Reads sanitized JSON telemetry from either the optional systemd bridge or user snapshot cache."""

    def __init__(self, bridge_snapshot_path: Path, local_cache_path: Path) -> None:
        self.bridge_snapshot_path = Path(bridge_snapshot_path)
        self.local_cache_path = Path(local_cache_path)

    def _load_file(self, path: Path) -> dict[str, Any] | None:
        if path.is_symlink():
            return None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(path), flags)
        except OSError:
            return None
        try:
            with os.fdopen(fd, "rb") as fh:
                st = os.fstat(fh.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_SNAPSHOT_BYTES:
                    return None
                raw_bytes = fh.read(MAX_SNAPSHOT_BYTES + 1)
        except OSError:
            return None
        if len(raw_bytes) > MAX_SNAPSHOT_BYTES:
            return None
        try:
            raw = json.loads(raw_bytes.decode("utf-8"))
            if isinstance(raw, dict):
                return raw
        except Exception:
            return None
        return None

    def read(self) -> dict[str, Any]:
        """Return latest bridge snapshot metadata and sanitized Sentinel Stack deep metrics."""
        now = time.time()
        bridge_installed = self.bridge_snapshot_path.is_file() and not self.bridge_snapshot_path.is_symlink()
        bridge_data = self._load_file(self.bridge_snapshot_path)
        cache_data = self._load_file(self.local_cache_path)

        chosen: dict[str, Any] | None = None
        source = "none"

        if bridge_data and cache_data:
            b_ts = _safe_float(bridge_data.get("collected_at", 0))
            c_ts = _safe_float(cache_data.get("collected_at", 0))
            if b_ts >= c_ts:
                chosen = bridge_data
                source = "systemd-bridge"
            else:
                chosen = cache_data
                source = "on-demand-snapshot"
        elif bridge_data:
            chosen = bridge_data
            source = "systemd-bridge"
        elif cache_data:
            chosen = cache_data
            source = "on-demand-snapshot"

        if not chosen:
            return {
                "connected": False,
                "source": "none",
                "bridge_installed": bridge_installed,
                "stale": True,
                "age_sec": None,
                "status": None,
                "advice": [],
                "ledger": None,
                "knowledge_gaps": None,
            }

        collected_at = _safe_float(chosen.get("collected_at", 0))
        age_sec = max(0.0, now - collected_at) if collected_at > 0 else None
        stale = (age_sec is None) or (source == "systemd-bridge" and age_sec > 180) or (source == "on-demand-snapshot" and age_sec > 3600)

        return {
            "connected": True,
            "source": source,
            "bridge_installed": bridge_installed,
            "stale": stale,
            "collected_at": collected_at,
            "age_sec": round(age_sec, 1) if age_sec is not None else None,
            "status": chosen.get("status"),
            "advice": chosen.get("advice", []),
            "ledger": chosen.get("ledger"),
            "knowledge_gaps": chosen.get("knowledge_gaps"),
        }


class HiveSnapshotClient:
    """Zero-touch read-only reader for the Fritnet Host Hive snapshot."""

    def __init__(self, hive_snapshot_path: Path, user_snapshot_path: Path | None = None) -> None:
        self.hive_snapshot_path = Path(hive_snapshot_path)
        self.user_snapshot_path = Path(user_snapshot_path) if user_snapshot_path else self.hive_snapshot_path
        self._reader = BridgeClient(self.hive_snapshot_path, self.user_snapshot_path)

    def read(self) -> dict[str, Any]:
        """Return latest sanitized Fritnet Host Hive telemetry snapshot."""
        now = time.time()
        sys_data = self._reader._load_file(self.hive_snapshot_path)
        usr_data = self._reader._load_file(self.user_snapshot_path) if self.user_snapshot_path != self.hive_snapshot_path else None
        raw: dict[str, Any] | None = None
        if sys_data and usr_data:
            raw = sys_data if _safe_float(sys_data.get("collected_at", 0)) >= _safe_float(usr_data.get("collected_at", 0)) else usr_data
        else:
            raw = sys_data or usr_data
        if not raw:
            return {
                "connected": False,
                "stale": True,
                "age_sec": None,
                "schema_version": None,
                "rule_version": 0,
                "node_count": 0,
                "connected_nodes": [],
                "correlation_alerts": [],
                "recent_broadcasts": [],
                "delegation_queue": {"queued": 0, "dispatched": 0, "completed": 0, "failed": 0},
                "website_sentinel": None,
                "host_drives": None,
                "clam_scan": None,
                "cloud_escalations": [],
                "remote_targets": [],
                "ledger_tip": None,
                "posture": None,
                "c2_directives": None,
                "ai_advisories": [],
                "peer_clam_results": [],
            }

        collected_at = _safe_float(raw.get("collected_at", 0))
        age_sec = max(0.0, now - collected_at) if collected_at > 0 else None
        stale = (age_sec is None) or (age_sec > 300)
        return {
            "connected": True,
            "stale": stale,
            "collected_at": collected_at,
            "age_sec": round(age_sec, 1) if age_sec is not None else None,
            "schema_version": raw.get("schema_version"),
            "host": raw.get("host"),
            "rule_version": int(raw.get("rule_version", 0)),
            "node_count": int(raw.get("node_count", 0)),
            "connected_nodes": list(raw.get("connected_nodes", [])),
            "correlation_alerts": list(raw.get("correlation_alerts", [])),
            "recent_broadcasts": list(raw.get("recent_broadcasts", [])),
            "delegation_queue": dict(raw.get("delegation_queue", {})),
            "website_sentinel": raw.get("website_sentinel"),
            "host_drives": raw.get("host_drives"),
            "clam_scan": raw.get("clam_scan"),
            "cloud_escalations": list(raw.get("cloud_escalations", [])),
            "remote_targets": list(raw.get("remote_targets", [])),
            "ledger_tip": raw.get("ledger_tip"),
            "posture": raw.get("posture"),
            "c2_directives": raw.get("c2_directives"),
            "ai_advisories": list(raw.get("ai_advisories") or []),
            "peer_clam_results": list(raw.get("peer_clam_results") or []),
        }


class UpdaterSnapshotClient:
    """Zero-touch read-only reader for the FritShield Suite Auto-Update Daemon status."""

    def __init__(self, status_path: Path, user_status_path: Path | None = None) -> None:
        self.status_path = Path(status_path)
        self.user_status_path = Path(user_status_path) if user_status_path else self.status_path
        self._reader = BridgeClient(self.status_path, self.user_status_path)

    def read(self) -> dict[str, Any]:
        sys_data = self._reader._load_file(self.status_path)
        usr_data = self._reader._load_file(self.user_status_path) if self.user_status_path != self.status_path else None
        raw: dict[str, Any] | None = None
        if sys_data and usr_data:
            raw = sys_data if _safe_float(sys_data.get("last_check_epoch", 0)) >= _safe_float(usr_data.get("last_check_epoch", 0)) else usr_data
        else:
            raw = sys_data or usr_data
        if not raw:
            return {
                "connected": False,
                "auto_update": None,
                "last_check_utc": None,
                "poll_interval_sec": None,
                "repos": [],
            }
        return {
            "connected": True,
            "auto_update": bool(raw.get("auto_update", True)),
            "last_check_epoch": _safe_float(raw.get("last_check_epoch", 0)),
            "last_check_utc": raw.get("last_check_utc"),
            "poll_interval_sec": int(raw.get("poll_interval_sec", 900)),
            "repos": list(raw.get("repos", [])),
        }
