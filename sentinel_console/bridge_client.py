"""Read-only bridge client for optional privileged Sentinel Stack telemetry snapshots."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any


class BridgeClient:
    """Reads sanitized JSON telemetry from either the optional systemd bridge or user snapshot cache."""

    def __init__(self, bridge_snapshot_path: Path, local_cache_path: Path) -> None:
        self.bridge_snapshot_path = Path(bridge_snapshot_path)
        self.local_cache_path = Path(local_cache_path)

    def _load_file(self, path: Path) -> dict[str, Any] | None:
        if not path.is_file():
            return None
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return raw
        except Exception:
            return None
        return None

    def read(self) -> dict[str, Any]:
        """Return latest bridge snapshot metadata and sanitized Sentinel Stack deep metrics."""
        now = time.time()
        bridge_data = self._load_file(self.bridge_snapshot_path)
        cache_data = self._load_file(self.local_cache_path)

        chosen: dict[str, Any] | None = None
        source = "none"

        if bridge_data and cache_data:
            b_ts = float(bridge_data.get("collected_at", 0))
            c_ts = float(cache_data.get("collected_at", 0))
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
                "bridge_installed": self.bridge_snapshot_path.is_file(),
                "stale": True,
                "age_sec": None,
                "status": None,
                "advice": [],
                "ledger": None,
                "knowledge_gaps": None,
            }

        collected_at = float(chosen.get("collected_at", 0))
        age_sec = max(0.0, now - collected_at) if collected_at > 0 else None
        stale = (age_sec is None) or (source == "systemd-bridge" and age_sec > 180) or (source == "on-demand-snapshot" and age_sec > 3600)

        return {
            "connected": True,
            "source": source,
            "bridge_installed": self.bridge_snapshot_path.is_file(),
            "stale": stale,
            "collected_at": collected_at,
            "age_sec": round(age_sec, 1) if age_sec is not None else None,
            "status": chosen.get("status"),
            "advice": chosen.get("advice", []),
            "ledger": chosen.get("ledger"),
            "knowledge_gaps": chosen.get("knowledge_gaps"),
        }
