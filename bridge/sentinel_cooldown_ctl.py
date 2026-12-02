#!/usr/bin/env python3
"""
sentinel_cooldown_ctl.py — Privileged helper owned by Sentinel Console to toggle
Sentinel Stack's optional AI Advisor cooldown and duration safely via pkexec.

Edits ONLY `ai_advisor.cooldown_enabled` and `ai_advisor.cooldown_seconds_per_anomaly`
in /etc/sentinel-healer/sentinel_config.json atomically (mode 0600, backup saved),
restarts sentinel-healer.service, and optionally refreshes Sentinel Console's local
bridge cache snapshot so the HUD reflects the new state immediately.

Requires ZERO modifications to the Sentinel Stack repository.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_PATH = Path("/etc/sentinel-healer/sentinel_config.json")
MAX_COOLDOWN_SECONDS = 7 * 86400  # 7 days upper safety bound


def parse_bool_str(value: str) -> bool:
    low = str(value).strip().lower()
    if low in ("1", "true", "yes", "on", "enable", "enabled"):
        return True
    if low in ("0", "false", "no", "off", "disable", "disabled"):
        return False
    raise argparse.ArgumentTypeError(f"Expected boolean value (true/false), got: {value!r}")


def validate_seconds(seconds: int | None) -> int | None:
    if seconds is None:
        return None
    if not isinstance(seconds, int) or isinstance(seconds, bool):
        raise ValueError("Cooldown duration must be an integer number of seconds.")
    if seconds < 0 or seconds > MAX_COOLDOWN_SECONDS:
        raise ValueError(f"Cooldown seconds must be between 0 and {MAX_COOLDOWN_SECONDS} (7 days).")
    return seconds


def atomic_write_json_0600(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
            fh.write("\n")
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def update_cooldown_config(
    config_path: Path,
    enabled: bool,
    seconds: int | None = None,
) -> dict[str, Any]:
    """Updates ai_advisor cooldown keys atomically with a 0600 backup."""
    validated_secs = validate_seconds(seconds)
    if not config_path.is_file():
        raise FileNotFoundError(f"Sentinel config not found: {config_path}")

    raw_text = config_path.read_text(encoding="utf-8")
    cfg = json.loads(raw_text)
    if not isinstance(cfg, dict):
        raise ValueError(f"Config root in {config_path} is not a JSON object.")

    # Save a backup alongside the config before modifying
    backup_path = config_path.with_name(config_path.name + ".console.bak")
    shutil.copy2(config_path, backup_path)
    os.chmod(backup_path, 0o600)

    ai_cfg = cfg.setdefault("ai_advisor", {})
    if not isinstance(ai_cfg, dict):
        ai_cfg = {}
        cfg["ai_advisor"] = ai_cfg

    ai_cfg["cooldown_enabled"] = bool(enabled)
    if validated_secs is not None:
        ai_cfg["cooldown_seconds_per_anomaly"] = validated_secs
    else:
        existing = ai_cfg.get("cooldown_seconds_per_anomaly", 21600)
        try:
            validated_secs = max(0, int(existing)) if existing is not None else 0
        except (TypeError, ValueError):
            validated_secs = 21600
            ai_cfg["cooldown_seconds_per_anomaly"] = validated_secs

    atomic_write_json_0600(config_path, cfg)
    effective_enabled = bool(enabled and (validated_secs or 0) > 0)
    return {
        "config_path": str(config_path),
        "backup_path": str(backup_path),
        "cooldown_enabled": bool(enabled),
        "cooldown_seconds": int(validated_secs or 0),
        "effective_cooldown_enabled": effective_enabled,
        "effective_cooldown_seconds": int(validated_secs or 0) if effective_enabled else 0,
    }


def restart_sentinel_healer() -> tuple[bool, str]:
    proc = subprocess.run(
        ["/usr/bin/systemctl", "restart", "sentinel-healer.service"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode == 0:
        return True, "restarted"
    detail = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
    return False, detail


def refresh_bridge_cache(cache_path: Path, chown_uid: int | None, chown_gid: int | None) -> bool:
    try:
        bridge_dir = Path(__file__).resolve().parent
        if str(bridge_dir) not in sys.path:
            sys.path.insert(0, str(bridge_dir))
        import sentinel_console_bridge  # type: ignore

        snap = sentinel_console_bridge.collect_snapshot()
        sentinel_console_bridge.write_atomic(
            cache_path,
            snap,
            mode=0o640 if chown_uid is not None else 0o644,
            uid=chown_uid,
            gid=chown_gid,
        )
        return True
    except Exception:
        return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Toggle Sentinel Stack AI Advisor cooldown and duration safely."
    )
    parser.add_argument("--enabled", type=parse_bool_str, required=True, help="Enable or disable cooldown (true/false)")
    parser.add_argument(
        "--seconds",
        type=int,
        default=None,
        help="Optional per-anomaly cooldown duration in seconds (0..604800)",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG_PATH,
        help=f"Path to sentinel_config.json (default: {DEFAULT_CONFIG_PATH})",
    )
    parser.add_argument("--no-restart", action="store_true", help="Do not restart sentinel-healer.service")
    parser.add_argument("--refresh-cache", type=Path, default=None, help="Optional Sentinel Console local cache path to refresh")
    parser.add_argument("--chown-uid", type=int, default=None, help="UID for refreshed cache file")
    parser.add_argument("--chown-gid", type=int, default=None, help="GID for refreshed cache file")
    args = parser.parse_args(argv)

    try:
        result = update_cooldown_config(args.config, enabled=args.enabled, seconds=args.seconds)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1

    restarted = False
    restart_detail = "skipped"
    if not args.no_restart:
        restarted, restart_detail = restart_sentinel_healer()

    cache_refreshed = False
    if args.refresh_cache is not None:
        cache_refreshed = refresh_bridge_cache(args.refresh_cache, args.chown_uid, args.chown_gid)

    payload = {
        "ok": restarted or args.no_restart,
        **result,
        "restarted": restarted,
        "restart_detail": restart_detail,
        "cache_refreshed": cache_refreshed,
    }
    print(json.dumps(payload))
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
