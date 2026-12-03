#!/usr/bin/env python3
"""
sentinel_pause_ctl.py — Privileged helper owned by Sentinel Console to pause or
resume Sentinel Stack monitoring and local AI services cleanly via pkexec.

Only operates on a strict hardcoded allowlist of system units:
  - sentinel-healer.service
  - ollama.service
  - clamav-daemon.service (also pauses/resumes clamav-daemon.socket cleanly)
  - sentinel-console-bridge.timer

Requires ZERO modifications to the Sentinel Stack repository.
"""

from __future__ import annotations

import argparse
import json
import subprocess
from typing import Any

ALLOWED_SYSTEM_UNITS: tuple[str, ...] = (
    "sentinel-healer.service",
    "ollama.service",
    "clamav-daemon.service",
    "sentinel-console-bridge.timer",
)

ALLOWED_SYSTEM_UNIT_SET = frozenset(ALLOWED_SYSTEM_UNITS)


def parse_units_arg(raw_units: str) -> list[str]:
    """Validate and deduplicate a comma-separated list of allowlisted system units."""
    parts = [u.strip() for u in (raw_units or "").split(",") if u.strip()]
    if not parts:
        raise ValueError("At least one system unit must be specified.")
    seen: set[str] = set()
    validated: list[str] = []
    for unit in parts:
        if unit not in ALLOWED_SYSTEM_UNIT_SET:
            raise ValueError(
                f"Unit {unit!r} is not permitted. Allowed units: {', '.join(ALLOWED_SYSTEM_UNITS)}"
            )
        if unit not in seen:
            seen.add(unit)
            validated.append(unit)
    return validated


def _systemctl_show(unit: str) -> dict[str, str]:
    proc = subprocess.run(
        [
            "/usr/bin/systemctl",
            "show",
            unit,
            "--property=LoadState,ActiveState,SubState",
            "--no-pager",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    info = {"LoadState": "unknown", "ActiveState": "unknown", "SubState": "unknown"}
    for line in (proc.stdout or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            info[k.strip()] = v.strip()
    return info


def _systemctl_cmd(verb: str, units: list[str], timeout: int = 45) -> tuple[bool, str]:
    proc = subprocess.run(
        ["/usr/bin/systemctl", verb, *units],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if proc.returncode == 0:
        return True, "ok"
    detail = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
    return False, detail


def apply_unit_action(action: str, units: list[str], dry_run: bool = False) -> dict[str, Any]:
    if action not in ("pause", "resume"):
        raise ValueError(f"Unsupported action {action!r}; expected 'pause' or 'resume'.")

    validated = [u for u in units]
    for u in validated:
        if u not in ALLOWED_SYSTEM_UNIT_SET:
            raise ValueError(f"Unit {u!r} is not permitted.")
    if not validated:
        raise ValueError("At least one system unit must be specified.")

    results: dict[str, dict[str, Any]] = {}
    changed: list[str] = []
    skipped: list[str] = []
    errors: list[str] = []

    for unit in validated:
        before = _systemctl_show(unit)
        load_state = before.get("LoadState", "unknown")
        active_state = before.get("ActiveState", "unknown")

        if load_state in ("not-found", "masked"):
            results[unit] = {
                "ok": True,
                "skipped": True,
                "reason": load_state,
                "before": active_state,
                "after": active_state,
            }
            skipped.append(unit)
            continue

        target_units = [unit]
        if unit == "clamav-daemon.service":
            sock_info = _systemctl_show("clamav-daemon.socket")
            if sock_info.get("LoadState") == "loaded":
                if action == "pause":
                    target_units = ["clamav-daemon.socket", "clamav-daemon.service"]
                else:
                    target_units = ["clamav-daemon.socket", "clamav-daemon.service"]

        if dry_run:
            results[unit] = {
                "ok": True,
                "dry_run": True,
                "before": active_state,
                "target_units": target_units,
                "verb": "stop" if action == "pause" else "start",
            }
            changed.append(unit)
            continue

        if action == "pause":
            if active_state in ("inactive", "failed", "dead"):
                # Still ensure clamav-daemon.socket is stopped if requested
                if len(target_units) > 1:
                    _systemctl_cmd("stop", target_units)
                results[unit] = {
                    "ok": True,
                    "already_inactive": True,
                    "before": active_state,
                    "after": active_state,
                }
                skipped.append(unit)
                continue
            ok, detail = _systemctl_cmd("stop", target_units)
        else:
            ok, detail = _systemctl_cmd("start", target_units)

        after = _systemctl_show(unit)
        results[unit] = {
            "ok": ok,
            "before": active_state,
            "after": after.get("ActiveState", "unknown"),
            "detail": detail,
        }
        if ok:
            changed.append(unit)
        else:
            errors.append(f"{unit}: {detail}")

    return {
        "ok": len(errors) == 0,
        "action": action,
        "units": validated,
        "changed": changed,
        "skipped": skipped,
        "errors": errors,
        "results": results,
        "dry_run": dry_run,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pause or resume allowlisted Sentinel Stack & AI services safely."
    )
    parser.add_argument(
        "--action",
        choices=("pause", "resume"),
        required=True,
        help="Action to perform on target units.",
    )
    parser.add_argument(
        "--units",
        required=True,
        help=f"Comma-separated allowlisted units ({', '.join(ALLOWED_SYSTEM_UNITS)})",
    )
    parser.add_argument("--dry-run", action="store_true", help="Inspect without stopping or starting units.")
    args = parser.parse_args(argv)

    try:
        units = parse_units_arg(args.units)
        payload = apply_unit_action(args.action, units, dry_run=args.dry_run)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1

    print(json.dumps(payload))
    return 0 if payload.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
