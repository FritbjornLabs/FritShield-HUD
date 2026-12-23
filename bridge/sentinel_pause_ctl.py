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
import os
import subprocess
from pathlib import Path
from typing import Any

ALLOWED_SYSTEM_UNITS: tuple[str, ...] = (
    "sentinel-healer.service",
    "fritnet-host-hive.service",
    "fritnet-client-ai.service",
    "fritshield-updater.service",
    "ollama.service",
    "clamav-daemon.service",
    "sentinel-console-bridge.timer",
)

ALLOWED_SYSTEM_UNIT_SET = frozenset(ALLOWED_SYSTEM_UNITS)
_COMPANION_SOCKET_SET = frozenset({"clamav-daemon.socket"})
_ALLOWED_SHOW_UNITS = ALLOWED_SYSTEM_UNIT_SET | _COMPANION_SOCKET_SET
_ALLOWED_SYSTEMCTL_VERBS = frozenset({"stop", "start", "unmask", "enable", "reset-failed"})
_UNMASKABLE_FRITSHIELD_UNITS = frozenset(
    {
        "sentinel-healer.service",
        "fritnet-host-hive.service",
        "fritnet-client-ai.service",
        "fritshield-updater.service",
    }
)


def _has_underlying_unit_file(unit: str) -> bool:
    """Return True if a real unit definition exists in /usr/lib, /lib, or /etc (not /dev/null)."""
    for prefix in ("/usr/lib/systemd/system", "/lib/systemd/system", "/etc/systemd/system"):
        p = Path(prefix) / unit
        if p.is_symlink():
            try:
                if os.readlink(p) == "/dev/null":
                    continue
            except OSError:
                continue
        if p.is_file():
            return True
    return False


def _systemctl_daemon_reload(timeout: int = 20) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            ["/usr/bin/systemctl", "daemon-reload"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return False, str(exc)
    if proc.returncode == 0:
        return True, "ok"
    return False, (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()


def parse_units_arg(raw_units: str) -> list[str]:
    """Validate and deduplicate a comma-separated list of allowlisted system units."""
    if not isinstance(raw_units, str):
        raise ValueError("Units argument must be a string.")
    if not raw_units.strip():
        raise ValueError("At least one system unit must be specified.")
    seen: set[str] = set()
    validated: list[str] = []
    for raw_part in raw_units.split(","):
        unit = raw_part.strip()
        if not unit:
            raise ValueError("Empty unit entry is not permitted in units list.")
        if unit not in ALLOWED_SYSTEM_UNIT_SET:
            raise ValueError(
                f"Unit {unit!r} is not permitted. Allowed units: {', '.join(ALLOWED_SYSTEM_UNITS)}"
            )
        if unit not in seen:
            seen.add(unit)
            validated.append(unit)
    if not validated:
        raise ValueError("At least one system unit must be specified.")
    return validated


def _systemctl_show(unit: str) -> dict[str, str]:
    if unit not in _ALLOWED_SHOW_UNITS:
        raise ValueError(f"Unit {unit!r} is not permitted for inspection.")
    try:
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
    except subprocess.TimeoutExpired:
        return {
            "LoadState": "unknown",
            "ActiveState": "unknown",
            "SubState": "unknown",
            "error": f"Timed out after 15s inspecting {unit}",
            "timed_out": "true",
        }
    except OSError as exc:
        return {
            "LoadState": "unknown",
            "ActiveState": "unknown",
            "SubState": "unknown",
            "error": f"Failed to inspect {unit}: {exc}",
            "os_error": "true",
        }

    info = {"LoadState": "unknown", "ActiveState": "unknown", "SubState": "unknown"}
    for line in (proc.stdout or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            info[k.strip()] = v.strip()
    return info


def _systemctl_cmd(verb: str, units: list[str], timeout: int = 45) -> tuple[bool, str]:
    if verb not in _ALLOWED_SYSTEMCTL_VERBS:
        raise ValueError(f"Unsupported systemctl verb {verb!r}.")
    if not units or any(u not in _ALLOWED_SHOW_UNITS for u in units):
        raise ValueError("One or more units are not in the permitted unit allowlist.")
    try:
        proc = subprocess.run(
            ["/usr/bin/systemctl", verb, *units],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False, f"Timed out after {timeout}s running systemctl {verb} {' '.join(units)}"
    except OSError as exc:
        return False, f"Failed to execute systemctl {verb}: {exc}"

    if proc.returncode == 0:
        return True, "ok"
    detail = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
    return False, detail


def apply_unit_action(action: str, units: list[str], dry_run: bool = False) -> dict[str, Any]:
    if action not in ("pause", "resume"):
        raise ValueError(f"Unsupported action {action!r}; expected 'pause' or 'resume'.")
    if isinstance(units, (str, bytes)) or not isinstance(units, (list, tuple)):
        raise ValueError("Units must be a list or tuple of allowlisted system unit names.")

    seen: set[str] = set()
    validated: list[str] = []
    for u in units:
        if not isinstance(u, str) or u not in ALLOWED_SYSTEM_UNIT_SET:
            raise ValueError(f"Unit {u!r} is not permitted.")
        if u not in seen:
            seen.add(u)
            validated.append(u)
    if not validated:
        raise ValueError("At least one system unit must be specified.")

    results: dict[str, dict[str, Any]] = {}
    changed: list[str] = []
    skipped: list[str] = []
    errors: list[str] = []

    for unit in validated:
        before = _systemctl_show(unit)
        if before.get("error") and (not dry_run or before.get("timed_out") == "true"):
            err_msg = before["error"]
            results[unit] = {
                "ok": False,
                "before": "unknown",
                "after": "unknown",
                "detail": err_msg,
                "timed_out": before.get("timed_out") == "true",
            }
            errors.append(f"{unit}: {err_msg}")
            continue

        load_state = before.get("LoadState", "unknown")
        active_state = before.get("ActiveState", "unknown")

        if load_state == "not-found":
            results[unit] = {
                "ok": True,
                "skipped": True,
                "reason": load_state,
                "before": active_state,
                "after": active_state,
            }
            skipped.append(unit)
            continue

        can_unmask = (
            action == "resume"
            and load_state == "masked"
            and unit in _UNMASKABLE_FRITSHIELD_UNITS
            and _has_underlying_unit_file(unit)
        )
        if load_state == "masked" and not can_unmask:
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
            if sock_info.get("error") and (not dry_run or sock_info.get("timed_out") == "true"):
                err_msg = sock_info["error"]
                results[unit] = {
                    "ok": False,
                    "before": active_state,
                    "after": active_state,
                    "detail": err_msg,
                    "timed_out": sock_info.get("timed_out") == "true",
                }
                errors.append(f"{unit}: {err_msg}")
                continue
            if sock_info.get("LoadState") == "loaded":
                target_units = ["clamav-daemon.socket", "clamav-daemon.service"]

        if dry_run:
            results[unit] = {
                "ok": True,
                "dry_run": True,
                "before": "masked" if can_unmask else active_state,
                "target_units": target_units,
                "verb": "stop" if action == "pause" else ("unmask+start" if can_unmask else "start"),
            }
            changed.append(unit)
            continue

        if action == "pause":
            if active_state in ("inactive", "failed", "dead"):
                # Still ensure clamav-daemon.socket is stopped if requested
                if len(target_units) > 1:
                    sock_ok, sock_detail = _systemctl_cmd("stop", target_units)
                    if not sock_ok:
                        results[unit] = {
                            "ok": False,
                            "before": active_state,
                            "after": active_state,
                            "detail": sock_detail,
                        }
                        errors.append(f"{unit}: {sock_detail}")
                        continue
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
            if can_unmask:
                etc_mask = Path("/etc/systemd/system") / unit
                if etc_mask.is_symlink():
                    try:
                        if os.readlink(etc_mask) == "/dev/null":
                            etc_mask.unlink()
                    except OSError:
                        pass
                _systemctl_cmd("unmask", [unit])
                _systemctl_daemon_reload()
                _systemctl_cmd("reset-failed", [unit])
                _systemctl_cmd("enable", [unit])
            ok, detail = _systemctl_cmd("start", target_units)

        after = _systemctl_show(unit)
        if after.get("error"):
            post_err = after["error"]
            detail = f"{detail}; {post_err}" if detail and detail != "ok" else post_err
            ok = False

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
        "dry_run": bool(dry_run),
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
