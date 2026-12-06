#!/usr/bin/env python3
"""
sentinel_console_bridge.py — Optional read-only telemetry bridge for Sentinel Console.

Runs read-only queries against /usr/local/bin/sentinel-healer (`status --json`,
`advice --json`, `verify-ledger --json`) and writes a sanitized JSON snapshot to
a local tmpfs path (/run/sentinel-console-bridge/snapshot.json by default) or a
user-specified local cache path.

This bridge is 100% owned by Sentinel Console and requires ZERO modifications to
the Sentinel Stack repository or daemon.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

DEFAULT_OUTPUT = Path("/run/sentinel-console-bridge/snapshot.json")
SENTINEL_BIN = Path("/usr/local/bin/sentinel-healer")
SYSTEM_GAPS_FILE = Path("/var/lib/sentinel-healer/knowledge_gaps.jsonl")
SYSTEM_RESOLVED_GAPS_FILE = Path("/var/lib/sentinel-healer/knowledge_gaps.resolved.jsonl")
SYSTEM_ESCALATION_FILE = Path("/var/lib/sentinel-healer/knowledge_gap_escalation.json")
SYSTEM_CONFIG_FILE = Path("/etc/sentinel-healer/sentinel_config.json")


def _count_jsonl(path: Path, *, max_entries: int = 50) -> tuple[int, list[dict[str, str]], list[dict[str, Any]]]:
    if not path.is_file():
        return 0, [], []
    count = 0
    recent: list[dict[str, str]] = []
    entries: list[dict[str, Any]] = []
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    count += 1
                    item_short = {
                        "topic": str(obj.get("topic") or "unknown")[:120],
                        "anomaly_code": str(obj.get("anomaly_code") or "")[:80],
                        "source": str(obj.get("source") or "unknown")[:60],
                        "timestamp_utc": str(obj.get("timestamp_utc") or "")[:40],
                    }
                    recent.append(item_short)
                    entries.append(
                        {
                            **item_short,
                            "component": str(obj.get("component") or "")[:120],
                            "model": str(obj.get("model") or "")[:60],
                            "what_was_unknown": str(obj.get("what_was_unknown") or "")[:300],
                            "avoided_guess": str(obj.get("avoided_guess") or "")[:240] or None,
                            "attempted_action": str(obj.get("attempted_action") or "")[:200] or None,
                            "recommended_skill_update": str(obj.get("recommended_skill_update") or "")[:300] or None,
                        }
                    )
            except Exception:
                continue
    except OSError:
        return 0, [], []
    return count, recent[-6:], entries[-max_entries:]


def collect_knowledge_gap_bridge_metrics(
    gaps_file: Path = SYSTEM_GAPS_FILE,
    resolved_file: Path = SYSTEM_RESOLVED_GAPS_FILE,
    escalation_file: Path = SYSTEM_ESCALATION_FILE,
    config_file: Path = SYSTEM_CONFIG_FILE,
) -> dict[str, Any]:
    unresolved_count, recent_gaps, unresolved_entries = _count_jsonl(gaps_file)
    resolved_count, _, _ = _count_jsonl(resolved_file, max_entries=0)

    escalation_active = False
    escalation_ts = None
    escalation_skills: list[str] = []
    if escalation_file.is_file():
        try:
            esc = json.loads(escalation_file.read_text(encoding="utf-8"))
            if isinstance(esc, dict):
                escalation_active = int(esc.get("unique_gap_count", 0)) > 0
                escalation_ts = esc.get("generated_utc")
                by_skill = esc.get("gaps_by_skill") or {}
                if isinstance(by_skill, dict):
                    escalation_skills = sorted(str(k) for k in by_skill.keys())[:8]
        except Exception:
            pass

    threshold = None
    target = None
    if config_file.is_file():
        try:
            cfg = json.loads(config_file.read_text(encoding="utf-8"))
            ai_cfg = cfg.get("ai_advisor") if isinstance(cfg, dict) else None
            if isinstance(ai_cfg, dict):
                if "knowledge_gap_escalate_threshold" in ai_cfg:
                    threshold = int(ai_cfg["knowledge_gap_escalate_threshold"])
                if "knowledge_gap_escalate_target" in ai_cfg:
                    target = str(ai_cfg["knowledge_gap_escalate_target"])
        except Exception:
            pass

    return {
        "daemon_unresolved_gaps": unresolved_count,
        "daemon_resolved_gaps": resolved_count,
        "daemon_escalation_active": escalation_active,
        "daemon_escalation_ts": escalation_ts,
        "daemon_escalation_skills": escalation_skills,
        "escalate_threshold": threshold,
        "escalate_target": target,
        "recent_gaps": recent_gaps,
        "unresolved_entries": unresolved_entries,
    }


def run_json_cmd(args: list[str], timeout: int = 15) -> Any | None:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        out = (proc.stdout or "").strip()
        if not out:
            return None
        return json.loads(out)
    except Exception:
        return None


def sanitize_advice(items: Any) -> list[dict[str, Any]]:
    if not isinstance(items, list):
        return []
    cleaned: list[dict[str, Any]] = []
    for item in items[:25]:
        if not isinstance(item, dict):
            continue
        cleaned.append(
            {
                "index": item.get("index"),
                "status": item.get("status", "pending"),
                "severity": item.get("severity", "info"),
                "timestamp": item.get("timestamp"),
                "root_cause": str(item.get("root_cause", item.get("summary", "")))[:240],
                "component": str(item.get("component", ""))[:120],
            }
        )
    return cleaned


def collect_snapshot(sentinel_bin: Path = SENTINEL_BIN) -> dict[str, Any]:
    now = time.time()
    if not sentinel_bin.is_file():
        return {
            "collected_at": now,
            "bridge_version": "1.0.0",
            "error": f"{sentinel_bin} not found",
            "status": None,
            "advice": [],
            "ledger": None,
        }

    status_data = run_json_cmd([str(sentinel_bin), "status", "--json"])
    advice_raw = run_json_cmd([str(sentinel_bin), "advice", "--json"])
    ledger_data = run_json_cmd([str(sentinel_bin), "verify-ledger", "--json"])

    return {
        "collected_at": now,
        "bridge_version": "1.1.0",
        "status": status_data if isinstance(status_data, dict) else None,
        "advice": sanitize_advice(advice_raw),
        "ledger": ledger_data if isinstance(ledger_data, dict) else None,
        "knowledge_gaps": collect_knowledge_gap_bridge_metrics(),
    }


def write_atomic(path: Path, payload: dict[str, Any], mode: int = 0o644, uid: int | None = None, gid: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".snapshot.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
            fh.write("\n")
        os.chmod(tmp_name, mode)
        if uid is not None and gid is not None:
            os.chown(tmp_name, uid, gid)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only Sentinel Stack telemetry snapshot collector for Sentinel Console.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="Output JSON snapshot path")
    parser.add_argument("--sentinel-bin", type=Path, default=SENTINEL_BIN, help="Path to sentinel-healer binary")
    parser.add_argument("--chown-uid", type=int, default=None, help="Optional UID to chown snapshot file to")
    parser.add_argument("--chown-gid", type=int, default=None, help="Optional GID to chown snapshot file to")
    args = parser.parse_args(argv)

    snapshot = collect_snapshot(args.sentinel_bin)
    write_atomic(
        args.output,
        snapshot,
        mode=0o640 if args.chown_uid is not None else 0o644,
        uid=args.chown_uid,
        gid=args.chown_gid,
    )
    status_ok = snapshot.get("status") is not None
    print(f"[sentinel-console-bridge] Wrote snapshot to {args.output} (status_ok={status_ok}, advice={len(snapshot.get('advice', []))})")
    return 0 if status_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
