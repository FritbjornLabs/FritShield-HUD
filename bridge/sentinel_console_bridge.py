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
import re
import stat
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

MAX_JSON_BYTES = 2 * 1024 * 1024  # 2 MiB cap for JSON status/config files
MAX_JSONL_BYTES = 5 * 1024 * 1024  # 5 MiB cap for JSONL gap logs
MAX_CMD_OUTPUT_BYTES = 2 * 1024 * 1024  # 2 MiB cap for subprocess stdout

_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_TELEGRAM_TOKEN_RE = re.compile(r"\b\d{7,12}:[A-Za-z0-9_-]{30,}\b")
_GOOGLE_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")
_AUTH_BEARER_RE = re.compile(
    r"(?i)(authorization\s*[:=]\s*bearer\s+|bearer\s+)[A-Za-z0-9._~+/=-]{8,}"
)
_KV_SECRET_RE = re.compile(
    r"(?i)\b(HOST_PASSWORD|SSH_PASSWORD|GEMINI_API_KEY|TELEGRAM_BOT_TOKEN|"
    r"ALERT_WEBHOOK_SECRET|NTFY_TOKEN|webhook_hmac_secret|ntfy_token|"
    r"bot_token|api_key|password|passwd|secret|token)\b"
    r"(\s*[:=]\s*)"
    r"(\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;}\]]+)"
)
_SENSITIVE_DICT_KEYS = frozenset(
    {
        "password",
        "passwd",
        "host_password",
        "ssh_password",
        "secret",
        "webhook_hmac_secret",
        "alert_webhook_secret",
        "api_key",
        "gemini_api_key",
        "bot_token",
        "telegram_bot_token",
        "ntfy_token",
        "auth_token",
        "access_token",
        "private_key",
        "authorization",
    }
)


def redact_secrets(text: str) -> str:
    """Mask API keys, bot tokens, passwords, Bearer tokens, and PEM keys."""
    if not text:
        return text
    masked = _PEM_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    masked = _TELEGRAM_TOKEN_RE.sub("[REDACTED_TELEGRAM_TOKEN]", masked)
    masked = _GOOGLE_API_KEY_RE.sub("[REDACTED_API_KEY]", masked)
    masked = _AUTH_BEARER_RE.sub(r"\1[REDACTED]", masked)
    masked = _KV_SECRET_RE.sub(r"\1\2[REDACTED]", masked)
    return masked


def redact_payload(value: Any) -> Any:
    """Recursively redact sensitive keys and secret patterns in JSON-serializable structures."""
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, list):
        return [redact_payload(item) for item in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            key_low = key_str.lower()
            if (
                key_low in _SENSITIVE_DICT_KEYS
                or key_low.endswith(("_secret", "_password", "_api_key", "_token"))
            ) and isinstance(v, str) and v:
                out[key_str] = "[REDACTED]"
            else:
                out[key_str] = redact_payload(v)
        return out
    return value


def _read_text_bounded(path: Path, max_bytes: int) -> str | None:
    """Read a regular, non-symlink file up to max_bytes without following symlinks."""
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
            if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
                return None
            raw = fh.read(max_bytes + 1)
    except OSError:
        return None
    if len(raw) > max_bytes:
        return None
    return raw.decode("utf-8", errors="replace")


def _extract_fleet_fields(obj: dict[str, Any]) -> dict[str, Any]:
    """Extract optional redacted FritNet fleet metadata fields when present."""
    fleet: dict[str, Any] = {}
    src_node = obj.get("source_node")
    if isinstance(src_node, str) and src_node.strip():
        fleet["source_node"] = redact_secrets(src_node.strip())[:64]
    active_model = obj.get("active_model")
    if isinstance(active_model, str):
        stripped_model = active_model.strip()
        if stripped_model:
            fleet["active_model"] = redact_secrets(stripped_model)[:80]
        elif active_model == "":
            fleet["active_model"] = ""
    raw_skills = obj.get("skill_refs")
    if isinstance(raw_skills, list):
        fleet["skill_refs"] = [
            redact_secrets(s)[:64]
            for s in raw_skills
            if isinstance(s, str) and s.strip()
        ][:16]
    hw_tier = obj.get("hardware_tier")
    if isinstance(hw_tier, int) and not isinstance(hw_tier, bool):
        fleet["hardware_tier"] = hw_tier
    return fleet


def _count_jsonl(path: Path, *, max_entries: int = 50) -> tuple[int, list[dict[str, Any]], list[dict[str, Any]]]:
    text = _read_text_bounded(path, MAX_JSONL_BYTES)
    if text is None:
        return 0, [], []
    count = 0
    recent: list[dict[str, Any]] = []
    entries: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                count += 1
                item_short: dict[str, Any] = {
                    "topic": redact_secrets(str(obj.get("topic") or "unknown"))[:120],
                    "anomaly_code": redact_secrets(str(obj.get("anomaly_code") or ""))[:80],
                    "source": redact_secrets(str(obj.get("source") or "unknown"))[:60],
                    "timestamp_utc": str(obj.get("timestamp_utc") or "")[:40],
                }
                fleet_fields = _extract_fleet_fields(obj)
                if fleet_fields:
                    item_short.update(fleet_fields)
                recent.append(item_short)
                if max_entries > 0:
                    avoided = obj.get("avoided_guess")
                    attempted = obj.get("attempted_action")
                    rec_update = obj.get("recommended_skill_update")
                    entries.append(
                        {
                            **item_short,
                            "component": redact_secrets(str(obj.get("component") or ""))[:120],
                            "model": str(obj.get("model") or "")[:60],
                            "what_was_unknown": redact_secrets(str(obj.get("what_was_unknown") or ""))[:300],
                            "avoided_guess": redact_secrets(str(avoided))[:240] if avoided else None,
                            "attempted_action": redact_secrets(str(attempted))[:200] if attempted else None,
                            "recommended_skill_update": redact_secrets(str(rec_update))[:300] if rec_update else None,
                        }
                    )
        except Exception:
            continue
    return count, recent[-6:], entries[-max_entries:] if max_entries > 0 else []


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
    esc_text = _read_text_bounded(escalation_file, MAX_JSON_BYTES)
    if esc_text is not None:
        try:
            esc = json.loads(esc_text)
            if isinstance(esc, dict):
                escalation_active = int(esc.get("unique_gap_count", 0)) > 0
                escalation_ts = esc.get("generated_utc")
                by_skill = esc.get("gaps_by_skill") or {}
                if isinstance(by_skill, dict):
                    escalation_skills = sorted(redact_secrets(str(k)) for k in by_skill.keys())[:8]
        except Exception:
            pass

    threshold = None
    target = None
    cfg_text = _read_text_bounded(config_file, MAX_JSON_BYTES)
    if cfg_text is not None:
        try:
            cfg = json.loads(cfg_text)
            ai_cfg = cfg.get("ai_advisor") if isinstance(cfg, dict) else None
            if isinstance(ai_cfg, dict):
                if "knowledge_gap_escalate_threshold" in ai_cfg:
                    threshold = int(ai_cfg["knowledge_gap_escalate_threshold"])
                if "knowledge_gap_escalate_target" in ai_cfg:
                    target = redact_secrets(str(ai_cfg["knowledge_gap_escalate_target"]))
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


def _extract_json_from_output(out: str) -> Any | None:
    """Parse JSON from command stdout, safely stripping prefixed non-JSON log lines."""
    if not out or len(out) > MAX_CMD_OUTPUT_BYTES:
        return None
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        pass

    decoder = json.JSONDecoder()
    offset = 0
    last_obj: Any = None
    found = False
    for line in out.splitlines(keepends=True):
        stripped = line.lstrip()
        if stripped.startswith(("{", "[")):
            start_idx = offset + (len(line) - len(stripped))
            try:
                obj, end_idx = decoder.raw_decode(out, start_idx)
                if isinstance(obj, (dict, list)):
                    if not out[end_idx:].strip():
                        return obj
                    last_obj = obj
                    found = True
            except json.JSONDecodeError:
                pass
        offset += len(line)
    return last_obj if found else None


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
        return _extract_json_from_output(out)
    except Exception:
        return None


def sanitize_advice(items: Any) -> list[dict[str, Any]]:
    if not isinstance(items, list):
        return []
    cleaned: list[dict[str, Any]] = []
    for item in items[:25]:
        if not isinstance(item, dict):
            continue
        anom = item.get("anomaly") if isinstance(item.get("anomaly"), dict) else {}
        adv = item.get("advice") if isinstance(item.get("advice"), dict) else {}
        risk_level = str(adv.get("risk_level") or item.get("risk_level") or item.get("severity") or "unknown").lower()
        root_cause = redact_secrets(
            str(adv.get("root_cause") or item.get("root_cause") or item.get("summary") or anom.get("description") or "")
        )[:240]
        component = redact_secrets(str(anom.get("component") or item.get("component") or ""))[:120]
        code = redact_secrets(str(anom.get("code") or item.get("code") or ""))[:64]
        description = redact_secrets(str(anom.get("description") or item.get("description") or ""))[:240]
        verdict = redact_secrets(str(adv.get("verdict") or item.get("verdict") or ""))[:64]
        confidence = adv.get("confidence", item.get("confidence"))
        raw_cmds = adv.get("remediation_commands") or item.get("remediation_commands") or []
        cmds = [redact_secrets(str(c))[:180] for c in raw_cmds[:6]] if isinstance(raw_cmds, list) else []
        cleaned.append(
            {
                "index": item.get("index"),
                "status": item.get("status", "pending"),
                "severity": risk_level if risk_level != "unknown" else str(item.get("severity", "info")),
                "risk_level": risk_level,
                "verdict": verdict,
                "confidence": confidence,
                "timestamp": item.get("timestamp"),
                "root_cause": root_cause,
                "component": component,
                "code": code,
                "description": description,
                "remediation_commands": cmds,
                "proposed_fix": "; ".join(cmds) if cmds else "",
            }
        )
    return cleaned


def collect_snapshot(sentinel_bin: Path = SENTINEL_BIN) -> dict[str, Any]:
    now = time.time()
    if not sentinel_bin.is_file():
        return redact_payload(
            {
                "collected_at": now,
                "bridge_version": "1.0.0",
                "error": f"{sentinel_bin} not found",
                "status": None,
                "advice": [],
                "ledger": None,
            }
        )

    status_data = run_json_cmd([str(sentinel_bin), "status", "--json"])
    advice_raw = run_json_cmd([str(sentinel_bin), "advice", "--json"])
    ledger_data = run_json_cmd([str(sentinel_bin), "verify-ledger", "--json"])

    snapshot = {
        "collected_at": now,
        "bridge_version": "1.1.0",
        "status": status_data if isinstance(status_data, dict) else None,
        "advice": sanitize_advice(advice_raw),
        "ledger": ledger_data if isinstance(ledger_data, dict) else None,
        "knowledge_gaps": collect_knowledge_gap_bridge_metrics(),
    }
    return redact_payload(snapshot)


def write_atomic(path: Path, payload: dict[str, Any], mode: int = 0o644, uid: int | None = None, gid: int | None = None) -> None:
    path = Path(path)
    if path.is_symlink():
        raise ValueError(f"Refusing symlinked snapshot output path: {path}")
    sanitized = redact_payload(payload)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".snapshot.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(sanitized, fh, indent=2)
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
