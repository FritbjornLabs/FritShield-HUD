"""Live journalctl watcher and structured event parser for Sentinel Stack units."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import threading
import time
from typing import Any, Callable

from .storage import TelemetryStore

ANOMALY_COUNT_RE = re.compile(r"detected\s+(\d+)\s+anomal", re.IGNORECASE)
WEBSITE_OK_RE = re.compile(r"\[OK\]\s+Integrity verified\s*\(([^)]+)\)", re.IGNORECASE)
SENTINEL_PREFIX_RE = re.compile(r"^\[[^\]]+\]\s+\[[^\]]+\]\s+\[([A-Z]+)\]\s+(.*)$")
AI_COOLDOWN_INIT_RE = re.compile(r"ai advisor initialized successfully.*cooldown:\s*(disabled|(\d+)s)", re.IGNORECASE)


def parse_sentinel_log_line(
    raw_message: str,
    source: str,
    ts: float,
    cursor: str | None = None,
) -> dict[str, Any] | None:
    """Classify a journal line from sentinel-healer or website-sentinel into a structured event."""
    msg = (raw_message or "").strip()
    if not msg:
        return None

    # Skip noisy sleep heartbeats from filling the running report feed
    if "Sleeping for " in msg and "inotify active" in msg:
        return None

    # Clean Sentinel Healer log prefix if present
    level = "INFO"
    body = msg
    m = re.match(r"^\[[^\]]+\]\s+\[[^\]]+\]\s+\[([A-Z]+)\]\s+(.*)$", msg)
    if m:
        level = m.group(1).upper()
        body = m.group(2).strip()

    severity = "info"
    category = "daemon"
    title = "Sentinel Activity"
    details: dict[str, Any] = {"raw_level": level}

    low = body.lower()

    if source == "website-sentinel":
        category = "website"
        if (
            "starting website-sentinel" in low
            or "finished website-sentinel" in low
            or "consumed " in low and "cpu time" in low
            or "deactivated successfully" in low
            or "succeeded." in low
        ):
            return None
        if "[ok]" in low or "integrity verified" in low:
            severity = "ok"
            title = "Website Integrity Verified"
            wm = WEBSITE_OK_RE.search(body)
            if wm:
                details["summary"] = wm.group(1)
            details["scan_completed"] = True
        elif any(k in low for k in ("alert", "tamper", "modified", "malware", "error", "failed", "critical")):
            severity = "alert"
            title = "Website Sentinel Alert"
            details["anomalies"] = 1
        else:
            severity = "info"
            title = "Website Sentinel"
    else:
        # sentinel-healer.service
        if "real-time kernel edr event detected" in low or "inotify" in low and "detected" in low:
            severity = "warn"
            category = "edr"
            title = "Kernel EDR Real-Time Trigger"
            details["edr_event"] = True
        elif "all checks nominal (healthy)" in low:
            severity = "ok"
            category = "scan"
            title = "Host Sweep Nominal (HEALTHY)"
            details["scan_completed"] = True
        elif "detected" in low and "anomal" in low:
            am = ANOMALY_COUNT_RE.search(body)
            count = int(am.group(1)) if am else 1
            severity = "warn" if count < 5 else "alert"
            category = "anomaly"
            title = f"{count} Anomal{'y' if count == 1 else 'ies'} Detected"
            details["anomalies"] = count
            details["scan_completed"] = True
        elif "starting local system sentinel" in low:
            severity = "info"
            category = "scan"
            title = "Host & EDR Sweep Started"
        elif any(k in low for k in ("quarantin", "terminated", "killed", "restored", "rollback", "remediat")):
            if "completed successfully" in low:
                severity = "ok"
                title = "Remediation Completed"
            else:
                severity = "warn" if level != "ERROR" else "alert"
                title = "Automated Remediation"
            category = "remediation"
        elif "[knowledge gap escalation]" in low:
            severity = "warn"
            category = "knowledge_gap"
            title = "Knowledge-Gap Escalation Triggered"
            details["gap_escalation"] = True
        elif "[knowledge gap]" in low:
            severity = "info"
            category = "knowledge_gap"
            title = "Knowledge Gap Recorded"
            details["knowledge_gap"] = True
        elif any(k in low for k in ("ai advisor", "ollama", "gemini", "pending_advice", "escalat")):
            severity = "info" if level == "INFO" else "warn"
            category = "ai_advisor"
            title = "Hybrid AI Advisor"
            cm = AI_COOLDOWN_INIT_RE.search(body)
            if cm:
                cd_token = cm.group(1).lower()
                if cd_token == "disabled":
                    details["ai_cooldown_enabled"] = False
                    details["ai_cooldown_seconds"] = 0
                else:
                    cd_secs = int(cm.group(2))
                    details["ai_cooldown_enabled"] = cd_secs > 0
                    details["ai_cooldown_seconds"] = cd_secs
        elif any(k in low for k in ("off-box", "telegram", "webhook", "ntfy", "syslog")):
            severity = "info" if level == "INFO" else "warn"
            category = "alerting"
            title = "Off-Box Alerting"
        elif level in ("ERROR", "CRITICAL"):
            severity = "alert"
            category = "error"
            title = "Sentinel Error"
        elif level == "WARNING":
            severity = "warn"
            category = "warning"
            title = "Sentinel Warning"

    dedup_basis = cursor or f"{source}|{int(ts)}|{body}"
    dedup_key = hashlib.sha256(dedup_basis.encode("utf-8", errors="ignore")).hexdigest()[:28]

    return {
        "ts": ts,
        "source": source,
        "severity": severity,
        "category": category,
        "title": title,
        "message": body,
        "details": details,
        "dedup_key": dedup_key,
    }


class JournalWatcher:
    """Follows sentinel-healer and website-sentinel systemd journals in background threads."""

    def __init__(
        self,
        store: TelemetryStore,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.store = store
        self.on_event = on_event
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._procs: list[subprocess.Popen[str]] = []
        self._pulse_lock = threading.Lock()
        self._pending_pulse = {"anomalies_seen": 0, "edr_events": 0, "scans_seen": 0}
        self._summary_lock = threading.Lock()
        self._summary: dict[str, Any] = {
            "last_healer_status": "UNKNOWN",
            "last_healer_ts": None,
            "last_healer_message": "",
            "last_website_status": "UNKNOWN",
            "last_website_ts": None,
            "last_website_message": "",
            "last_edr_ts": None,
            "total_edr_triggers_session": 0,
            "ai_cooldown_enabled": None,
            "ai_cooldown_seconds": None,
            "ai_cooldown_ts": None,
            "session_knowledge_gaps": 0,
            "last_gap_ts": None,
            "last_gap_escalation_ts": None,
            "last_gap_escalation_message": "",
        }

    def start(self) -> None:
        # Backfill recent journal history once synchronously (fast) so UI immediately has rich reports
        self._backfill(["journalctl", "-u", "sentinel-healer.service", "-n", "120", "-o", "json", "--no-pager"], "sentinel-healer")
        self._backfill(["journalctl", "--user", "-u", "website-sentinel.service", "-n", "60", "-o", "json", "--no-pager"], "website-sentinel")

        # Start live followers
        t1 = threading.Thread(
            target=self._follow_loop,
            args=(["journalctl", "-u", "sentinel-healer.service", "-f", "-n", "0", "-o", "json"], "sentinel-healer"),
            daemon=True,
            name="journal-sentinel-healer",
        )
        t2 = threading.Thread(
            target=self._follow_loop,
            args=(["journalctl", "--user", "-u", "website-sentinel.service", "-f", "-n", "0", "-o", "json"], "website-sentinel"),
            daemon=True,
            name="journal-website-sentinel",
        )
        self._threads = [t1, t2]
        for t in self._threads:
            t.start()

    def stop(self) -> None:
        self._stop.set()
        for proc in list(self._procs):
            try:
                proc.terminate()
            except Exception:
                pass

    def consume_pulse(self) -> dict[str, int]:
        with self._pulse_lock:
            out = dict(self._pending_pulse)
            self._pending_pulse = {"anomalies_seen": 0, "edr_events": 0, "scans_seen": 0}
            return out

    def get_summary(self) -> dict[str, Any]:
        with self._summary_lock:
            return dict(self._summary)

    def _handle_json_line(self, line: str, source: str, live: bool) -> None:
        line = line.strip()
        if not line:
            return
        try:
            obj = json.loads(line)
        except Exception:
            return
        msg = obj.get("MESSAGE")
        if isinstance(msg, list):
            try:
                msg = bytes(msg).decode("utf-8", errors="replace")
            except Exception:
                msg = ""
        if not isinstance(msg, str):
            return

        rt_usec = obj.get("__REALTIME_TIMESTAMP")
        ts = int(rt_usec) / 1_000_000.0 if rt_usec and str(rt_usec).isdigit() else time.time()
        cursor = obj.get("__CURSOR")

        parsed = parse_sentinel_log_line(msg, source=source, ts=ts, cursor=cursor)
        if not parsed:
            return

        self._update_summary(parsed, live=live)

        stored = self.store.add_event(
            ts=parsed["ts"],
            source=parsed["source"],
            severity=parsed["severity"],
            category=parsed["category"],
            title=parsed["title"],
            message=parsed["message"],
            details=parsed["details"],
            dedup_key=parsed["dedup_key"],
        )
        if stored and live:
            details = parsed["details"]
            with self._pulse_lock:
                if details.get("anomalies"):
                    self._pending_pulse["anomalies_seen"] += int(details["anomalies"])
                if details.get("edr_event"):
                    self._pending_pulse["edr_events"] += 1
                if details.get("scan_completed"):
                    self._pending_pulse["scans_seen"] += 1
            if self.on_event:
                self.on_event(stored)

    def _update_summary(self, parsed: dict[str, Any], live: bool) -> None:
        src = parsed["source"]
        cat = parsed["category"]
        ts = parsed["ts"]
        with self._summary_lock:
            if src == "sentinel-healer":
                if cat == "knowledge_gap":
                    if parsed.get("details", {}).get("gap_escalation"):
                        if self._summary["last_gap_escalation_ts"] is None or ts >= self._summary["last_gap_escalation_ts"]:
                            self._summary["last_gap_escalation_ts"] = ts
                            self._summary["last_gap_escalation_message"] = parsed["message"]
                    else:
                        if self._summary["last_gap_ts"] is None or ts >= self._summary["last_gap_ts"]:
                            self._summary["last_gap_ts"] = ts
                        self._summary["session_knowledge_gaps"] += 1
                if cat == "ai_advisor" and "ai_cooldown_enabled" in parsed.get("details", {}):
                    if self._summary["ai_cooldown_ts"] is None or ts >= self._summary["ai_cooldown_ts"]:
                        self._summary["ai_cooldown_ts"] = ts
                        self._summary["ai_cooldown_enabled"] = bool(parsed["details"]["ai_cooldown_enabled"])
                        self._summary["ai_cooldown_seconds"] = int(parsed["details"].get("ai_cooldown_seconds", 0))
                if cat == "edr":
                    if self._summary["last_edr_ts"] is None or ts >= self._summary["last_edr_ts"]:
                        self._summary["last_edr_ts"] = ts
                    if live:
                        self._summary["total_edr_triggers_session"] += 1
                elif cat in ("scan", "anomaly"):
                    if self._summary["last_healer_ts"] is None or ts >= self._summary["last_healer_ts"]:
                        self._summary["last_healer_ts"] = ts
                        self._summary["last_healer_message"] = parsed["message"]
                        if parsed["severity"] == "ok":
                            self._summary["last_healer_status"] = "HEALTHY"
                        elif cat == "anomaly":
                            self._summary["last_healer_status"] = f"ANOMALIES ({parsed['details'].get('anomalies', 1)})"
            elif src == "website-sentinel":
                if parsed["severity"] in ("ok", "warn", "alert"):
                    if self._summary["last_website_ts"] is None or ts >= self._summary["last_website_ts"]:
                        self._summary["last_website_ts"] = ts
                        self._summary["last_website_message"] = parsed["message"]
                        self._summary["last_website_status"] = "VERIFIED" if parsed["severity"] == "ok" else "ALERT"

    def _backfill(self, cmd: list[str], source: str) -> None:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
            if proc.returncode != 0:
                return
            for ln in proc.stdout.splitlines():
                self._handle_json_line(ln, source=source, live=False)
        except Exception:
            pass

    def _follow_loop(self, cmd: list[str], source: str) -> None:
        while not self._stop.is_set():
            proc: subprocess.Popen[str] | None = None
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    bufsize=1,
                )
                self._procs.append(proc)
                assert proc.stdout is not None
                for line in proc.stdout:
                    if self._stop.is_set():
                        break
                    self._handle_json_line(line, source=source, live=True)
            except Exception:
                pass
            finally:
                if proc is not None:
                    try:
                        proc.terminate()
                        proc.wait(timeout=2)
                    except Exception:
                        pass
                    if proc in self._procs:
                        self._procs.remove(proc)
            if not self._stop.is_set():
                self._stop.wait(3.0)
