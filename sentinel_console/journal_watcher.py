"""Live journalctl watcher and structured event parser for Sentinel Stack units."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import threading
import time
from typing import Any, Callable

from .storage import ESCALATE_TO_CLOUD_TRUE_RE, TelemetryStore, extract_event_tags

ANOMALY_COUNT_RE = re.compile(r"detected\s+(\d+)\s+anomal", re.IGNORECASE)
ANOMALY_ITEM_RE = re.compile(
    r"\[Anomaly\s+(\d+)/(\d+)\]\s+\[([A-Z]+)\]\s+([A-Z0-9_]+)\s*\(([^)]+)\):\s*(.*)",
    re.IGNORECASE,
)
WEBSITE_OK_RE = re.compile(r"\[OK\]\s+Integrity verified\s*\(([^)]+)\)", re.IGNORECASE)
SENTINEL_PREFIX_RE = re.compile(r"^\[[^\]]+\]\s+\[[^\]]+\]\s+\[([A-Z]+)\]\s+(.*)$")
AI_COOLDOWN_INIT_RE = re.compile(r"ai advisor initialized successfully.*cooldown:\s*(disabled|(\d+)s)", re.IGNORECASE)
AI_DIAG_PROVIDER_RE = re.compile(r"Provider:\s*([^\s|\[]+)", re.IGNORECASE)
AI_DIAG_VERDICT_RE = re.compile(r"Verdict:\s*([A-Z0-9_]+)", re.IGNORECASE)
AI_DIAG_RISK_RE = re.compile(r"Risk:\s*([A-Z]+)", re.IGNORECASE)
OLLAMA_GIN_RE = re.compile(
    r"^\[GIN\]\s+[^|]+\|\s*(\d{3})\s*\|\s*([^|]+?)\s*\|\s*[^|]+\|\s*([A-Z]+)\s+\"([^\"]+)\"",
)


def _parse_ollama_log_line(msg: str, ts: float, cursor: str | None = None) -> dict[str, Any] | None:
    """Parse high-signal ollama.service journal lines while filtering polling and llama.cpp noise."""
    low = msg.lower()

    # Drop high-frequency console polling & low-level GGML/llama.cpp slot noise
    if (
        '"/api/tags"' in low
        or '"/api/ps"' in low
        or '"/api/version"' in low
        or '"/api/show"' in low
        or ('head' in low and '"/"' in low)
        or low.startswith(("slot ", "sched_graph_realloc:", "srv  update_slots:", "srv          stop:", "ggml_", "llama_"))
        or "model_recommendations.go" in low
    ):
        return None

    severity = "info"
    category = "ollama"
    title = "Ollama Engine"
    details: dict[str, Any] = {"raw_level": "INFO"}

    gm = OLLAMA_GIN_RE.match(msg)
    if gm:
        code = int(gm.group(1))
        latency = gm.group(2).strip()
        method = gm.group(3).upper()
        endpoint = gm.group(4)
        details["http_status"] = code
        details["latency"] = latency
        details["endpoint"] = f"{method} {endpoint}"

        if endpoint in ("/api/chat", "/api/generate", "/api/embed", "/api/embeddings", "/v1/chat/completions"):
            if code >= 500:
                severity = "alert"
                title = f"Ollama Inference Error (HTTP {code})"
            elif code >= 400:
                severity = "warn"
                title = f"Ollama Request Warning (HTTP {code})"
            else:
                severity = "ok"
                title = f"Ollama Inference ({endpoint}, {latency})"
        elif endpoint in ("/api/create", "/api/pull", "/api/delete", "/api/copy"):
            if code >= 400:
                severity = "warn" if code < 500 else "alert"
                title = f"Ollama Model Operation Failed (HTTP {code})"
            else:
                severity = "ok"
                title = f"Ollama Model Operation ({method} {endpoint})"
        else:
            return None
    elif any(k in low for k in ("started ollama.service", "stopped ollama.service", "starting ollama.service", "stopping ollama.service")):
        severity = "warn" if "stopped ollama" in low else "info"
        title = "Ollama Service Lifecycle"
    elif any(k in low for k in ("level=error", "out of memory", "cuda error", "oom", "failed to load", "runner process has terminated")):
        severity = "alert"
        title = "Ollama Engine Error"
        details["raw_level"] = "ERROR"
    elif "level=warn" in low or ("vram" in low and ("insufficient" in low or "fallback" in low)):
        severity = "warn"
        title = "Ollama Engine Warning"
        details["raw_level"] = "WARNING"
    else:
        return None

    details["tags"] = extract_event_tags(
        source="ollama",
        category=category,
        title=title,
        message=msg,
        details=details,
    )
    dedup_basis = cursor or f"ollama|{int(ts)}|{msg}"
    dedup_key = hashlib.sha256(dedup_basis.encode("utf-8", errors="ignore")).hexdigest()[:28]

    return {
        "ts": ts,
        "source": "ollama",
        "severity": severity,
        "category": category,
        "title": title,
        "message": msg,
        "details": details,
        "dedup_key": dedup_key,
    }


def parse_sentinel_log_line(
    raw_message: str,
    source: str,
    ts: float,
    cursor: str | None = None,
) -> dict[str, Any] | None:
    """Classify a journal line from sentinel-healer, website-sentinel, or ollama into a structured event."""
    msg = (raw_message or "").strip()
    if not msg:
        return None

    if source == "ollama":
        return _parse_ollama_log_line(msg, ts=ts, cursor=cursor)

    # Skip noisy sleep heartbeats from filling the running report feed
    if "Sleeping for " in msg and "inotify active" in msg:
        return None

    # Clean Sentinel Healer log prefix if present
    level = "INFO"
    body = msg
    m = SENTINEL_PREFIX_RE.match(msg)
    if m:
        level = m.group(1).upper()
        body = m.group(2).strip()
        if level in ("AI_REPORT", "CLAM_RESULT", "CLAM", "TASK", "HANDSHAKE", "CLOUD_PROXY"):
            body = f"[{level}] {body}"
            level = "INFO"

    severity = "info"
    category = "daemon"
    title = "Sentinel Activity"
    details: dict[str, Any] = {"raw_level": level}

    low = body.lower()
    msg_low = msg.lower()

    if source == "website-sentinel":
        category = "website"
        if (
            "starting website-sentinel" in low
            or "finished website-sentinel" in low
            or ("consumed " in low and "cpu time" in low)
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
        # Check Fritnet Host Hive before generic sentinel-healer heuristics so
        # [AI_REPORT] summaries mentioning "detected" or "anomaly" are never swallowed.
        if source == "fritnet-hive" or "[fritnet-host-hive]" in low or "[fritnet-host-hive]" in msg_low:
            category = "hive"
            if "[ai_report]" in low:
                nm = re.search(r"\bnode=([^\s]+)", body, re.IGNORECASE)
                rm = re.search(r"\brisk=([^\s]+)", body, re.IGNORECASE)
                vm = re.search(r"\bverdict=([^\s]+)", body, re.IGNORECASE)
                sm = re.search(r"\bskills=([^\s]*)", body, re.IGNORECASE)
                qm = re.search(r"\bquestions=(\d+)", body, re.IGNORECASE)
                summ_m = re.search(r"\bsummary=(.*)$", body, re.IGNORECASE)

                node = nm.group(1) if nm else "unknown"
                risk = (rm.group(1) if rm else "low").lower()
                verdict = vm.group(1) if vm else ""
                skills_raw = sm.group(1) if sm else ""
                skills_list = [s.strip() for s in skills_raw.split(",") if s.strip() and s.strip().lower() != "none"]

                severity = "alert" if risk in ("high", "critical") else ("warn" if risk == "medium" else "ok")
                title = f"Peer AI Report ({node}): {risk.upper()}"
                details.update(
                    {
                        "raw_level": level,
                        "hive_event": "ai_report",
                        "node_id": node,
                        "risk_level": risk,
                        "verdict": verdict,
                        "skill_refs": skills_list,
                        "ai_engine": "gemma",
                    }
                )
                if qm:
                    details["questions_count"] = int(qm.group(1))
                if summ_m:
                    details["summary"] = summ_m.group(1).strip()
            elif "[clam_result]" in low:
                nm = re.search(r"\bnode=([^\s]+)", body, re.IGNORECASE)
                stm = re.search(r"\bstatus=([^\s]+)", body, re.IGNORECASE)
                scm = re.search(r"\bscanner=([^\s]+)", body, re.IGNORECASE)
                infm = re.search(r"\binfected=(\d+)", body, re.IGNORECASE)
                quarm = re.search(r"\bquarantined=(\d+)", body, re.IGNORECASE)

                node = nm.group(1) if nm else "unknown"
                status = (stm.group(1) if stm else "unknown").lower()
                scanner = scm.group(1) if scm else "clamav"
                infected = int(infm.group(1)) if infm else 0
                quarantined = int(quarm.group(1)) if quarm else 0

                severity = "alert" if (status == "infected" or infected > 0) else ("warn" if status == "error" else "ok")
                title = f"ClamAV Result ({node}): {status.upper()}"
                details.update(
                    {
                        "raw_level": level,
                        "hive_event": "clam_result",
                        "node_id": node,
                        "clam_status": status,
                        "scanner": scanner,
                        "infected_count": infected,
                        "quarantined_count": quarantined,
                    }
                )
            elif "[cloud_proxy]" in low:
                severity = "warn"
                title = "Hive Host Cloud AI Proxy"
            elif "[clam]" in low:
                infm = re.search(r"\binfected=(\d+)", body, re.IGNORECASE)
                infected = int(infm.group(1)) if infm else (0 if "infected=0" in low else 1)
                if infected > 0:
                    severity = "alert"
                    title = "Hive ClamAV Detection"
                else:
                    severity = "ok"
                    title = "Hive ClamAV Scan Clean"
            elif "[task]" in low:
                severity = "info"
                title = "Hive Team Task Result"
            elif "[handshake]" in low:
                severity = "info"
                title = "Hive Client Check-In"
            else:
                severity = "info"
                title = "Fritnet Host Hive"
        else:
            # sentinel-healer.service
            am_item = ANOMALY_ITEM_RE.match(body)
            if am_item:
                item_sev = am_item.group(3).upper()
                item_code = am_item.group(4).upper()
                item_comp = am_item.group(5)
                severity = "alert" if item_sev == "CRITICAL" else "warn"
                category = "anomaly"
                title = f"Anomaly: {item_code}"
                details["anomaly_code"] = item_code
                details["anomaly_severity"] = item_sev
                details["component"] = item_comp
                if item_code.startswith("EDR_") or "edr_" in item_comp.lower():
                    details["edr_event"] = True
            elif "real-time kernel edr event detected" in low or ("inotify" in low and "detected" in low):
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
            elif "[knowledge gap escalation]" in low:
                severity = "warn"
                category = "knowledge_gap"
                title = "Knowledge-Gap Agent Escalation"
                details["gap_escalation"] = True
                details["agent_escalation"] = True
            elif "[knowledge gap]" in low:
                severity = "info"
                category = "knowledge_gap"
                title = "Knowledge Gap Recorded"
                details["knowledge_gap"] = True
            elif (
                "auto-escalating" in low
                or ("cloud escalation" in low and ("backoff" in low or "daily cloud cap" in low or "qualifies" in low))
                or ("escalating" in low and ("gemini" in low or "cloud" in low or "agent" in low))
            ):
                category = "escalation"
                details["agent_escalation"] = True
                if "backoff" in low:
                    severity = "info"
                    title = "Cloud Escalation Backoff (Gemini)"
                elif "daily cloud cap" in low:
                    severity = "warn"
                    title = "Gemini Cloud Escalation Cap Reached"
                else:
                    severity = "warn"
                    title = "AI Cloud Escalation (Gemini)"
                if "gemini" in low or "cloud" in low:
                    details["ai_engine"] = "gemini"
            elif "[ai advisor diagnosis]" in low:
                category = "ai_advisor"
                pm = AI_DIAG_PROVIDER_RE.search(body)
                vm = AI_DIAG_VERDICT_RE.search(body)
                rm = AI_DIAG_RISK_RE.search(body)
                provider = pm.group(1) if pm else ""
                verdict = vm.group(1).upper() if vm else ""
                risk = rm.group(1).upper() if rm else ""
                if provider:
                    details["model"] = provider
                if verdict:
                    details["verdict"] = verdict
                if risk:
                    details["risk_level"] = risk
                if "gemini" in provider.lower() or "cloud fallback (gemini)" in low:
                    details["ai_engine"] = "gemini"
                    engine_label = "Gemini Cloud"
                elif "gemma" in provider.lower() or "gemma" in low:
                    details["ai_engine"] = "gemma"
                    engine_label = f"Gemma ({provider})" if provider else "Gemma Local"
                else:
                    engine_label = provider or "Hybrid AI"
                title = f"AI Diagnosis: {engine_label}" + (f" [{verdict}]" if verdict else "")
                if risk == "CRITICAL" or verdict == "MALICIOUS":
                    severity = "alert"
                elif verdict == "BENIGN_OS_ACTIVITY":
                    severity = "ok"
                else:
                    severity = "warn"
                if ESCALATE_TO_CLOUD_TRUE_RE.search(body):
                    details["agent_escalation"] = True
                    details["escalation_requested"] = True
            elif any(k in low for k in ("ai advisor", "ollama", "gemini", "gemma", "pending_advice")):
                category = "ai_advisor"
                if "gemini" in low and any(k in low for k in ("failed", "error", "not initialized", "unavailable")):
                    severity = "alert" if level in ("ERROR", "CRITICAL") else "warn"
                    title = "Gemini API Consultation Issue"
                    details["ai_engine"] = "gemini"
                elif "ollama" in low and any(k in low for k in ("http error", "unreachable", "failed", "empty message", "timed out")):
                    severity = "warn" if level != "ERROR" else "alert"
                    title = "Ollama Consultation Issue"
                    details["ai_engine"] = "ollama"
                elif "consulting local ollama" in low:
                    severity = "info"
                    title = "Consulting Local Ollama (Gemma)"
                    details["ai_engine"] = "gemma" if "gemma" in low else "ollama"
                elif "autonomously applied config rule" in low:
                    severity = "ok"
                    title = "AI Autonomous Config Rule Applied"
                elif "autonomous remediation authorized" in low:
                    severity = "info"
                    title = "AI Autonomous Remediation Authorized"
                elif "blocked unsafe" in low:
                    severity = "warn"
                    title = "AI Validator Blocked Unsafe Action"
                elif "pending_advice" in low:
                    severity = "info"
                    title = "Pending AI Advice Updated"
                elif "ai advisor initialized successfully" in low:
                    severity = "info"
                    title = "AI Advisor Initialized"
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
                else:
                    severity = "alert" if level in ("ERROR", "CRITICAL") else ("info" if level == "INFO" else "warn")
                    title = "Hybrid AI Advisor"
            elif any(k in low for k in ("quarantin", "terminated", "killed", "restored", "rollback", "remediat", "restoring clean")):
                if "completed successfully" in low or "successfully recovered" in low:
                    severity = "ok"
                    title = "Remediation Completed"
                else:
                    severity = "warn" if level not in ("ERROR", "ERR", "CRITICAL") else "alert"
                    title = "Automated Remediation"
                category = "remediation"
            elif any(k in low for k in ("vaulted clean backup", "vault backup", "forensic ledger", "sha-256 file baseline")):
                severity = "alert" if level in ("ERROR", "ERR", "CRITICAL") else ("warn" if level == "WARNING" else "ok")
                category = "vault_ledger"
                title = "Vault & Forensic Ledger"
            elif any(k in low for k in ("off-box", "telegram", "webhook", "ntfy", "syslog")):
                severity = "info" if level == "INFO" else "warn"
                category = "alerting"
                title = "Off-Box Alerting"
            elif level in ("ERROR", "ERR", "CRITICAL"):
                severity = "alert"
                category = "error"
                title = "Sentinel Error"
            elif level == "WARNING":
                severity = "warn"
                category = "warning"
                title = "Sentinel Warning"

    details["tags"] = extract_event_tags(
        source=source,
        category=category,
        title=title,
        message=body,
        details=details,
    )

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
        self._procs_lock = threading.Lock()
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
        self._backfill(["journalctl", "-u", "ollama.service", "-n", "120", "-o", "json", "--no-pager"], "ollama")
        self._backfill(["journalctl", "-u", "fritnet-host-hive.service", "-n", "60", "-o", "json", "--no-pager"], "fritnet-hive")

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
        t3 = threading.Thread(
            target=self._follow_loop,
            args=(["journalctl", "-u", "ollama.service", "-f", "-n", "0", "-o", "json"], "ollama"),
            daemon=True,
            name="journal-ollama",
        )
        t4 = threading.Thread(
            target=self._follow_loop,
            args=(["journalctl", "-u", "fritnet-host-hive.service", "-f", "-n", "0", "-o", "json"], "fritnet-hive"),
            daemon=True,
            name="journal-fritnet-hive",
        )
        self._threads = [t1, t2, t3, t4]
        for t in self._threads:
            t.start()

    def stop(self) -> None:
        self._stop.set()
        with self._procs_lock:
            procs = list(self._procs)
        for proc in procs:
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
        consecutive_failures = 0
        while not self._stop.is_set():
            proc: subprocess.Popen[str] | None = None
            lines_seen = 0
            failed = False
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    bufsize=1,
                )
                with self._procs_lock:
                    self._procs.append(proc)
                assert proc.stdout is not None
                for line in proc.stdout:
                    if self._stop.is_set():
                        break
                    lines_seen += 1
                    consecutive_failures = 0
                    self._handle_json_line(line, source=source, live=True)
                if not self._stop.is_set():
                    rc = proc.poll()
                    if rc is None:
                        try:
                            rc = proc.wait(timeout=2)
                        except Exception:
                            rc = -1
                    if rc != 0 or lines_seen == 0:
                        failed = True
            except Exception:
                failed = True
            finally:
                if proc is not None:
                    try:
                        proc.terminate()
                        proc.wait(timeout=2)
                    except Exception:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                    with self._procs_lock:
                        if proc in self._procs:
                            self._procs.remove(proc)
            if not self._stop.is_set():
                if failed:
                    consecutive_failures += 1
                    wait_s = min(60.0, 3.0 * (2 ** min(consecutive_failures - 1, 5)))
                else:
                    consecutive_failures = 0
                    wait_s = 3.0
                self._stop.wait(wait_s)
