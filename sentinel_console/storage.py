"""SQLite time-series telemetry and running event store for Sentinel Console."""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

ESCALATE_TO_CLOUD_TRUE_RE = re.compile(r"\"?escalate_to_cloud\"?\s*[:=]\s*true\b", re.IGNORECASE)


def extract_event_tags(
    *,
    source: str,
    category: str,
    title: str,
    message: str,
    details: dict[str, Any] | None = None,
) -> list[str]:
    """Derive canonical technician triage tags for an event across sources and AI engines."""
    det = details or {}
    action_id = str(det.get("action_id") or "")
    text = f"{title} {message} {action_id}".lower()
    tags: list[str] = []

    def add(tag: str) -> None:
        if tag not in tags:
            tags.append(tag)

    # Agent & Cloud Escalations (avoid false matches on '"escalate_to_cloud": false')
    if (
        det.get("gap_escalation")
        or det.get("agent_escalation")
        or det.get("escalation_requested")
        or category == "escalation"
        or "[knowledge gap escalation]" in text
        or "auto-escalat" in text
        or "cloud escalation" in text
        or "escalate gaps" in text
        or "escalate-gaps" in text
        or "escalate advice" in text
        or "escalate-advice" in text
        or "agent handoff" in text
        or "handoff packet" in text
        or bool(ESCALATE_TO_CLOUD_TRUE_RE.search(text))
    ):
        add("escalation")

    # AI engines: Gemini (Cloud), Gemma (Local), Ollama
    if (
        det.get("ai_engine") == "gemini"
        or "gemini" in text
        or "cloud fallback (gemini)" in text
        or "cloud escalation" in text
        or ("daily cloud cap" in text and "reached" in text)
        or "escalate-gaps-cloud" in text
        or "escalate gaps -> cloud" in text
        or "--escalate cloud" in text
        or "cloud_skill_patch" in text
        or "escalate-advice" in text
    ):
        add("gemini")

    if (
        det.get("ai_engine") == "gemma"
        or "gemma" in text
        or "run-gemma-drills" in text
        or "rebuild-gemma-models" in text
        or "[ai_report]" in text
        or det.get("hive_event") == "ai_report"
    ):
        add("gemma")

    if source == "ollama" or category == "ollama" or "ollama" in text:
        add("ollama")

    if (
        category in ("ai_advisor", "escalation")
        or "ai advisor" in text
        or "pending_advice" in text
        or "ai cooldown" in text
    ):
        add("ai_advisor")

    if (
        category == "knowledge_gap"
        or det.get("knowledge_gap")
        or det.get("gap_escalation")
        or "knowledge gap" in text
        or "knowledge_gap" in text
        or "knowledgebank" in text
        or "from_gaps" in text
        or "escalate gaps" in text
        or "escalate-gaps" in text
        or "gemma drill" in text
        or "run-gemma-drills" in text
    ):
        add("knowledge_gap")

    if category != "scan" and (
        category == "edr"
        or det.get("edr_event")
        or "kernel edr" in text
        or "edr_" in text
        or "edr_inotify" in text
        or "edr_audit" in text
        or "auditd" in text
        or "inotify" in text
    ):
        add("edr")

    if category == "anomaly" or det.get("anomalies") or "[anomaly " in text:
        add("anomaly")

    if category == "remediation" or any(
        k in text
        for k in (
            "remediat",
            "quarantin",
            "rollback",
            "restoring clean",
            "blocked unsafe",
            "autonomously applied config rule",
        )
    ):
        add("remediation")

    if source == "website-sentinel" or category == "website" or "website-sentinel" in text or "website sentinel" in text:
        add("website")

    if "usbguard" in text or "unauthorized peripheral" in text or "allowed_usb_ids" in text:
        add("usb")

    if category != "scan" and any(
        k in text
        for k in ("ufw", "iptables", "ip6tables", "listening_port", "listening port", "network share", "samba", "firewall")
    ):
        add("network")

    if (
        source == "fritnet-hive"
        or category == "hive"
        or "[fritnet-host-hive]" in text
        or "[ai_report]" in text
        or "[clam_result]" in text
    ):
        add("hive")

    if (
        det.get("hive_event") == "clam_result"
        or "[clam_result]" in text
        or any(k in text for k in ("clamav", "clamd", "freshclam", "malware", "rootkit", "virus"))
    ):
        add("malware")

    if category == "vault_ledger" or any(
        k in text
        for k in ("vault", "forensic ledger", "forensic_ledger", "golden-master", "verify-ledger", "sha-256 file baseline")
    ):
        add("vault_ledger")

    if category == "alerting" or any(k in text for k in ("off-box", "telegram", "webhook", "ntfy", "syslog", "test-alert")):
        add("alerting")

    if category == "scan":
        add("scan")

    if category in ("daemon", "monitoring") or any(
        k in text
        for k in (
            "game mode",
            "loaded configuration",
            "enforcement mode active",
            "started sentinel-healer",
            "stopped sentinel-healer",
            "started ollama",
            "stopped ollama",
        )
    ):
        add("lifecycle")

    if source == "actions" or category == "operator":
        add("operator")

    return tags


def event_matches_filter(
    event: dict[str, Any],
    *,
    source: str | None = None,
    category: str | None = None,
    severity: str | None = None,
    search: str | None = None,
) -> bool:
    """Evaluate combined technician filters (source/AI engine, category, severity, and search) against an event."""
    details = event.get("details") if isinstance(event.get("details"), dict) else {}
    tags = details.get("tags")
    if not isinstance(tags, list) or not tags:
        tags = extract_event_tags(
            source=str(event.get("source") or ""),
            category=str(event.get("category") or ""),
            title=str(event.get("title") or ""),
            message=str(event.get("message") or ""),
            details=details,
        )
    tag_set = set(str(t) for t in tags)

    src_f = (source or "all").strip().lower()
    if src_f and src_f != "all":
        if src_f == "agent-escalations":
            if "escalation" not in tag_set:
                return False
        elif src_f == "gemini":
            if "gemini" not in tag_set:
                return False
        elif src_f == "gemma":
            if "gemma" not in tag_set:
                return False
        elif src_f == "ollama":
            if event.get("source") != "ollama" and "ollama" not in tag_set:
                return False
        elif src_f == "ai-advisor":
            if not (tag_set & {"ai_advisor", "escalation", "gemini", "gemma", "ollama", "knowledge_gap"}):
                return False
        elif src_f == "knowledge-gap":
            if "knowledge_gap" not in tag_set:
                return False
        else:
            if str(event.get("source") or "").lower() != src_f:
                return False

    cat_f = (category or "all").strip().lower()
    if cat_f and cat_f != "all":
        if cat_f == "ollama_engine":
            if event.get("source") != "ollama" and "ollama" not in tag_set:
                return False
        elif cat_f == "issues":
            if event.get("severity") not in ("warn", "alert") and event.get("category") not in ("error", "warning"):
                return False
        elif cat_f in (
            "hive",
            "escalation",
            "ai_advisor",
            "knowledge_gap",
            "edr",
            "anomaly",
            "remediation",
            "website",
            "usb",
            "network",
            "malware",
            "vault_ledger",
            "scan",
            "alerting",
            "lifecycle",
            "operator",
        ):
            if cat_f not in tag_set and str(event.get("category") or "").lower() != cat_f:
                return False
        else:
            if str(event.get("category") or "").lower() != cat_f and cat_f not in tag_set:
                return False

    sev_f = (severity or "all").strip().lower()
    if sev_f and sev_f != "all":
        ev_sev = str(event.get("severity") or "").lower()
        if sev_f == "warn_alert":
            if ev_sev not in ("warn", "alert"):
                return False
        elif sev_f == "non_ok":
            if ev_sev == "ok":
                return False
        elif ev_sev != sev_f:
            return False

    q = (search or "").strip().lower()
    if q:
        haystack = " ".join(
            [
                str(event.get("title") or ""),
                str(event.get("message") or ""),
                str(event.get("category") or ""),
                str(event.get("source") or ""),
                " ".join(tag_set),
            ]
        ).lower()
        if q not in haystack:
            return False

    return True


class TelemetryStore:
    """Thread-safe local SQLite store for timeline metrics and running activity reports."""

    def __init__(self, db_path: Path, retention_hours: int = 24) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.retention_seconds = max(3600, int(retention_hours) * 3600)
        self._lock = threading.Lock()
        self._last_prune = 0.0
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS metrics (
                    ts REAL PRIMARY KEY,
                    cpu_pct REAL NOT NULL,
                    load_1m REAL NOT NULL,
                    mem_pct REAL NOT NULL,
                    mem_used_mb REAL NOT NULL,
                    swap_pct REAL NOT NULL,
                    disk_pct REAL NOT NULL,
                    disk_read_kbs REAL NOT NULL,
                    disk_write_kbs REAL NOT NULL,
                    net_rx_kbs REAL NOT NULL,
                    net_tx_kbs REAL NOT NULL,
                    gpu_pct REAL,
                    gpu_mem_pct REAL,
                    gpu_temp_c REAL,
                    cpu_temp_c REAL,
                    anomalies_seen INTEGER NOT NULL DEFAULT 0,
                    edr_events INTEGER NOT NULL DEFAULT 0,
                    scans_seen INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    source TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    title TEXT NOT NULL,
                    message TEXT NOT NULL,
                    details_json TEXT,
                    dedup_key TEXT UNIQUE
                );
                """
            )
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);")
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_events_source ON events(source, ts DESC);")
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_events_category ON events(category, ts DESC);")
            self._conn.commit()

    def record_metric(self, point: dict[str, Any]) -> None:
        now = float(point.get("ts", time.time()))
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO metrics (
                    ts, cpu_pct, load_1m, mem_pct, mem_used_mb, swap_pct,
                    disk_pct, disk_read_kbs, disk_write_kbs, net_rx_kbs, net_tx_kbs,
                    gpu_pct, gpu_mem_pct, gpu_temp_c, cpu_temp_c,
                    anomalies_seen, edr_events, scans_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now,
                    float(point.get("cpu_pct", 0.0)),
                    float(point.get("load_1m", 0.0)),
                    float(point.get("mem_pct", 0.0)),
                    float(point.get("mem_used_mb", 0.0)),
                    float(point.get("swap_pct", 0.0)),
                    float(point.get("disk_pct", 0.0)),
                    float(point.get("disk_read_kbs", 0.0)),
                    float(point.get("disk_write_kbs", 0.0)),
                    float(point.get("net_rx_kbs", 0.0)),
                    float(point.get("net_tx_kbs", 0.0)),
                    point.get("gpu_pct"),
                    point.get("gpu_mem_pct"),
                    point.get("gpu_temp_c"),
                    point.get("cpu_temp_c"),
                    int(point.get("anomalies_seen", 0)),
                    int(point.get("edr_events", 0)),
                    int(point.get("scans_seen", 0)),
                ),
            )
            if now - self._last_prune > 300:
                cutoff = now - self.retention_seconds
                self._conn.execute("DELETE FROM metrics WHERE ts < ?", (cutoff,))
                self._conn.execute("DELETE FROM events WHERE ts < ?", (cutoff - 86400,))
                self._last_prune = now
            self._conn.commit()

    def get_metric_history(self, window_sec: int = 300, max_points: int = 360) -> list[dict[str, Any]]:
        window = max(60, min(86400, int(window_sec)))
        since = time.time() - window
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT ts, cpu_pct, load_1m, mem_pct, mem_used_mb, swap_pct,
                       disk_pct, disk_read_kbs, disk_write_kbs, net_rx_kbs, net_tx_kbs,
                       gpu_pct, gpu_mem_pct, gpu_temp_c, cpu_temp_c,
                       anomalies_seen, edr_events, scans_seen
                FROM metrics
                WHERE ts >= ?
                ORDER BY ts ASC
                """,
                (since,),
            ).fetchall()

        points = [dict(r) for r in rows]
        if len(points) <= max_points:
            return points

        # Downsample cleanly by bucketing while preserving peak anomaly/edr/scan pulses
        bucket_size = len(points) / max_points
        downsampled: list[dict[str, Any]] = []
        idx = 0.0
        while idx < len(points):
            start = int(idx)
            end = min(len(points), max(start + 1, int(idx + bucket_size)))
            chunk = points[start:end]
            last = chunk[-1]
            def avg(key: str) -> float | None:
                vals = [c[key] for c in chunk if c[key] is not None]
                return round(sum(vals) / len(vals), 2) if vals else None

            downsampled.append(
                {
                    "ts": last["ts"],
                    "cpu_pct": avg("cpu_pct") or 0.0,
                    "load_1m": avg("load_1m") or 0.0,
                    "mem_pct": avg("mem_pct") or 0.0,
                    "mem_used_mb": avg("mem_used_mb") or 0.0,
                    "swap_pct": avg("swap_pct") or 0.0,
                    "disk_pct": avg("disk_pct") or 0.0,
                    "disk_read_kbs": avg("disk_read_kbs") or 0.0,
                    "disk_write_kbs": avg("disk_write_kbs") or 0.0,
                    "net_rx_kbs": avg("net_rx_kbs") or 0.0,
                    "net_tx_kbs": avg("net_tx_kbs") or 0.0,
                    "gpu_pct": avg("gpu_pct"),
                    "gpu_mem_pct": avg("gpu_mem_pct"),
                    "gpu_temp_c": avg("gpu_temp_c"),
                    "cpu_temp_c": avg("cpu_temp_c"),
                    "anomalies_seen": sum(int(c["anomalies_seen"]) for c in chunk),
                    "edr_events": sum(int(c["edr_events"]) for c in chunk),
                    "scans_seen": sum(int(c["scans_seen"]) for c in chunk),
                }
            )
            idx += bucket_size
        return downsampled

    def add_event(
        self,
        *,
        ts: float,
        source: str,
        severity: str,
        category: str,
        title: str,
        message: str,
        details: dict[str, Any] | None = None,
        dedup_key: str | None = None,
    ) -> dict[str, Any] | None:
        det = dict(details) if details else {}
        if not det.get("tags"):
            det["tags"] = extract_event_tags(
                source=source,
                category=category,
                title=title,
                message=message,
                details=det,
            )
        details_json = json.dumps(det, separators=(",", ":")) if det else None
        with self._lock:
            try:
                cur = self._conn.execute(
                    """
                    INSERT INTO events (ts, source, severity, category, title, message, details_json, dedup_key)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (float(ts), source, severity, category, title, message, details_json, dedup_key),
                )
                self._conn.commit()
                row_id = cur.lastrowid
            except sqlite3.IntegrityError:
                return None

        return {
            "id": row_id,
            "ts": float(ts),
            "source": source,
            "severity": severity,
            "category": category,
            "title": title,
            "message": message,
            "details": det,
        }

    def list_events(
        self,
        limit: int = 150,
        source: str | None = None,
        severity: str | None = None,
        search: str | None = None,
        since_ts: float | None = None,
        category: str | None = None,
    ) -> list[dict[str, Any]]:
        limit = max(1, min(1000, int(limit)))
        src_norm = (source or "all").strip().lower()
        cat_norm = (category or "all").strip().lower()
        sev_norm = (severity or "all").strip().lower()
        search_norm = (search or "").strip()

        clauses: list[str] = []
        params: list[Any] = []

        # Push exact raw-source and severity/time predicates into SQLite when possible
        virtual_sources = {"all", "agent-escalations", "gemini", "gemma", "ollama", "ai-advisor", "knowledge-gap"}
        if src_norm and src_norm not in virtual_sources:
            clauses.append("source = ?")
            params.append(src_norm)

        if sev_norm == "warn_alert":
            clauses.append("severity IN ('warn', 'alert')")
        elif sev_norm == "non_ok":
            clauses.append("severity != 'ok'")
        elif sev_norm and sev_norm != "all":
            clauses.append("severity = ?")
            params.append(sev_norm)

        if since_ts is not None:
            clauses.append("ts >= ?")
            params.append(float(since_ts))

        needs_post_filter = (
            (src_norm in virtual_sources and src_norm != "all")
            or (cat_norm not in ("", "all"))
            or bool(search_norm)
        )

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        if needs_post_filter:
            # Bound post-filtered cursor scans so rare events behind noisy logs are found without OOM/full-table scans
            max_scan_rows = max(limit * 50, 5000)
            query = f"""
                SELECT id, ts, source, severity, category, title, message, details_json
                FROM events
                {where}
                ORDER BY ts DESC, id DESC
                LIMIT ?
            """
            exec_params = (*params, max_scan_rows)
        else:
            query = f"""
                SELECT id, ts, source, severity, category, title, message, details_json
                FROM events
                {where}
                ORDER BY ts DESC, id DESC
                LIMIT ?
            """
            exec_params = (*params, limit)

        results: list[dict[str, Any]] = []
        with self._lock:
            cur = self._conn.execute(query, exec_params)
            for r in cur:
                details: dict[str, Any] = {}
                if r["details_json"]:
                    try:
                        parsed_det = json.loads(r["details_json"])
                        if isinstance(parsed_det, dict):
                            details = parsed_det
                    except Exception:
                        details = {}
                if not details.get("tags"):
                    details["tags"] = extract_event_tags(
                        source=r["source"],
                        category=r["category"],
                        title=r["title"],
                        message=r["message"],
                        details=details,
                    )
                item = {
                    "id": r["id"],
                    "ts": r["ts"],
                    "source": r["source"],
                    "severity": r["severity"],
                    "category": r["category"],
                    "title": r["title"],
                    "message": r["message"],
                    "details": details,
                }
                if needs_post_filter and not event_matches_filter(
                    item,
                    source=src_norm,
                    category=cat_norm,
                    severity=sev_norm,
                    search=search_norm,
                ):
                    continue
                results.append(item)
                if len(results) >= limit:
                    break

        return results

    def event_counts_since(self, since_ts: float) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT severity, COUNT(*) AS cnt
                FROM events
                WHERE ts >= ?
                GROUP BY severity
                """,
                (float(since_ts),),
            ).fetchall()
        counts = {"ok": 0, "info": 0, "warn": 0, "alert": 0, "total": 0}
        for r in rows:
            sev = str(r["severity"]).lower()
            cnt = int(r["cnt"])
            counts[sev] = counts.get(sev, 0) + cnt
            counts["total"] += cnt
        return counts

    def close(self) -> None:
        with self._lock:
            self._conn.close()
