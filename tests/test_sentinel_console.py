"""Automated unit and integration test suite for Sentinel Console."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from bridge.sentinel_console_bridge import sanitize_advice
from bridge.sentinel_cooldown_ctl import update_cooldown_config
from bridge.sentinel_pause_ctl import apply_unit_action, parse_units_arg
from sentinel_console.actions import ActionRegistry, ConsoleAction
from sentinel_console.bridge_client import BridgeClient
from sentinel_console.config import ConsoleConfig, validate_loopback_host
from sentinel_console.journal_watcher import parse_sentinel_log_line
from sentinel_console.server import create_server
from sentinel_console.storage import TelemetryStore


class TestLoopbackSecurity(unittest.TestCase):
    def test_loopback_hosts_allowed(self) -> None:
        self.assertEqual(validate_loopback_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(validate_loopback_host("localhost"), "localhost")
        self.assertEqual(validate_loopback_host("::1"), "::1")

    def test_non_loopback_hosts_rejected(self) -> None:
        for bad in ("0.0.0.0", "192.168.1.10", "10.0.0.1", "example.com", ""):
            with self.assertRaises(ValueError):
                validate_loopback_host(bad)

    def test_privileged_port_rejected(self) -> None:
        with self.assertRaises(ValueError):
            ConsoleConfig(host="127.0.0.1", port=80)


class TestTelemetryStorage(unittest.TestCase):
    def test_metrics_and_events_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = TelemetryStore(Path(td) / "test.db", retention_hours=24)
            try:
                now = time.time()
                for i in range(15):
                    store.record_metric(
                        {
                            "ts": now - (15 - i),
                            "cpu_pct": 10.0 + i,
                            "load_1m": 0.5,
                            "mem_pct": 42.0,
                            "mem_used_mb": 4096.0,
                            "swap_pct": 0.0,
                            "disk_pct": 65.0,
                            "disk_read_kbs": 12.0,
                            "disk_write_kbs": 34.0,
                            "net_rx_kbs": 56.0,
                            "net_tx_kbs": 7.0,
                            "anomalies_seen": 1 if i == 10 else 0,
                            "edr_events": 1 if i == 10 else 0,
                            "scans_seen": 1 if i == 14 else 0,
                        }
                    )

                hist = store.get_metric_history(window_sec=300, max_points=5)
                self.assertGreaterEqual(len(hist), 4)
                self.assertEqual(sum(p["anomalies_seen"] for p in hist), 1)
                self.assertEqual(sum(p["scans_seen"] for p in hist), 1)

                ev1 = store.add_event(
                    ts=now,
                    source="sentinel-healer",
                    severity="ok",
                    category="scan",
                    title="Host Sweep Nominal",
                    message="All checks nominal",
                    dedup_key="dedup-1",
                )
                ev_dup = store.add_event(
                    ts=now,
                    source="sentinel-healer",
                    severity="ok",
                    category="scan",
                    title="Host Sweep Nominal",
                    message="All checks nominal",
                    dedup_key="dedup-1",
                )
                self.assertIsNotNone(ev1)
                self.assertIsNone(ev_dup)

                listed = store.list_events(source="sentinel-healer", search="nominal")
                self.assertEqual(len(listed), 1)
                self.assertEqual(listed[0]["severity"], "ok")
            finally:
                store.close()


class TestJournalParser(unittest.TestCase):
    def test_parses_edr_anomaly_healthy_and_website(self) -> None:
        now = time.time()

        # Sleep noise ignored
        self.assertIsNone(
            parse_sentinel_log_line(
                "[2026-12-01 19:50:46] [sentinel-agent] [INFO] Sleeping for 300s (real-time inotify active)...",
                source="sentinel-healer",
                ts=now,
            )
        )

        # EDR trigger
        edr = parse_sentinel_log_line(
            "[2026-12-01 19:50:45] [sentinel-agent] [WARNING] Real-time Kernel EDR event detected; triggering immediate enforcement cycle.",
            source="sentinel-healer",
            ts=now,
        )
        assert edr is not None
        self.assertEqual(edr["category"], "edr")
        self.assertTrue(edr["details"]["edr_event"])

        # Anomalies
        anom = parse_sentinel_log_line(
            "[2026-12-01 19:50:45] [sentinel-agent] [WARNING] Local System Sentinel detected 11 anomalies. Processing remediations...",
            source="sentinel-healer",
            ts=now,
        )
        assert anom is not None
        self.assertEqual(anom["severity"], "alert")
        self.assertEqual(anom["details"]["anomalies"], 11)

        # Website OK + systemd CPU accounting ignored
        web = parse_sentinel_log_line(
            "[OK] Integrity verified (35 files match baseline: site/public_html=15, site/app=20). Zero tokens used.",
            source="website-sentinel",
            ts=now,
        )
        assert web is not None
        self.assertEqual(web["severity"], "ok")
        self.assertEqual(web["category"], "website")

        self.assertIsNone(
            parse_sentinel_log_line(
                "website-sentinel.service: Consumed 1.070s CPU time.",
                source="website-sentinel",
                ts=now,
            )
        )

        # AI Advisor startup log cooldown parsing (disabled vs enabled)
        ai_off = parse_sentinel_log_line(
            "[2026-12-02 16:55:09] [sentinel-agent] [INFO] AI Advisor initialized successfully (provider: 'ollama_first', ollama: 'gemma4-smart', cloud fallback: True, cooldown: disabled, daily cloud cap: 10).",
            source="sentinel-healer",
            ts=now,
        )
        assert ai_off is not None
        self.assertEqual(ai_off["category"], "ai_advisor")
        self.assertFalse(ai_off["details"]["ai_cooldown_enabled"])
        self.assertEqual(ai_off["details"]["ai_cooldown_seconds"], 0)

        ai_on = parse_sentinel_log_line(
            "[2026-12-02 17:00:00] [sentinel-agent] [INFO] AI Advisor initialized successfully (provider: 'ollama_first', ollama: 'gemma4-smart', cloud fallback: True, cooldown: 3600s, daily cloud cap: 10).",
            source="sentinel-healer",
            ts=now,
        )
        assert ai_on is not None
        self.assertTrue(ai_on["details"]["ai_cooldown_enabled"])
        self.assertEqual(ai_on["details"]["ai_cooldown_seconds"], 3600)


class TestBridgeAndActions(unittest.TestCase):
    def test_bridge_precedence_and_sanitization(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p_bridge = Path(td) / "bridge.json"
            p_cache = Path(td) / "cache.json"
            client = BridgeClient(p_bridge, p_cache)
            self.assertFalse(client.read()["connected"])

            now = time.time()
            p_cache.write_text(json.dumps({"collected_at": now - 10, "status": {"vault_snapshot_count": 5}}))
            res = client.read()
            self.assertTrue(res["connected"])
            self.assertEqual(res["source"], "on-demand-snapshot")
            self.assertEqual(res["status"]["vault_snapshot_count"], 5)

            p_bridge.write_text(json.dumps({"collected_at": now, "status": {"vault_snapshot_count": 9}}))
            res2 = client.read()
            self.assertEqual(res2["source"], "systemd-bridge")
            self.assertEqual(res2["status"]["vault_snapshot_count"], 9)

        cleaned = sanitize_advice([{"index": 1, "severity": "high", "root_cause": "test cause", "secret_blob": "ignored"}])
        self.assertEqual(len(cleaned), 1)
        self.assertNotIn("secret_blob", cleaned[0])

    def test_custom_actions_and_wrapper(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            custom_path = Path(td) / "actions.json"
            custom_path.write_text(
                json.dumps(
                    [
                        {
                            "id": "custom-hello",
                            "label": "Say Hello",
                            "category": "Custom",
                            "command": "echo hello-sentinel",
                            "confirm": False,
                        }
                    ]
                )
            )
            reg = ActionRegistry(Path(td), Path(td), Path(td) / "cache.json", custom_path)
            act = reg.get_action("custom-hello")
            self.assertIsNotNone(act)
            assert act is not None
            script = reg.build_wrapper_script(act)
            self.assertIn("echo hello-sentinel", script)
            self.assertIn("Press Enter to close", script)

    def test_cooldown_helper_updates_config_atomically_and_validates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "sentinel_config.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "global": {"interval_seconds": 300},
                        "ai_advisor": {
                            "enabled": True,
                            "cooldown_enabled": False,
                            "cooldown_seconds_per_anomaly": 21600,
                        },
                    }
                )
            )
            res = update_cooldown_config(cfg_path, enabled=True, seconds=1800)
            self.assertTrue(res["cooldown_enabled"])
            self.assertEqual(res["cooldown_seconds"], 1800)
            self.assertTrue(res["effective_cooldown_enabled"])
            self.assertTrue(Path(res["backup_path"]).is_file())

            updated = json.loads(cfg_path.read_text(encoding="utf-8"))
            self.assertEqual(updated["global"]["interval_seconds"], 300)
            self.assertTrue(updated["ai_advisor"]["cooldown_enabled"])
            self.assertEqual(updated["ai_advisor"]["cooldown_seconds_per_anomaly"], 1800)
            self.assertEqual(cfg_path.stat().st_mode & 0o777, 0o600)

            res_off = update_cooldown_config(cfg_path, enabled=False, seconds=900)
            self.assertFalse(res_off["effective_cooldown_enabled"])
            self.assertEqual(res_off["effective_cooldown_seconds"], 0)

            with self.assertRaises(ValueError):
                update_cooldown_config(cfg_path, enabled=True, seconds=-10)
            with self.assertRaises(ValueError):
                update_cooldown_config(cfg_path, enabled=True, seconds=9999999)

    def test_pause_helper_allowlist_and_dry_run(self) -> None:
        units = parse_units_arg("sentinel-healer.service,ollama.service,sentinel-healer.service")
        self.assertEqual(units, ["sentinel-healer.service", "ollama.service"])

        for bad in ("", "ssh.service", "ufw.service", "sentinel-healer.service;rm -rf /"):
            with self.assertRaises(ValueError):
                parse_units_arg(bad)

        dry_pause = apply_unit_action("pause", ["sentinel-healer.service", "ollama.service"], dry_run=True)
        self.assertTrue(dry_pause["ok"])
        self.assertTrue(dry_pause["dry_run"])
        self.assertEqual(dry_pause["action"], "pause")

        with self.assertRaises(ValueError):
            apply_unit_action("restart", ["sentinel-healer.service"], dry_run=True)
        with self.assertRaises(ValueError):
            apply_unit_action("pause", ["ssh.service"], dry_run=True)

        # Masked FritShield units with an underlying unit file are unmasked on resume (while non-FritShield masked units stay skipped)
        from unittest import mock

        calls: list[list[str]] = []

        def _fake_systemctl(argv, **kwargs):
            calls.append(list(argv))
            if argv[1] == "show":
                unit = argv[2]
                # First inspection returns masked; post-start inspection returns loaded/active
                already_started = any(c[1] == "start" and unit in c for c in calls[:-1])
                if already_started:
                    out = "LoadState=loaded\nActiveState=active\nSubState=running\n"
                else:
                    out = "LoadState=masked\nActiveState=inactive\nSubState=dead\n"
                return subprocess.CompletedProcess(argv, 0, out, "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        with (
            mock.patch("bridge.sentinel_pause_ctl._has_underlying_unit_file", return_value=True),
            mock.patch("bridge.sentinel_pause_ctl.subprocess.run", side_effect=_fake_systemctl),
        ):
            res_unmask = apply_unit_action(
                "resume",
                ["fritnet-client-ai.service", "fritshield-updater.service", "ollama.service"],
                dry_run=False,
            )
        self.assertTrue(res_unmask["ok"])
        self.assertIn("fritnet-client-ai.service", res_unmask["changed"])
        self.assertIn("fritshield-updater.service", res_unmask["changed"])
        self.assertIn("ollama.service", res_unmask["skipped"])
        self.assertIn(["/usr/bin/systemctl", "unmask", "fritnet-client-ai.service"], calls)
        self.assertIn(["/usr/bin/systemctl", "unmask", "fritshield-updater.service"], calls)
        self.assertIn(["/usr/bin/systemctl", "start", "fritnet-client-ai.service"], calls)
        self.assertIn(["/usr/bin/systemctl", "start", "fritshield-updater.service"], calls)


class TestLocalAPIServer(unittest.TestCase):
    def test_http_api_and_security_controls(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = ConsoleConfig(
                host="127.0.0.1",
                port=18787,
                state_dir=Path(td) / "state",
                config_dir=Path(td) / "config",
                bridge_snapshot_path=Path(td) / "no-bridge.json",
            )
            server, runtime = create_server(cfg, enable_journal_watcher=False)
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{cfg.port}"
            try:
                # 1. Health check
                with urllib.request.urlopen(f"{base}/api/v1/health", timeout=3) as resp:
                    health = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(health["ok"])
                self.assertTrue(health["local_only"])

                # 2. Index HTML injects per-session CSRF token and cooldown controls
                with urllib.request.urlopen(f"{base}/", timeout=3) as resp:
                    html = resp.read().decode("utf-8")
                self.assertIn(runtime.api_token, html)
                self.assertIn("cooldown-btn", html)
                self.assertIn("cooldown-modal", html)
                self.assertIn("monitor-toggle-btn", html)
                self.assertIn("monitor-modal", html)
                self.assertIn("paused-banner", html)
                for expected_filter_token in (
                    'value="agent-escalations"',
                    'value="gemini"',
                    'value="gemma"',
                    'value="ollama"',
                    'id="filter-category"',
                    'id="filter-window"',
                    'id="filter-reset"',
                    'value="warn_alert"',
                    'value="non_ok"',
                ):
                    self.assertIn(expected_filter_token, html)

                # 2b. Seed diverse events and verify expanded /api/v1/events query filters
                now_ts = time.time()
                runtime.store.add_event(
                    ts=now_ts - 60,
                    source="sentinel-healer",
                    severity="warn",
                    category="escalation",
                    title="AI Cloud Escalation (Gemini)",
                    message="[AI Advisor] Auto-escalating 'usbguard:USBGUARD_DEVICE_BLOCKED' to Gemini Flash-Lite...",
                    details={"agent_escalation": True, "ai_engine": "gemini"},
                    dedup_key="api-esc-1",
                )
                runtime.store.add_event(
                    ts=now_ts - 30,
                    source="sentinel-healer",
                    severity="warn",
                    category="ai_advisor",
                    title="AI Diagnosis: Gemma (gemma4-fast) [SUSPICIOUS]",
                    message='[AI Advisor Diagnosis] Provider: gemma4-fast [$0.00 (Local Ollama)] | "escalate_to_cloud": false',
                    details={"ai_engine": "gemma"},
                    dedup_key="api-gemma-1",
                )
                runtime.store.add_event(
                    ts=now_ts - 15,
                    source="ollama",
                    severity="alert",
                    category="ollama",
                    title="Ollama Inference Error (HTTP 500)",
                    message='[GIN] 2026/12/05 - 22:20:15 | 500 | 5.84s | 127.0.0.1 | POST "/api/chat"',
                    dedup_key="api-ollama-1",
                )
                runtime.store.add_event(
                    ts=now_ts - 7200,
                    source="sentinel-healer",
                    severity="ok",
                    category="scan",
                    title="Host Sweep Nominal (HEALTHY)",
                    message="Local System Sentinel: All checks nominal (HEALTHY).",
                    dedup_key="api-old-ok",
                )

                with urllib.request.urlopen(f"{base}/api/v1/events?source=agent-escalations", timeout=3) as resp:
                    esc_evs = json.loads(resp.read().decode("utf-8"))["events"]
                self.assertEqual(len(esc_evs), 1)
                self.assertEqual(esc_evs[0]["title"], "AI Cloud Escalation (Gemini)")

                with urllib.request.urlopen(f"{base}/api/v1/events?source=gemini", timeout=3) as resp:
                    gem_evs = json.loads(resp.read().decode("utf-8"))["events"]
                self.assertEqual(len(gem_evs), 1)

                with urllib.request.urlopen(f"{base}/api/v1/events?source=gemma", timeout=3) as resp:
                    gemma_evs = json.loads(resp.read().decode("utf-8"))["events"]
                self.assertEqual(len(gemma_evs), 1)
                self.assertIn("gemma", gemma_evs[0]["details"]["tags"])

                with urllib.request.urlopen(f"{base}/api/v1/events?source=ollama&severity=warn_alert", timeout=3) as resp:
                    ol_evs = json.loads(resp.read().decode("utf-8"))["events"]
                self.assertEqual(len(ol_evs), 2)  # gemma/Local Ollama + ollama HTTP 500

                with urllib.request.urlopen(f"{base}/api/v1/events?category=usb&since_sec=900", timeout=3) as resp:
                    usb_evs = json.loads(resp.read().decode("utf-8"))["events"]
                self.assertEqual(len(usb_evs), 1)

                with urllib.request.urlopen(f"{base}/api/v1/events?severity=non_ok", timeout=3) as resp:
                    non_ok_evs = json.loads(resp.read().decode("utf-8"))["events"]
                self.assertTrue(all(ev["severity"] != "ok" for ev in non_ok_evs))
                self.assertEqual(len(non_ok_evs), 3)

                # 3. Telemetry, Cooldown, Monitoring & OpenAPI endpoints
                with urllib.request.urlopen(f"{base}/api/v1/telemetry/current", timeout=3) as resp:
                    snap = json.loads(resp.read().decode("utf-8"))
                self.assertIn("cpu", snap)
                self.assertIn("memory", snap)
                self.assertIn("ai_cooldown", snap)
                self.assertIn("monitoring", snap)

                with urllib.request.urlopen(f"{base}/api/v1/ai-advisor/cooldown", timeout=3) as resp:
                    cd_state = json.loads(resp.read().decode("utf-8"))
                self.assertIn("known", cd_state)
                self.assertIn("helper_path", cd_state)

                with urllib.request.urlopen(f"{base}/api/v1/monitoring/state", timeout=3) as resp:
                    mon_state = json.loads(resp.read().decode("utf-8"))
                self.assertIn("paused", mon_state)
                self.assertIn("status", mon_state)
                self.assertIn("units", mon_state)
                self.assertIn("healer", mon_state["units"])
                self.assertIn("ollama", mon_state["units"])

                with urllib.request.urlopen(f"{base}/api/v1/openapi.json", timeout=3) as resp:
                    spec = json.loads(resp.read().decode("utf-8"))
                self.assertIn("/api/v1/stream", spec["paths"])
                self.assertIn("/api/v1/ai-advisor/cooldown", spec["paths"])
                self.assertIn("/api/v1/monitoring/state", spec["paths"])
                self.assertIn("/api/v1/monitoring/pause", spec["paths"])
                self.assertIn("/api/v1/monitoring/resume", spec["paths"])

                # 4. POST without token is rejected with 401
                req_no_tok = urllib.request.Request(
                    f"{base}/api/v1/actions/live-journal/launch",
                    data=b'{"dry_run": true}',
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req_no_tok, timeout=3)
                self.assertEqual(ctx.exception.code, 401)

                # 5. POST with valid token succeeds in dry_run mode
                req_ok = urllib.request.Request(
                    f"{base}/api/v1/actions/live-journal/launch",
                    data=b'{"dry_run": true}',
                    headers={
                        "Content-Type": "application/json",
                        "X-Console-Token": runtime.api_token,
                        "Origin": base,
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req_ok, timeout=3) as resp:
                    res = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(res["dry_run"])
                self.assertEqual(res["action_id"], "live-journal")

                # 6. Cross-origin POST is rejected with 403
                req_evil = urllib.request.Request(
                    f"{base}/api/v1/actions/live-journal/launch",
                    data=b'{"dry_run": true}',
                    headers={
                        "Content-Type": "application/json",
                        "X-Console-Token": runtime.api_token,
                        "Origin": "https://evil.example",
                    },
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx2:
                    urllib.request.urlopen(req_evil, timeout=3)
                self.assertEqual(ctx2.exception.code, 403)

                # 7. AI Cooldown POST requires token, validates inputs, and supports dry_run
                req_cd_no_tok = urllib.request.Request(
                    f"{base}/api/v1/ai-advisor/cooldown",
                    data=b'{"enabled": true, "seconds": 1800, "dry_run": true}',
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx3:
                    urllib.request.urlopen(req_cd_no_tok, timeout=3)
                self.assertEqual(ctx3.exception.code, 401)

                req_cd_bad = urllib.request.Request(
                    f"{base}/api/v1/ai-advisor/cooldown",
                    data=b'{"enabled": true, "seconds": -5, "dry_run": true}',
                    headers={
                        "Content-Type": "application/json",
                        "X-Console-Token": runtime.api_token,
                        "Origin": base,
                    },
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx4:
                    urllib.request.urlopen(req_cd_bad, timeout=3)
                self.assertEqual(ctx4.exception.code, 400)

                req_cd_ok = urllib.request.Request(
                    f"{base}/api/v1/ai-advisor/cooldown",
                    data=b'{"enabled": true, "seconds": 1800, "dry_run": true}',
                    headers={
                        "Content-Type": "application/json",
                        "X-Console-Token": runtime.api_token,
                        "Origin": base,
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req_cd_ok, timeout=3) as resp:
                    cd_res = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(cd_res["ok"])
                self.assertTrue(cd_res["dry_run"])
                self.assertIn("--enabled true --seconds 1800", cd_res["command"])

                # 7b. Monitoring Pause/Resume requires token, validates inputs, and supports dry_run
                req_mon_no_tok = urllib.request.Request(
                    f"{base}/api/v1/monitoring/pause",
                    data=b'{"dry_run": true}',
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx5:
                    urllib.request.urlopen(req_mon_no_tok, timeout=3)
                self.assertEqual(ctx5.exception.code, 401)

                req_mon_none = urllib.request.Request(
                    f"{base}/api/v1/monitoring/pause",
                    data=b'{"healer": false, "website": false, "ollama": false, "clamav": false, "dry_run": true}',
                    headers={
                        "Content-Type": "application/json",
                        "X-Console-Token": runtime.api_token,
                        "Origin": base,
                    },
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx6:
                    urllib.request.urlopen(req_mon_none, timeout=3)
                self.assertEqual(ctx6.exception.code, 400)

                req_mon_pause = urllib.request.Request(
                    f"{base}/api/v1/monitoring/pause",
                    data=b'{"healer": true, "website": true, "ollama": true, "clamav": false, "dry_run": true}',
                    headers={
                        "Content-Type": "application/json",
                        "X-Console-Token": runtime.api_token,
                        "Origin": base,
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req_mon_pause, timeout=3) as resp:
                    mon_pause = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(mon_pause["ok"])
                self.assertTrue(mon_pause["dry_run"])
                self.assertEqual(mon_pause["system_units"], ["sentinel-healer.service", "ollama.service"])
                self.assertEqual(mon_pause["user_units"], ["website-sentinel.timer"])
                self.assertIn("--action pause --units sentinel-healer.service,ollama.service", mon_pause["command"])
                self.assertIn("website-sentinel.timer", mon_pause["command"])

                # User-only pause should not require pkexec
                req_mon_user = urllib.request.Request(
                    f"{base}/api/v1/monitoring/pause",
                    data=b'{"healer": false, "website": true, "ollama": false, "clamav": false, "dry_run": true}',
                    headers={
                        "Content-Type": "application/json",
                        "X-Console-Token": runtime.api_token,
                        "Origin": base,
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req_mon_user, timeout=3) as resp:
                    mon_user = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(mon_user["ok"])
                self.assertNotIn("pkexec", mon_user["command"])

                req_mon_resume = urllib.request.Request(
                    f"{base}/api/v1/monitoring/resume",
                    data=b'{"healer": true, "website": true, "ollama": true, "clamav": false, "dry_run": true}',
                    headers={
                        "Content-Type": "application/json",
                        "X-Console-Token": runtime.api_token,
                        "Origin": base,
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req_mon_resume, timeout=3) as resp:
                    mon_resume = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(mon_resume["ok"])
                self.assertIn("--action resume --units sentinel-healer.service,ollama.service", mon_resume["command"])

                # 8. Web App manifest and custom icons served with correct MIME types
                with urllib.request.urlopen(f"{base}/manifest.webmanifest", timeout=3) as resp:
                    self.assertIn("application/manifest+json", resp.headers.get("Content-Type", ""))
                    manifest = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(manifest["name"], "FritShield HUD")
                self.assertEqual(manifest["display"], "standalone")
                self.assertGreaterEqual(len(manifest["icons"]), 2)

                with urllib.request.urlopen(f"{base}/icons/sentinel-console.svg", timeout=3) as resp:
                    self.assertIn("image/svg+xml", resp.headers.get("Content-Type", ""))
                    svg_text = resp.read().decode("utf-8")
                self.assertIn("<svg", svg_text)

                with urllib.request.urlopen(f"{base}/icons/icon-512.png", timeout=3) as resp:
                    self.assertIn("image/png", resp.headers.get("Content-Type", ""))
                    png_bytes = resp.read()
                self.assertTrue(png_bytes.startswith(b"\x89PNG\r\n\x1a\n"))
            finally:
                server.shutdown()
                server.server_close()
                runtime.stop()


class TestWebAppInstaller(unittest.TestCase):
    def test_install_and_uninstall_webapp_in_isolated_home(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        installer = repo_root / "install-webapp.sh"
        launcher = repo_root / "scripts" / "launch-console.sh"

        with tempfile.TemporaryDirectory() as td:
            fake_home = Path(td)
            fake_desktop = fake_home / "Desktop"
            fake_desktop.mkdir(parents=True, exist_ok=True)
            env = {
                **os.environ,
                "HOME": str(fake_home),
                "XDG_DATA_HOME": str(fake_home / ".local" / "share"),
                "XDG_STATE_HOME": str(fake_home / ".local" / "state"),
                "SENTINEL_DESKTOP_DIR": str(fake_desktop),
            }

            # 1. Install desktop web app (skipping systemd service in test sandbox)
            proc = subprocess.run(
                [str(installer), "--no-service", "--size", "1120x740"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("Sentinel Console Web App installed!", proc.stdout)

            app_desktop = fake_home / ".local" / "share" / "applications" / "sentinel-console.desktop"
            desk_link = fake_desktop / "sentinel-console.desktop"
            icon_512 = fake_home / ".local" / "share" / "icons" / "hicolor" / "512x512" / "apps" / "sentinel-console.png"
            icon_svg = fake_home / ".local" / "share" / "icons" / "hicolor" / "scalable" / "apps" / "sentinel-console.svg"
            cli_link = fake_home / ".local" / "bin" / "sentinel-console-app"

            for p in (app_desktop, desk_link, icon_512, icon_svg, cli_link):
                self.assertTrue(p.exists(), f"Expected installed file missing: {p}")

            entry_text = app_desktop.read_text(encoding="utf-8")
            self.assertIn("Name=FritShield HUD", entry_text)
            self.assertIn("StartupWMClass=SentinelConsole", entry_text)
            self.assertIn("--app --size 1120x740", entry_text)
            self.assertIn(str(icon_512), entry_text)
            self.assertEqual(entry_text, desk_link.read_text(encoding="utf-8"))

            # 2. Dry-run launcher resolves standalone window command without side effects
            dry = subprocess.run(
                [str(launcher), "--dry-run", "--size", "1024x680"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("http://127.0.0.1:8787/", dry.stdout)
            if "chrome" in dry.stdout or "chromium" in dry.stdout or "edge" in dry.stdout:
                self.assertIn("--app=http://127.0.0.1:8787/", dry.stdout)
                self.assertIn("--class=SentinelConsole", dry.stdout)
                self.assertIn("1024", dry.stdout)

            # 3. Uninstall removes desktop link, app menu entry, icons, and symlink
            un = subprocess.run(
                [str(installer), "--uninstall"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("Removed Sentinel Console web-app", un.stdout)
            for p in (app_desktop, desk_link, icon_512, icon_svg, cli_link):
                self.assertFalse(p.exists(), f"Expected file to be removed: {p}")


class TestKnowledgeLoopConsoleIntegration(unittest.TestCase):
    def test_knowledge_loop_metrics_bridge_journal_actions_and_endpoint(self) -> None:
        from bridge.sentinel_console_bridge import collect_knowledge_gap_bridge_metrics
        from sentinel_console.actions import default_actions
        from sentinel_console.collectors import read_knowledge_loop_metrics
        from sentinel_console.journal_watcher import parse_sentinel_log_line

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Mock Sentinel Stack Knowledgebank
            kb = root / "sentinel-stack" / "knowledgebank"
            (kb / "drills").mkdir(parents=True)
            (kb / "manifest.json").write_text(
                json.dumps({"schema_version": "2.1.0", "skills": [{"id": "a"}, {"id": "b"}]}),
                encoding="utf-8",
            )
            (kb / "drills" / "linux_triage_drills.json").write_text(
                json.dumps({"drills": [{"id": "d1"}, {"id": "d2"}, {"id": "d3"}]}),
                encoding="utf-8",
            )

            # 2. Mock user gap ledger, drill report & handoff/cloud proposal artifacts
            ustate = root / "user-state"
            ustate.mkdir()
            (ustate / "knowledge_gaps.jsonl").write_text(
                json.dumps({"topic": "usb_drift", "anomaly_code": "USBGUARD_DEVICE_BLOCKED", "source": "self_reported_no_hallucination"}) + "\n",
                encoding="utf-8",
            )
            (ustate / "knowledge_gaps.resolved.jsonl").write_text(
                json.dumps({"topic": "old_gap"}) + "\n" + json.dumps({"topic": "old_gap2"}) + "\n",
                encoding="utf-8",
            )
            (ustate / "latest_drill_report.json").write_text(
                json.dumps({"model": "gemma4-fast", "mode": "packaged", "passed": 24, "failed": 0, "total": 24, "score_percent": 100.0}),
                encoding="utf-8",
            )
            (ustate / "knowledge_gap_handoff.json").write_text(json.dumps({"unique_gap_count": 1}), encoding="utf-8")
            (ustate / "cloud_skill_patch_proposal.json").write_text(
                json.dumps({"valid_patches": [{"skill_id": "usb_and_storage"}], "rejected_patches": []}),
                encoding="utf-8",
            )

            kl = read_knowledge_loop_metrics(sentinel_stack_dir=root / "sentinel-stack", user_state_dir=ustate)
            self.assertTrue(kl["kb_available"])
            self.assertEqual(kl["kb_version"], "2.1.0")
            self.assertEqual(kl["skill_count"], 2)
            self.assertEqual(kl["drill_count"], 3)
            self.assertEqual(kl["user_unresolved_gaps"], 1)
            self.assertEqual(kl["user_resolved_gaps"], 2)
            self.assertEqual(kl["last_drill"]["passed"], 24)
            self.assertTrue(kl["optional_artifacts"]["agent_handoff_ready"])
            self.assertTrue(kl["optional_artifacts"]["cloud_proposal_ready"])
            self.assertEqual(kl["optional_artifacts"]["cloud_proposal_valid_count"], 1)

            # 3. Mock root bridge optional metrics
            bdir = root / "bridge"
            bdir.mkdir()
            bgaps = bdir / "knowledge_gaps.jsonl"
            bres = bdir / "knowledge_gaps.resolved.jsonl"
            besc = bdir / "knowledge_gap_escalation.json"
            bcfg = bdir / "sentinel_config.json"
            bgaps.write_text(json.dumps({"topic": "kmod", "anomaly_code": "EDR_KERNEL_MODULE_ACTIVITY"}) + "\n", encoding="utf-8")
            besc.write_text(json.dumps({"unique_gap_count": 3, "gaps_by_skill": {"usb_and_storage": []}, "generated_utc": "2026-12-06T00:00:00Z"}), encoding="utf-8")
            bcfg.write_text(json.dumps({"ai_advisor": {"knowledge_gap_escalate_threshold": 3, "knowledge_gap_escalate_target": "cloud"}}), encoding="utf-8")

            bm = collect_knowledge_gap_bridge_metrics(gaps_file=bgaps, resolved_file=bres, escalation_file=besc, config_file=bcfg)
            self.assertEqual(bm["daemon_unresolved_gaps"], 1)
            self.assertEqual(len(bm["unresolved_entries"]), 1)
            self.assertEqual(bm["unresolved_entries"][0]["anomaly_code"], "EDR_KERNEL_MODULE_ACTIVITY")
            self.assertTrue(bm["daemon_escalation_active"])
            self.assertEqual(bm["escalate_threshold"], 3)
            self.assertEqual(bm["escalate_target"], "cloud")

            # 3b. Failed cloud proposal surfaces error instead of falsely marking ready
            (ustate / "cloud_skill_patch_proposal.json").write_text(
                json.dumps({"ok": False, "error": "GEMINI_API_KEY missing", "valid_patches": [], "rejected_patches": []}),
                encoding="utf-8",
            )
            kl_err = read_knowledge_loop_metrics(sentinel_stack_dir=root / "sentinel-stack", user_state_dir=ustate)
            self.assertFalse(kl_err["optional_artifacts"]["cloud_proposal_ready"])
            self.assertIn("GEMINI_API_KEY missing", kl_err["optional_artifacts"]["cloud_proposal_error"])

            # 4. Journal parser recognizes [Knowledge Gap] and [Knowledge Gap Escalation]
            ev_gap = parse_sentinel_log_line(
                "[2026-12-06 03:00:00] [sentinel-agent] [INFO] [Knowledge Gap] Recorded self-reported gap 'zfs' -> /var/lib/sentinel-healer/knowledge_gaps.jsonl",
                source="sentinel-healer",
                ts=1700000001.0,
            )
            self.assertIsNotNone(ev_gap)
            self.assertEqual(ev_gap["category"], "knowledge_gap")
            ev_esc = parse_sentinel_log_line(
                "[2026-12-06 03:00:05] [sentinel-agent] [WARNING] [Knowledge Gap Escalation] 3 unresolved unique Gemma gap(s) reached threshold (3)",
                source="sentinel-healer",
                ts=1700000005.0,
            )
            self.assertIsNotNone(ev_esc)
            self.assertEqual(ev_esc["category"], "knowledge_gap")
            self.assertEqual(ev_esc["severity"], "warn")
            self.assertTrue(ev_esc["details"].get("gap_escalation"))

            # 5. All 5 new AI Knowledge-Gap action buttons exist in Command Deck
            action_ids = {a.id for a in default_actions(root / "sentinel-stack", root / "console", root / "cache.json")}
            for expected_id in (
                "inspect-knowledge-gaps",
                "escalate-gaps-agent",
                "escalate-gaps-cloud",
                "run-gemma-drills",
                "rebuild-gemma-models",
            ):
                self.assertIn(expected_id, action_ids)


class TestExpandedActivityStreamFilters(unittest.TestCase):
    def test_parses_ai_engines_escalations_anomalies_and_ollama_logs(self) -> None:
        now = time.time()

        # 1. Gemini cloud auto-escalation
        ev_cloud_esc = parse_sentinel_log_line(
            "[2026-12-06 01:26:46] [sentinel-agent] [WARNING] [AI Advisor] Auto-escalating 'usbguard:blocked_device:USBGUARD_DEVICE_BLOCKED' to Gemini Flash-Lite (severity=HIGH >= HIGH, reason: Local AI requested cloud second-opinion)...",
            source="sentinel-healer",
            ts=now,
        )
        assert ev_cloud_esc is not None
        self.assertEqual(ev_cloud_esc["category"], "escalation")
        self.assertIn("escalation", ev_cloud_esc["details"]["tags"])
        self.assertIn("gemini", ev_cloud_esc["details"]["tags"])
        self.assertIn("usb", ev_cloud_esc["details"]["tags"])

        # 2. Local Gemma diagnosis with escalate_to_cloud: false MUST NOT be tagged as escalation
        ev_gemma_local = parse_sentinel_log_line(
            '[2026-12-06 02:02:56] [sentinel-agent] [WARNING] [AI Advisor Diagnosis] Provider: gemma4-fast [$0.00 (Local Ollama)] | Component: usbguard:blocked_device | Code: USBGUARD_DEVICE_BLOCKED | Verdict: SUSPICIOUS | Root Cause: test | Risk: LOW | Confidence: 0.90 | {"ai_advice": {"escalate_to_cloud": false}}',
            source="sentinel-healer",
            ts=now + 1,
        )
        assert ev_gemma_local is not None
        self.assertEqual(ev_gemma_local["category"], "ai_advisor")
        self.assertIn("gemma", ev_gemma_local["details"]["tags"])
        self.assertIn("ollama", ev_gemma_local["details"]["tags"])
        self.assertNotIn("escalation", ev_gemma_local["details"]["tags"])
        self.assertNotIn("gemini", ev_gemma_local["details"]["tags"])

        # 3. Local Gemma diagnosis with escalate_to_cloud: true IS tagged as escalation
        ev_gemma_req_esc = parse_sentinel_log_line(
            '[2026-12-06 01:26:46] [sentinel-agent] [WARNING] [AI Advisor Diagnosis] Provider: gemma4-fast [$0.00 (Local Ollama)] | Component: usbguard:blocked_device | Code: USBGUARD_DEVICE_BLOCKED | Verdict: SUSPICIOUS | Root Cause: test | Risk: HIGH | Confidence: 1.00 | {"ai_advice": {"escalate_to_cloud": true}}',
            source="sentinel-healer",
            ts=now + 2,
        )
        assert ev_gemma_req_esc is not None
        self.assertIn("escalation", ev_gemma_req_esc["details"]["tags"])
        self.assertIn("gemma", ev_gemma_req_esc["details"]["tags"])

        # 4. Individual [Anomaly 1/3] [CRITICAL] EDR item
        ev_anom_item = parse_sentinel_log_line(
            "[2026-12-06 04:50:38] [sentinel-agent] [WARNING] [Anomaly 1/2] [CRITICAL] EDR_TEMP_EXECUTABLE_DROPPED (edr_inotify:/tmp/dropper): Real-time inotify detected executable/ELF dropped in temp path",
            source="sentinel-healer",
            ts=now + 3,
        )
        assert ev_anom_item is not None
        self.assertEqual(ev_anom_item["category"], "anomaly")
        self.assertEqual(ev_anom_item["severity"], "alert")
        self.assertEqual(ev_anom_item["title"], "Anomaly: EDR_TEMP_EXECUTABLE_DROPPED")
        self.assertIn("edr", ev_anom_item["details"]["tags"])

        # 4b. Routine scan start & AI startup banner must not pollute EDR/Network/Gemini filters
        ev_sweep = parse_sentinel_log_line(
            "[2026-12-06 17:26:26] [sentinel-agent] [INFO] Starting Local System Sentinel, Kernel EDR & Network Share scan...",
            source="sentinel-healer",
            ts=now + 3.5,
        )
        assert ev_sweep is not None
        self.assertEqual(ev_sweep["category"], "scan")
        self.assertNotIn("edr", ev_sweep["details"]["tags"])
        self.assertNotIn("network", ev_sweep["details"]["tags"])

        ev_init = parse_sentinel_log_line(
            "[2026-12-06 04:54:51] [sentinel-agent] [INFO] AI Advisor initialized successfully (provider: 'ollama_first', ollama: 'gemma4-fast', daily cloud cap: 10).",
            source="sentinel-healer",
            ts=now + 3.6,
        )
        assert ev_init is not None
        self.assertIn("gemma", ev_init["details"]["tags"])
        self.assertIn("ollama", ev_init["details"]["tags"])
        self.assertNotIn("gemini", ev_init["details"]["tags"])

        # 5. Ollama service parser: drops polling noise, captures inference & errors
        self.assertIsNone(
            parse_sentinel_log_line(
                '[GIN] 2026/12/06 - 13:33:18 | 200 | 8.31ms | 127.0.0.1 | GET "/api/tags"',
                source="ollama",
                ts=now + 4,
            )
        )
        self.assertIsNone(
            parse_sentinel_log_line(
                "slot launch_slot_: id  0 | task 1936 | processing task, is_child = 0",
                source="ollama",
                ts=now + 5,
            )
        )
        ev_ol_ok = parse_sentinel_log_line(
            '[GIN] 2026/12/06 - 13:35:00 | 200 | 2.14s | 127.0.0.1 | POST "/api/chat"',
            source="ollama",
            ts=now + 6,
        )
        assert ev_ol_ok is not None
        self.assertEqual(ev_ol_ok["source"], "ollama")
        self.assertEqual(ev_ol_ok["severity"], "ok")
        self.assertIn("ollama", ev_ol_ok["details"]["tags"])

        ev_ol_err = parse_sentinel_log_line(
            '[GIN] 2026/12/05 - 22:20:15 | 500 | 5.84s | 127.0.0.1 | POST "/api/chat"',
            source="ollama",
            ts=now + 7,
        )
        assert ev_ol_err is not None
        self.assertEqual(ev_ol_err["severity"], "alert")
        self.assertIn("HTTP 500", ev_ol_err["title"])

    def test_storage_filters_legacy_untagged_rows(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = TelemetryStore(Path(td) / "legacy.db", retention_hours=24)
            try:
                now = time.time()
                # Insert legacy row directly into SQLite without tags in details_json
                with store._lock:
                    store._conn.execute(
                        """
                        INSERT INTO events (ts, source, severity, category, title, message, details_json, dedup_key)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            now - 10,
                            "actions",
                            "info",
                            "operator",
                            "Launched: Escalate Gaps -> Cloud",
                            "Opened gnome-terminal running `python3 scripts/train_gemma_from_gaps.py --escalate cloud`",
                            json.dumps({"action_id": "escalate-gaps-cloud"}),
                            "legacy-1",
                        ),
                    )
                    store._conn.commit()

                for src_filter in ("agent-escalations", "gemini", "gemma", "knowledge-gap", "actions"):
                    rows = store.list_events(source=src_filter)
                    self.assertEqual(len(rows), 1, f"Expected legacy row to match source={src_filter}")
                    self.assertIn("escalation", rows[0]["details"]["tags"])
                    self.assertIn("gemini", rows[0]["details"]["tags"])
            finally:
                store.close()


class TestGenerativeUIHUD(unittest.TestCase):
    def test_presets_normalizer_and_digest(self) -> None:
        from sentinel_console.genui_engine import (
            WIDGET_TYPES,
            build_telemetry_digest,
            normalize_blueprint,
            preset_blueprints,
        )

        presets = preset_blueprints()
        self.assertGreaterEqual(len(presets), 6)
        for p in presets:
            bp = normalize_blueprint(p["blueprint"], valid_action_ids={"sentinel-status", "verify-ledger"})
            self.assertTrue(bp["title"])
            self.assertGreaterEqual(len(bp["widgets"]), 3)
            for w in bp["widgets"]:
                self.assertIn(w["type"], WIDGET_TYPES)
                self.assertIn(w["span"], (3, 4, 6, 8, 12))

        coerced = normalize_blueprint(
            {
                "title": "Coerce Test",
                "accent": "invalid",
                "rationale": "6,4",
                "widgets": [
                    {"id": "w1", "type": "gauge", "title": "Gauges", "span": 6, "config": {"gauges": ["gpu", "vram"]}},
                    {"id": "w1", "type": "ollama", "title": "Ollama", "span": 4, "config": {}},
                ],
            },
            valid_action_ids={"sentinel-status"},
        )
        self.assertEqual(coerced["accent"], "cyan")
        self.assertEqual(coerced["widgets"][0]["type"], "gauge_cluster")
        self.assertEqual(coerced["widgets"][1]["id"], "w1-2")
        # Auto-balanced 6+4 -> 6+6
        self.assertEqual(coerced["widgets"][1]["span"], 6)
        self.assertTrue(coerced["suggested_followups"])

        digest = build_telemetry_digest(
            {"host": {"hostname": "box"}, "cpu": {"percent": 15.0}, "memory": {"percent": 40.0}},
            recent_events=[],
            actions=[{"id": "sentinel-status"}],
        )
        self.assertEqual(digest["host"], "box")
        self.assertEqual(digest["action_ids"], ["sentinel-status"])

    def test_genui_http_endpoints_and_workspaces(self) -> None:
        from unittest import mock
        from sentinel_console.genui_engine import preset_blueprints

        with tempfile.TemporaryDirectory() as td:
            cfg = ConsoleConfig(
                host="127.0.0.1",
                port=18789,
                state_dir=Path(td) / "state",
                config_dir=Path(td) / "config",
                bridge_snapshot_path=Path(td) / "no-bridge.json",
            )
            server, runtime = create_server(cfg, enable_journal_watcher=False)
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{cfg.port}"
            try:
                with urllib.request.urlopen(f"{base}/api/v1/genui/presets", timeout=3) as resp:
                    presets_res = json.loads(resp.read().decode("utf-8"))
                self.assertGreaterEqual(len(presets_res["presets"]), 6)

                # Save, list, and delete workspace
                req_save = urllib.request.Request(
                    f"{base}/api/v1/genui/workspaces",
                    data=json.dumps({"name": "Test View", "blueprint": preset_blueprints()[1]["blueprint"]}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-Console-Token": runtime.api_token, "Origin": base},
                    method="POST",
                )
                with urllib.request.urlopen(req_save, timeout=3) as resp:
                    saved = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(saved["ok"])
                wid = saved["workspace"]["id"]

                with urllib.request.urlopen(f"{base}/api/v1/genui/workspaces", timeout=3) as resp:
                    listed = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(listed["count"], 1)

                req_del = urllib.request.Request(
                    f"{base}/api/v1/genui/workspaces/{wid}/delete",
                    data=b"{}",
                    headers={"Content-Type": "application/json", "X-Console-Token": runtime.api_token, "Origin": base},
                    method="POST",
                )
                with urllib.request.urlopen(req_del, timeout=3) as resp:
                    deleted = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(deleted["ok"])

                # Mocked Ollama generation call
                mock_resp_payload = {
                    "message": {
                        "content": json.dumps(
                            {
                                "title": "Mock GenUI",
                                "subtitle": "Test",
                                "accent": "violet",
                                "density": "compact",
                                "rationale": "Testing local Ollama GenUI.",
                                "suggested_followups": ["Add process table"],
                                "widgets": [
                                    {"id": "k1", "type": "kpi_strip", "title": "Vitals", "span": 12, "config": {"metrics": ["cpu", "gpu"]}}
                                ],
                            }
                        )
                    }
                }

                class FakeResp:
                    def __enter__(self):
                        return self

                    def __exit__(self, *args):
                        return False

                    def read(self):
                        return json.dumps(mock_resp_payload).encode("utf-8")

                real_urlopen = urllib.request.urlopen

                def selective_urlopen(req, *args, **kwargs):
                    url = req.full_url if hasattr(req, "full_url") else str(req)
                    if "11434" in url:
                        return FakeResp()
                    return real_urlopen(req, *args, **kwargs)

                with mock.patch("sentinel_console.genui_engine.safe_urlopen", side_effect=selective_urlopen):
                    req_gen = urllib.request.Request(
                        f"{base}/api/v1/genui/generate",
                        data=json.dumps({"prompt": "Show CPU and GPU vitals", "model": "gemma4-fast:latest"}).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-Console-Token": runtime.api_token, "Origin": base},
                        method="POST",
                    )
                    with urllib.request.urlopen(req_gen, timeout=5) as resp:
                        gen_res = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(gen_res["ok"])
                self.assertEqual(gen_res["blueprint"]["title"], "Mock GenUI")
            finally:
                server.shutdown()
                server.server_close()
                runtime.stop()

    def test_unity_hud_capability_and_actions_gating(self) -> None:
        from unittest import mock
        from sentinel_console.actions import default_actions, detect_installed_capabilities

        with tempfile.TemporaryDirectory() as td:
            fake_home = Path(td)
            stack_dir = fake_home / "sentinel-stack"
            stack_dir.mkdir()
            with mock.patch("sentinel_console.actions.Path.home", return_value=fake_home), \
                 mock.patch(
                     "sentinel_console.actions.Path.exists",
                     autospec=True,
                     side_effect=lambda p: False
                     if str(p) in (
                         "/usr/bin/fritshield-unity-hud",
                         "/opt/sentinel-healer/fritshield_unity/hud_server.py",
                         "/opt/sentinel-healer/scripts/install-unity-hud.sh",
                         "/opt/sentinel-healer/scripts/uninstall-unity-hud.sh",
                         "/etc/fritshield-unity/disabled",
                     )
                     else os.path.exists(p),
                 ):
                caps_before = detect_installed_capabilities(stack_dir)
                self.assertNotIn("unity_hud", caps_before)
                self.assertNotIn("unity_lifecycle", caps_before)

                (fake_home / ".local" / "bin").mkdir(parents=True)
                (fake_home / ".local" / "bin" / "fritshield-unity-hud").write_text("#!/bin/sh\n", encoding="utf-8")
                (stack_dir / "scripts").mkdir(parents=True)
                (stack_dir / "scripts" / "uninstall-unity-hud.sh").write_text("#!/bin/sh\n", encoding="utf-8")
                caps_after = detect_installed_capabilities(stack_dir)
                self.assertIn("unity_hud", caps_after)
                self.assertIn("unity_lifecycle", caps_after)

            actions = default_actions(stack_dir, fake_home / "sentinel-console", fake_home / "cache.json")
            unity_actions = {a.id: a for a in actions if a.requires_capability == "unity_hud"}
            self.assertIn("unity-hud-open", unity_actions)
            self.assertIn("unity-hud-status", unity_actions)
            self.assertIn("unity-hud-uninstall-preview", unity_actions)
            for act in unity_actions.values():
                self.assertFalse(act.requires_root)
                self.assertNotIn("git push", act.command)
            lifecycle_actions = {a.id: a for a in actions if a.requires_capability == "unity_lifecycle"}
            self.assertIn("unity-hud-uninstall", lifecycle_actions)
            self.assertIn("unity-hud-install", lifecycle_actions)
            for act in lifecycle_actions.values():
                self.assertNotIn("git push", act.command)

    def test_legacy_hud_redirects_to_fritshield_unity_hud(self) -> None:
        import http.client

        repo_root = Path(__file__).resolve().parent.parent
        launcher = repo_root / "scripts" / "launch-console.sh"

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            cfg = ConsoleConfig(
                host="127.0.0.1",
                port=18788,
                state_dir=td_path / "state",
                config_dir=td_path / "config",
                bridge_snapshot_path=td_path / "no-bridge.json",
                token_socket_path=None,
                unity_hud_url="http://127.0.0.1:18797",
                redirect_to_unity=True,
            )
            server, runtime = create_server(cfg, enable_journal_watcher=False)
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            thread.start()
            try:
                # 1. Visiting legacy root `/` returns 302 redirect to Unity HUD URL
                conn = http.client.HTTPConnection("127.0.0.1", cfg.port, timeout=3)
                conn.request("GET", "/", headers={"Host": f"127.0.0.1:{cfg.port}"})
                resp = conn.getresponse()
                body = resp.read().decode("utf-8")
                self.assertEqual(resp.status, 302)
                self.assertEqual(resp.getheader("Location"), "http://127.0.0.1:18797/")
                self.assertIn("http://127.0.0.1:18797/", body)
                conn.close()

                # 2. Explicit `?legacy=1` still serves legacy Sentinel Console fallback HTML
                conn = http.client.HTTPConnection("127.0.0.1", cfg.port, timeout=3)
                conn.request("GET", "/?legacy=1", headers={"Host": f"127.0.0.1:{cfg.port}"})
                resp = conn.getresponse()
                legacy_html = resp.read().decode("utf-8")
                self.assertEqual(resp.status, 200)
                self.assertIn(runtime.api_token, legacy_html)
                conn.close()

                # 3. API health endpoint stays JSON
                conn = http.client.HTTPConnection("127.0.0.1", cfg.port, timeout=3)
                conn.request("GET", "/api/v1/health", headers={"Host": f"127.0.0.1:{cfg.port}"})
                resp = conn.getresponse()
                health = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(resp.status, 200)
                self.assertTrue(health["ok"])
                conn.close()
            finally:
                server.shutdown()
                server.server_close()
                runtime.stop()

            # 4. launch-console.sh redirects to fritshield-unity-ui when Unity is installed in HOME
            fake_home = td_path / "unity_home"
            fake_bin = fake_home / ".local" / "bin"
            fake_bin.mkdir(parents=True)
            fake_unity_ui = fake_bin / "fritshield-unity-ui"
            fake_unity_ui.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            fake_unity_ui.chmod(0o755)

            env = {**os.environ, "HOME": str(fake_home)}
            env.pop("SENTINEL_CONSOLE_URL", None)
            env.pop("SENTINEL_CONSOLE_LEGACY", None)
            dry_unity = subprocess.run(
                [str(launcher), "--dry-run"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn(str(fake_unity_ui), dry_unity.stdout)

            dry_legacy = subprocess.run(
                [str(launcher), "--dry-run", "--legacy"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("http://127.0.0.1:8787/", dry_legacy.stdout)


if __name__ == "__main__":
    unittest.main()
