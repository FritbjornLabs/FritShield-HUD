"""Automated unit and integration test suite for Sentinel Console."""

from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from bridge.sentinel_console_bridge import sanitize_advice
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
            "[OK] Integrity verified (35 files match baseline: fritbjornlabs/clickandbuilds=15, fritbjornlabs/chat=20). Zero tokens used.",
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

                # 2. Index HTML injects per-session CSRF token
                with urllib.request.urlopen(f"{base}/", timeout=3) as resp:
                    html = resp.read().decode("utf-8")
                self.assertIn(runtime.api_token, html)

                # 3. Telemetry & OpenAPI endpoints
                with urllib.request.urlopen(f"{base}/api/v1/telemetry/current", timeout=3) as resp:
                    snap = json.loads(resp.read().decode("utf-8"))
                self.assertIn("cpu", snap)
                self.assertIn("memory", snap)

                with urllib.request.urlopen(f"{base}/api/v1/openapi.json", timeout=3) as resp:
                    spec = json.loads(resp.read().decode("utf-8"))
                self.assertIn("/api/v1/stream", spec["paths"])

                # 4. POST without token is rejected with 401
                req_no_tok = urllib.request.Request(
                    f"{base}/api/v1/actions/sync-status/launch",
                    data=b'{"dry_run": true}',
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req_no_tok, timeout=3)
                self.assertEqual(ctx.exception.code, 401)

                # 5. POST with valid token succeeds in dry_run mode
                req_ok = urllib.request.Request(
                    f"{base}/api/v1/actions/sync-status/launch",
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
                self.assertEqual(res["action_id"], "sync-status")

                # 6. Cross-origin POST is rejected with 403
                req_evil = urllib.request.Request(
                    f"{base}/api/v1/actions/sync-status/launch",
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
            finally:
                server.shutdown()
                server.server_close()
                runtime.stop()


if __name__ == "__main__":
    unittest.main()
