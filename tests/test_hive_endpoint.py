"""Tests for the zero-touch FritShield-HUD Hive telemetry bridge (/api/v1/hive/status)."""

import http.client
import json
import os
import stat
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from sentinel_console.bridge_client import HiveSnapshotClient, UpdaterSnapshotClient
from sentinel_console.config import ConsoleConfig
from sentinel_console.server import create_server


class TestHiveTelemetryBridge(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.hive_snapshot = self.root / "hive_snapshot.json"
        self.updater_status = self.root / "updater_status.json"
        self.cfg = ConsoleConfig(
            host="127.0.0.1",
            port=18799,
            state_dir=self.root / "state",
            config_dir=self.root / "config",
            bridge_snapshot_path=self.root / "bridge.json",
            hive_snapshot_path=self.hive_snapshot,
            updater_status_path=self.updater_status,
            token_socket_path=None,
        )

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_hive_snapshot_client_missing_and_symlink_rejected(self) -> None:
        client = HiveSnapshotClient(self.hive_snapshot)
        missing = client.read()
        self.assertFalse(missing["connected"])
        self.assertEqual(missing["node_count"], 0)

        real_file = self.root / "real.json"
        real_file.write_text('{"node_count": 1}', encoding="utf-8")
        os.symlink(real_file, self.hive_snapshot)
        self.assertFalse(client.read()["connected"])

    def test_http_api_hive_status_endpoint(self) -> None:
        self.hive_snapshot.write_text(
            json.dumps({
                "schema_version": "1.0",
                "collected_at": 1_900_000_000.0,
                "host": "linux-hub",
                "rule_version": 4,
                "node_count": 2,
                "connected_nodes": [{"node_id": "ws01", "attestation_score": 98.5}],
                "correlation_alerts": [{"alert_id": "a1", "severity": "high"}],
                "recent_broadcasts": [],
                "delegation_queue": {"queued": 0, "dispatched": 1, "completed": 3, "failed": 0},
                "website_sentinel": {"status": "clean", "checked_files": 42},
                "host_drives": {"status": "scanned"},
                "remote_targets": [],
                "ledger_tip": {"valid": True, "seq": 12},
            }),
            encoding="utf-8",
        )
        server, runtime = create_server(self.cfg, enable_journal_watcher=False)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/v1/hive/status", headers={"Host": f"127.0.0.1:{port}"})
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(data["connected"])
            self.assertEqual(data["rule_version"], 4)
            self.assertEqual(data["node_count"], 2)
            self.assertEqual(data["website_sentinel"]["status"], "clean")
            conn.close()

            # Check Fritnet Hive Command Deck actions are registered
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/v1/actions?all=1", headers={"Host": f"127.0.0.1:{port}"})
            act_resp = conn.getresponse()
            self.assertEqual(act_resp.status, 200)
            actions = json.loads(act_resp.read().decode("utf-8"))["actions"]
            action_ids = {a["id"] for a in actions}
            for expected_id in ("hive-host-start", "hive-configure-net", "hive-discover", "hive-client-start", "hive-client-pair", "hive-push-update", "hive-push-clam", "suite-git-pull-all"):
                self.assertIn(expected_id, action_ids)
            conn.close()

            # Check GET /api/v1/updater/status
            self.updater_status.write_text(
                json.dumps({
                    "last_check_epoch": 1_900_000_000.0,
                    "last_check_utc": "2026-12-11T00:00:00Z",
                    "auto_update": True,
                    "poll_interval_sec": 900,
                    "repos": [{"name": "sentinel-stack", "status": "up_to_date", "commit": "abc1234"}],
                }),
                encoding="utf-8",
            )
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/v1/updater/status", headers={"Host": f"127.0.0.1:{port}"})
            u_resp = conn.getresponse()
            self.assertEqual(u_resp.status, 200)
            u_data = json.loads(u_resp.read().decode("utf-8"))
            self.assertTrue(u_data["connected"])
            self.assertEqual(u_data["repos"][0]["commit"], "abc1234")
            conn.close()
        finally:
            server.shutdown()
            server.server_close()
            runtime.stop()

    def test_http_api_hive_discover_and_pair_with_token_auth(self) -> None:
        # Spin up a mock Fritnet Host Hive HTTP server
        class _MockHiveHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_GET(self):
                if self.path == "/hive/v1/discover":
                    body = json.dumps({"service": "fritnet-host-hive", "hostname": "mock-hub", "schema_version": "1.0"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            def do_POST(self):
                if self.path == "/hive/v1/pair":
                    length = int(self.headers.get("Content-Length", "0"))
                    payload = json.loads(self.rfile.read(length).decode("utf-8"))
                    if payload.get("pair_code") == "FRIT-TEST-1234-ABCD":
                        body = json.dumps({"ok": True, "token": "c" * 64}).encode("utf-8")
                        self.send_response(200)
                    else:
                        body = json.dumps({"ok": False, "error": "invalid_code"}).encode("utf-8")
                        self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

        mock_host = HTTPServer(("127.0.0.1", 0), _MockHiveHandler)
        mock_port = mock_host.server_address[1]
        mock_thread = threading.Thread(target=mock_host.serve_forever, daemon=True)
        mock_thread.start()

        server, runtime = create_server(self.cfg, enable_journal_watcher=False)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            # POST without X-Console-Token must be rejected (401)
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("POST", "/api/v1/hive/discover", body=b"{}", headers={"Host": f"127.0.0.1:{port}", "Content-Type": "application/json"})
            self.assertEqual(conn.getresponse().status, 401)
            conn.close()

            # POST /api/v1/hive/discover with token
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "POST",
                "/api/v1/hive/discover",
                body=json.dumps({"port": mock_port, "candidate": "127.0.0.1"}).encode("utf-8"),
                headers={"Host": f"127.0.0.1:{port}", "Content-Type": "application/json", "X-Console-Token": runtime.api_token},
            )
            d_resp = conn.getresponse()
            self.assertEqual(d_resp.status, 200)
            d_data = json.loads(d_resp.read().decode("utf-8"))
            self.assertTrue(d_data["found"])
            self.assertEqual(d_data["host"]["hostname"], "mock-hub")
            conn.close()

            # POST /api/v1/hive/pair with isolated HOME
            with patch.object(Path, "home", return_value=self.root):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request(
                    "POST",
                    "/api/v1/hive/pair",
                    body=json.dumps({"pair_code": "FRIT-TEST-1234-ABCD", "host_url": f"http://127.0.0.1:{mock_port}", "node_id": "ws-hud"}).encode("utf-8"),
                    headers={"Host": f"127.0.0.1:{port}", "Content-Type": "application/json", "X-Console-Token": runtime.api_token},
                )
                p_resp = conn.getresponse()
                self.assertEqual(p_resp.status, 200)
                p_data = json.loads(p_resp.read().decode("utf-8"))
                self.assertTrue(p_data["ok"])
                tok_file = self.root / ".config" / "fritshield-net" / "node.token"
                self.assertTrue(tok_file.is_file())
                self.assertEqual(stat.S_IMODE(tok_file.stat().st_mode), 0o600)
                conn.close()
        finally:
            mock_host.shutdown()
            mock_host.server_close()
            server.shutdown()
            server.server_close()
            runtime.stop()

    def test_action_capability_filtering_and_monitoring_installed_flags(self) -> None:
        from sentinel_console.actions import ActionRegistry

        reg = ActionRegistry(
            sentinel_stack_dir=self.root / "sentinel-stack",
            console_repo_dir=self.root / "sentinel-console",
            local_cache_path=self.root / "cache.json",
            custom_actions_path=self.root / "custom.json",
        )
        with patch("sentinel_console.actions.detect_installed_capabilities", return_value=set()):
            filtered_ids = {a.id for a in reg.list_actions()}
            self.assertIn("suite-git-pull-all", filtered_ids)
            self.assertIn("install-webapp", filtered_ids)
            self.assertIn("monitoring-pause-cli", filtered_ids)
            self.assertIn("monitoring-resume-cli", filtered_ids)
            self.assertNotIn("sentinel-status", filtered_ids)
            self.assertNotIn("website-scan", filtered_ids)
            self.assertNotIn("hive-host-start", filtered_ids)
            self.assertNotIn("net-wg-status", filtered_ids)

            all_ids = {a.id for a in reg.list_actions(include_unavailable=True)}
            self.assertIn("sentinel-status", all_ids)
            self.assertIn("website-scan", all_ids)
            self.assertIn("hive-host-start", all_ids)

        server, runtime = create_server(self.cfg, enable_journal_watcher=False)
        try:
            state = runtime.get_monitoring_state(
                services=[
                    {"name": "sentinel-healer.service", "load_state": "not-found", "active_state": "inactive", "sub_state": "dead"},
                    {"name": "website-sentinel.timer", "load_state": "not-found", "active_state": "inactive", "sub_state": "dead"},
                    {"name": "ollama.service", "load_state": "loaded", "active_state": "active", "sub_state": "running"},
                ]
            )
            units = state["units"]
            self.assertFalse(units["healer"]["installed"])
            self.assertFalse(units["website"]["installed"])
            self.assertTrue(units["ollama"]["installed"])
            self.assertTrue(units["ollama"]["active"])
        finally:
            server.server_close()
            runtime.stop()


if __name__ == "__main__":
    unittest.main()
