"""Tests for the zero-touch FritShield-HUD Hive telemetry bridge (/api/v1/hive/status)."""

import http.client
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path

from sentinel_console.bridge_client import HiveSnapshotClient
from sentinel_console.config import ConsoleConfig
from sentinel_console.server import create_server


class TestHiveTelemetryBridge(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.hive_snapshot = self.root / "hive_snapshot.json"
        self.cfg = ConsoleConfig(
            host="127.0.0.1",
            port=18799,
            state_dir=self.root / "state",
            config_dir=self.root / "config",
            bridge_snapshot_path=self.root / "bridge.json",
            hive_snapshot_path=self.hive_snapshot,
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
        finally:
            server.shutdown()
            server.server_close()
            runtime.stop()


if __name__ == "__main__":
    unittest.main()
