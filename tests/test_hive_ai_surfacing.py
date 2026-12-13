"""Tests for FritShield-HUD surfacing of peer AI reports, host advisories, and ClamAV results.

Strictly 100% Python 3 standard library.
"""

from __future__ import annotations

import http.client
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinel_console.bridge_client import HiveSnapshotClient  # noqa: E402
from sentinel_console.config import ConsoleConfig  # noqa: E402
from sentinel_console.journal_watcher import parse_sentinel_log_line  # noqa: E402
from sentinel_console.server import create_server  # noqa: E402
from sentinel_console.storage import TelemetryStore  # noqa: E402


class TestHiveJournalParsingAndStorage(unittest.TestCase):
    def test_parse_ai_report_with_detected_and_anomaly_words(self) -> None:
        ts = 1_900_000_000.0
        line_high = (
            "[fritnet-host-hive] [AI_REPORT] node=ws-alpha risk=high verdict=suspicious "
            "skills=TI-01,CC-04 questions=2 summary=Detected anomaly in /tmp/dropper.sh during triage"
        )
        ev = parse_sentinel_log_line(line_high, source="fritnet-hive", ts=ts, cursor="cur-ai-1")
        self.assertIsNotNone(ev)
        assert ev is not None
        self.assertEqual(ev["source"], "fritnet-hive")
        self.assertEqual(ev["category"], "hive")
        self.assertEqual(ev["severity"], "alert")
        self.assertEqual(ev["title"], "Peer AI Report (ws-alpha): HIGH")
        self.assertEqual(ev["details"]["hive_event"], "ai_report")
        self.assertEqual(ev["details"]["node_id"], "ws-alpha")
        self.assertEqual(ev["details"]["risk_level"], "high")
        self.assertEqual(ev["details"]["verdict"], "suspicious")
        self.assertEqual(ev["details"]["skill_refs"], ["TI-01", "CC-04"])
        self.assertEqual(ev["details"]["questions_count"], 2)
        self.assertIn("Detected anomaly", ev["details"]["summary"])
        self.assertIn("hive", ev["details"]["tags"])
        self.assertIn("gemma", ev["details"]["tags"])
        self.assertNotIn("anomaly", ev["details"]["tags"])

        line_med = (
            "[fritnet-host-hive] [AI_REPORT] node=ws-beta risk=medium verdict=monitor "
            "skills=SH-01 questions=0 summary=Detected service restart"
        )
        ev_med = parse_sentinel_log_line(line_med, source="fritnet-hive", ts=ts + 1, cursor="cur-ai-2")
        self.assertIsNotNone(ev_med)
        assert ev_med is not None
        self.assertEqual(ev_med["category"], "hive")
        self.assertEqual(ev_med["severity"], "warn")
        self.assertIn("hive", ev_med["details"]["tags"])

        line_low = (
            "[fritnet-host-hive] [AI_REPORT] node=ws-gamma risk=low verdict=benign "
            "skills=TT-01 questions=0 summary=Endpoint posture healthy"
        )
        ev_low = parse_sentinel_log_line(line_low, source="fritnet-hive", ts=ts + 2, cursor="cur-ai-3")
        self.assertIsNotNone(ev_low)
        assert ev_low is not None
        self.assertEqual(ev_low["category"], "hive")
        self.assertEqual(ev_low["severity"], "ok")
        self.assertIn("hive", ev_low["details"]["tags"])
        self.assertIn("gemma", ev_low["details"]["tags"])

    def test_parse_clam_result_and_legacy_clam_severity(self) -> None:
        ts = 1_900_000_010.0
        line_inf = (
            "[fritnet-host-hive] [CLAM_RESULT] node=ws-beta status=infected "
            "scanner=clamscan infected=2 quarantined=1 paths=/tmp"
        )
        ev = parse_sentinel_log_line(line_inf, source="fritnet-hive", ts=ts, cursor="cur-clam-1")
        self.assertIsNotNone(ev)
        assert ev is not None
        self.assertEqual(ev["category"], "hive")
        self.assertEqual(ev["severity"], "alert")
        self.assertEqual(ev["title"], "ClamAV Result (ws-beta): INFECTED")
        self.assertEqual(ev["details"]["hive_event"], "clam_result")
        self.assertEqual(ev["details"]["node_id"], "ws-beta")
        self.assertEqual(ev["details"]["clam_status"], "infected")
        self.assertEqual(ev["details"]["scanner"], "clamscan")
        self.assertEqual(ev["details"]["infected_count"], 2)
        self.assertEqual(ev["details"]["quarantined_count"], 1)
        self.assertIn("hive", ev["details"]["tags"])
        self.assertIn("malware", ev["details"]["tags"])

        line_clean = (
            "[fritnet-host-hive] [CLAM_RESULT] node=host status=clean "
            "scanner=clamdscan infected=0 quarantined=0 paths=/tmp"
        )
        ev_clean = parse_sentinel_log_line(line_clean, source="fritnet-hive", ts=ts + 1, cursor="cur-clam-2")
        self.assertIsNotNone(ev_clean)
        assert ev_clean is not None
        self.assertEqual(ev_clean["category"], "hive")
        self.assertEqual(ev_clean["severity"], "ok")
        self.assertIn("hive", ev_clean["details"]["tags"])
        self.assertIn("malware", ev_clean["details"]["tags"])

        # Legacy [CLAM] severity mapping: alert when infected > 0, ok when infected=0
        ev_legacy_inf = parse_sentinel_log_line(
            "[fritnet-host-hive] [CLAM] status=infected infected=1",
            source="fritnet-hive",
            ts=ts + 2,
            cursor="cur-clam-3",
        )
        assert ev_legacy_inf is not None
        self.assertEqual(ev_legacy_inf["severity"], "alert")

        ev_legacy_clean = parse_sentinel_log_line(
            "[fritnet-host-hive] [CLAM] status=clean infected=0",
            source="fritnet-hive",
            ts=ts + 3,
            cursor="cur-clam-4",
        )
        assert ev_legacy_clean is not None
        self.assertEqual(ev_legacy_clean["severity"], "ok")

    def test_telemetry_store_filters_fritnet_hive_and_category_hive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = TelemetryStore(Path(td) / "telemetry.db")
            try:
                ts = time.time()
                ev_ai = parse_sentinel_log_line(
                    "[fritnet-host-hive] [AI_REPORT] node=ws-1 risk=high verdict=suspicious skills=TI-01 questions=1 summary=Detected anomaly",
                    source="fritnet-hive",
                    ts=ts,
                    cursor="k1",
                )
                ev_clam = parse_sentinel_log_line(
                    "[fritnet-host-hive] [CLAM_RESULT] node=ws-1 status=clean scanner=clamscan infected=0 quarantined=0 paths=/tmp",
                    source="fritnet-hive",
                    ts=ts + 1,
                    cursor="k2",
                )
                ev_other = parse_sentinel_log_line(
                    "[sentinel-agent] [INFO] All checks nominal (HEALTHY)",
                    source="sentinel-healer",
                    ts=ts + 2,
                    cursor="k3",
                )
                for ev in (ev_ai, ev_clam, ev_other):
                    assert ev is not None
                    store.add_event(**ev)

                hive_by_src = store.list_events(source="fritnet-hive")
                self.assertEqual(len(hive_by_src), 2)
                self.assertTrue(all(e["source"] == "fritnet-hive" for e in hive_by_src))

                hive_by_cat = store.list_events(category="hive")
                self.assertEqual(len(hive_by_cat), 2)
                self.assertTrue(all(e["category"] == "hive" for e in hive_by_cat))

                malware_events = store.list_events(category="malware")
                self.assertEqual(len(malware_events), 1)
                self.assertEqual(malware_events[0]["details"]["hive_event"], "clam_result")

                gemma_events = store.list_events(source="gemma")
                self.assertEqual(len(gemma_events), 1)
                self.assertEqual(gemma_events[0]["details"]["hive_event"], "ai_report")
            finally:
                store.close()


class TestHiveSnapshotClientAndHttpSurfacing(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.hive_snapshot = self.root / "hive_snapshot.json"
        self.cfg = ConsoleConfig(
            host="127.0.0.1",
            port=18798,
            state_dir=self.root / "state",
            config_dir=self.root / "config",
            bridge_snapshot_path=self.root / "bridge.json",
            hive_snapshot_path=self.hive_snapshot,
            updater_status_path=self.root / "updater.json",
            token_socket_path=None,
        )

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_hive_snapshot_client_disconnected_defaults_and_passthrough(self) -> None:
        client = HiveSnapshotClient(self.hive_snapshot)
        disc = client.read()
        self.assertFalse(disc["connected"])
        self.assertIsNone(disc["posture"])
        self.assertIsNone(disc["c2_directives"])
        self.assertEqual(disc["ai_advisories"], [])
        self.assertEqual(disc["peer_clam_results"], [])

        payload = {
            "schema_version": "1.0",
            "collected_at": time.time(),
            "host": "hub-01",
            "rule_version": 7,
            "node_count": 1,
            "posture": {"host_posture": "ELEVATED", "node_postures": {"ws-1": "ELEVATED"}},
            "c2_directives": {"counts": {"queued": 0, "dispatched": 1, "applied": 2}},
            "ai_advisories": [{"advisory_id": "adv-1", "node_id": "ws-1", "verdict": "action_recommended"}],
            "peer_clam_results": [{"node_id": "ws-1", "status": "infected", "infected": ["/tmp/eicar"]}],
            "connected_nodes": [
                {
                    "node_id": "ws-1",
                    "attestation_score": 78.0,
                    "ai_report": {"risk_level": "high", "summary": "Dropper in /tmp", "skill_refs": ["TI-02"]},
                    "host_ai_advisory": {"advisory_id": "adv-1", "verdict": "action_recommended"},
                    "last_clam_result": {"status": "infected", "infected": ["/tmp/eicar"], "quarantined": []},
                }
            ],
        }
        self.hive_snapshot.write_text(json.dumps(payload), encoding="utf-8")
        res = client.read()
        self.assertTrue(res["connected"])
        self.assertEqual(res["posture"]["host_posture"], "ELEVATED")
        self.assertEqual(res["c2_directives"]["counts"]["applied"], 2)
        self.assertEqual(res["ai_advisories"][0]["advisory_id"], "adv-1")
        self.assertEqual(res["peer_clam_results"][0]["status"], "infected")
        node0 = res["connected_nodes"][0]
        self.assertEqual(node0["ai_report"]["risk_level"], "high")
        self.assertEqual(node0["host_ai_advisory"]["verdict"], "action_recommended")
        self.assertEqual(node0["last_clam_result"]["status"], "infected")

    def test_http_api_hive_status_openapi_and_events_endpoints(self) -> None:
        self.hive_snapshot.write_text(
            json.dumps({
                "schema_version": "1.0",
                "collected_at": time.time(),
                "host": "hub-01",
                "rule_version": 5,
                "node_count": 1,
                "posture": {"host_posture": "NORMAL", "node_postures": {"ws-alpha": "NORMAL"}},
                "c2_directives": {"counts": {"queued": 0, "dispatched": 0, "applied": 1}},
                "ai_advisories": [
                    {
                        "advisory_id": "adv-99",
                        "node_id": "ws-alpha",
                        "verdict": "monitor",
                        "summary": "Review /tmp/script.sh",
                    }
                ],
                "peer_clam_results": [
                    {"node_id": "ws-alpha", "status": "clean", "infected": [], "quarantined": []}
                ],
                "clam_scan": {"status": "clean", "infected": [], "scanned_paths": ["/tmp"]},
                "connected_nodes": [
                    {
                        "node_id": "ws-alpha",
                        "attestation_score": 91.0,
                        "ai_report": {
                            "risk_level": "medium",
                            "summary": "Unsigned script in /tmp",
                            "skill_refs": ["TI-02"],
                            "findings": [{"category": "file", "indicator": "/tmp/script.sh", "severity": "medium"}],
                            "peer_questions": ["Seen on peers?"],
                        },
                        "host_ai_advisory": {
                            "verdict": "monitor",
                            "summary": "Not observed on peers",
                            "correlated_peers": [],
                            "recommended_c2_action": None,
                        },
                        "last_clam_result": {"status": "clean", "infected": [], "quarantined": []},
                    }
                ],
            }),
            encoding="utf-8",
        )

        server, runtime = create_server(self.cfg, enable_journal_watcher=False)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            ev_ai = parse_sentinel_log_line(
                "[fritnet-host-hive] [AI_REPORT] node=ws-alpha risk=medium verdict=monitor skills=TI-02 questions=1 summary=Detected script",
                source="fritnet-hive",
                ts=time.time(),
                cursor="http-c1",
            )
            ev_clam = parse_sentinel_log_line(
                "[fritnet-host-hive] [CLAM_RESULT] node=ws-alpha status=clean scanner=clamscan infected=0 quarantined=0 paths=/tmp",
                source="fritnet-hive",
                ts=time.time() + 1,
                cursor="http-c2",
            )
            assert ev_ai is not None and ev_clam is not None
            runtime.store.add_event(**ev_ai)
            runtime.store.add_event(**ev_clam)

            port = server.server_address[1]
            headers = {"Host": f"127.0.0.1:{port}"}

            # 1. /api/v1/hive/status
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/v1/hive/status", headers=headers)
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            hive_data = json.loads(resp.read().decode("utf-8"))
            conn.close()
            self.assertEqual(hive_data["ai_advisories"][0]["advisory_id"], "adv-99")
            self.assertEqual(hive_data["peer_clam_results"][0]["status"], "clean")
            node = hive_data["connected_nodes"][0]
            self.assertEqual(node["ai_report"]["skill_refs"], ["TI-02"])
            self.assertEqual(node["host_ai_advisory"]["verdict"], "monitor")
            self.assertEqual(node["last_clam_result"]["status"], "clean")

            # 2. /api/v1/events?source=fritnet-hive&category=hive
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/v1/events?source=fritnet-hive&category=hive", headers=headers)
            ev_resp = conn.getresponse()
            self.assertEqual(ev_resp.status, 200)
            ev_data = json.loads(ev_resp.read().decode("utf-8"))
            conn.close()
            self.assertEqual(ev_data["count"], 2)

            # 3. /api/v1/openapi.json enums
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/v1/openapi.json", headers=headers)
            oa_resp = conn.getresponse()
            self.assertEqual(oa_resp.status, 200)
            spec = json.loads(oa_resp.read().decode("utf-8"))
            conn.close()
            params = {p["name"]: p["schema"]["enum"] for p in spec["paths"]["/api/v1/events"]["get"]["parameters"] if "enum" in p.get("schema", {})}
            self.assertIn("fritnet-hive", params["source"])
            self.assertIn("hive", params["category"])
        finally:
            server.shutdown()
            server.server_close()
            runtime.stop()

    def test_static_ui_html_and_js_hive_ai_surfacing(self) -> None:
        index_html = (REPO_ROOT / "sentinel_console" / "static" / "index.html").read_text(encoding="utf-8")
        app_js = (REPO_ROOT / "sentinel_console" / "static" / "app.js").read_text(encoding="utf-8")

        self.assertIn('<option value="fritnet-hive">', index_html)
        self.assertIn('<option value="hive">', index_html)

        self.assertIn('hive: "ev-tag-hive"', app_js)
        self.assertIn("data.ai_advisories", app_js)
        self.assertIn("data.peer_clam_results", app_js)
        self.assertIn("n.ai_report", app_js)
        self.assertIn("n.host_ai_advisory", app_js)
        self.assertIn("n.last_clam_result", app_js)
        self.assertIn("textContent =", app_js)


if __name__ == "__main__":
    unittest.main()
