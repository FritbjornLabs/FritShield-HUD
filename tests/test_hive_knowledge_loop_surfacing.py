"""Tests for Sentinel Console surfacing of FritNet fleet knowledge gaps,
per-node model-quality agreement telemetry, and XSS-safe HUD rendering.

Strictly 100% Python 3 standard library.
"""

from __future__ import annotations

import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from bridge.sentinel_console_bridge import collect_knowledge_gap_bridge_metrics  # noqa: E402
from sentinel_console.bridge_client import HiveSnapshotClient  # noqa: E402
from sentinel_console.collectors import read_knowledge_loop_metrics  # noqa: E402
from sentinel_console.config import ConsoleConfig  # noqa: E402
from sentinel_console.server import create_server  # noqa: E402


class TestBridgeAndCollectorFleetGapMetadata(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_bridge_and_collector_preserve_fleet_fields_and_redact_secrets(self) -> None:
        gaps_file = self.root / "knowledge_gaps.jsonl"
        resolved_file = self.root / "knowledge_gaps.resolved.jsonl"
        escalation_file = self.root / "knowledge_gap_escalation.json"
        config_file = self.root / "sentinel_config.json"

        secret_key = "AI" + "zaSyD-SecretLeakTest1234567890"
        bearer = "Authorization: Bearer supersecret_bearer_token_99"
        entries = [
            {
                "timestamp_utc": "2026-12-13T18:00:00Z",
                "source": "peer_question",
                "model": "qwen2.5:0.5b",
                "topic": f"peer_question:check_token:{secret_key}",
                "what_was_unknown": f"Seen helper with {bearer}?",
                "anomaly_code": "PEER_QUESTION",
                "component": "fritnet-node:ws-laptop",
                "source_node": "ws-laptop",
                "active_model": f"qwen2.5:0.5b token={secret_key}",
                "skill_refs": ["TI-03", f"Bearer {secret_key}"],
                "hardware_tier": 1,
            },
            {
                "timestamp_utc": "2026-12-13T18:01:00Z",
                "source": "peer_deterministic_fallback",
                "model": "deterministic_fallback",
                "topic": "deterministic_fallback:none",
                "what_was_unknown": "Fell back on tier 0",
                "anomaly_code": "PEER_DETERMINISTIC_FALLBACK",
                "component": "fritnet-node:ws-zero",
                "source_node": "ws-zero",
                "active_model": "",
                "skill_refs": [],
                "hardware_tier": 0,
            },
        ]
        gaps_file.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")
        resolved_file.write_text("", encoding="utf-8")

        bridge_metrics = collect_knowledge_gap_bridge_metrics(
            gaps_file=gaps_file,
            resolved_file=resolved_file,
            escalation_file=escalation_file,
            config_file=config_file,
        )
        self.assertEqual(bridge_metrics["daemon_unresolved_gaps"], 2)
        self.assertEqual(len(bridge_metrics["recent_gaps"]), 2)
        self.assertEqual(len(bridge_metrics["unresolved_entries"]), 2)

        for bucket in (bridge_metrics["recent_gaps"], bridge_metrics["unresolved_entries"]):
            g0 = bucket[0]
            self.assertEqual(g0["source_node"], "ws-laptop")
            self.assertEqual(g0["hardware_tier"], 1)
            self.assertIn("TI-03", g0["skill_refs"])
            self.assertIn("[REDACTED", g0["topic"])
            self.assertIn("[REDACTED", g0["active_model"])
            self.assertNotIn(secret_key, json.dumps(g0))
            g1 = bucket[1]
            self.assertEqual(g1["source_node"], "ws-zero")
            self.assertEqual(g1["active_model"], "")
            self.assertEqual(g1["hardware_tier"], 0)

        collector_metrics = read_knowledge_loop_metrics(
            sentinel_stack_dir=self.root / "no-stack",
            user_state_dir=self.root,
        )
        self.assertEqual(collector_metrics["user_unresolved_gaps"], 2)
        cg0 = collector_metrics["recent_user_gaps"][0]
        self.assertEqual(cg0["source_node"], "ws-laptop")
        self.assertEqual(cg0["hardware_tier"], 1)
        self.assertIn("TI-03", cg0["skill_refs"])
        self.assertNotIn(secret_key, json.dumps(cg0))


class TestHiveAndKnowledgeLoopSurfacingAPI(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.bridge_snapshot = self.root / "bridge_snapshot.json"
        self.hive_snapshot = self.root / "hive_snapshot.json"
        self.cfg = ConsoleConfig(
            host="127.0.0.1",
            port=18797,
            state_dir=self.root / "state",
            config_dir=self.root / "config",
            bridge_snapshot_path=self.bridge_snapshot,
            hive_snapshot_path=self.hive_snapshot,
            updater_status_path=self.root / "updater.json",
            token_socket_path=None,
        )

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_hive_snapshot_client_rejects_symlink_and_passes_model_quality_and_fleet_gaps(self) -> None:
        client = HiveSnapshotClient(self.hive_snapshot)
        real_snap = self.root / "real_hive.json"
        real_snap.write_text(json.dumps({"node_count": 1, "collected_at": time.time()}), encoding="utf-8")
        os.symlink(real_snap, self.hive_snapshot)
        self.assertFalse(client.read()["connected"])
        self.hive_snapshot.unlink()

        secret = "AI" + "zaSyD-HiveSecretValue12345678"
        self.hive_snapshot.write_text(
            json.dumps({
                "schema_version": "1.0",
                "collected_at": time.time(),
                "host": "hub-main",
                "rule_version": 9,
                "node_count": 1,
                "connected_nodes": [
                    {
                        "node_id": "ws-qwen",
                        "attestation_score": 96.0,
                        "hardware_tier": 1,
                        "active_model": "qwen2.5:0.5b",
                        "ollama_vs_deterministic_agreement": 0.75,
                        "model_quality": {
                            "ollama_cycles": 4,
                            "agreed_cycles": 3,
                            "disagreed_cycles": 1,
                            "fallback_cycles": 1,
                            "tier1_overrides": 1,
                            "contradictions": 0,
                        },
                    }
                ],
                "model_quality_summary": {
                    "fleet_agreement_rate": 0.75,
                    "total_ollama_cycles": 4,
                    "total_agreed_cycles": 3,
                    "total_fallbacks": 1,
                    "total_overrides": 1,
                    "total_contradictions": 0,
                },
                "fleet_knowledge_gaps": [
                    {
                        "timestamp_utc": "2026-12-13T18:10:00Z",
                        "source": "peer_tier1_guard_override",
                        "model": "qwen2.5:0.5b",
                        "topic": f"tier1_guard_override:qwen:{secret}",
                        "what_was_unknown": "Tier-1 called critical on healthy node",
                        "anomaly_code": "PEER_TIER1_GUARD_OVERRIDE",
                        "component": "fritnet-node:ws-qwen",
                        "source_node": "ws-qwen",
                        "active_model": "qwen2.5:0.5b",
                        "skill_refs": ["TT-01", "CC-01"],
                        "hardware_tier": 1,
                    }
                ],
            }),
            encoding="utf-8",
        )

        read_snap = client.read()
        self.assertTrue(read_snap["connected"])
        self.assertEqual(read_snap["connected_nodes"][0]["ollama_vs_deterministic_agreement"], 0.75)
        self.assertEqual(read_snap["model_quality_summary"]["fleet_agreement_rate"], 0.75)
        self.assertEqual(len(read_snap["fleet_knowledge_gaps"]), 1)
        fg0 = read_snap["fleet_knowledge_gaps"][0]
        self.assertEqual(fg0["source_node"], "ws-qwen")
        self.assertEqual(fg0["active_model"], "qwen2.5:0.5b")
        self.assertEqual(fg0["skill_refs"], ["TT-01", "CC-01"])
        self.assertEqual(fg0["hardware_tier"], 1)
        self.assertNotIn(secret, fg0["topic"])

    def test_http_api_knowledge_loop_and_hive_status_merge_and_deduplicate_fleet_gaps(self) -> None:
        now = time.time()
        shared_gap = {
            "timestamp_utc": "2026-12-13T18:12:00Z",
            "source": "peer_question",
            "topic": "peer_question:unknown_unit",
            "anomaly_code": "PEER_QUESTION",
            "source_node": "ws-alpha",
            "active_model": "qwen2.5:0.5b",
            "skill_refs": ["SH-01"],
            "hardware_tier": 1,
        }
        hive_only_gap = {
            "timestamp_utc": "2026-12-13T18:13:00Z",
            "source": "peer_model_contradiction",
            "topic": "model_contradiction:qwen2_5_0_5b:empty_finding",
            "anomaly_code": "PEER_MODEL_CONTRADICTION",
            "source_node": "ws-beta",
            "active_model": "qwen2.5:0.5b",
            "skill_refs": ["TT-03"],
            "hardware_tier": 1,
        }

        self.bridge_snapshot.write_text(
            json.dumps({
                "collected_at": now,
                "status": {"posture": "NORMAL"},
                "advice": [],
                "ledger": {"valid": True},
                "knowledge_gaps": {
                    "daemon_unresolved_gaps": 1,
                    "daemon_resolved_gaps": 0,
                    "daemon_escalation_active": False,
                    "recent_gaps": [shared_gap],
                },
            }),
            encoding="utf-8",
        )
        self.hive_snapshot.write_text(
            json.dumps({
                "schema_version": "1.0",
                "collected_at": now,
                "host": "hub-01",
                "rule_version": 3,
                "node_count": 2,
                "connected_nodes": [
                    {
                        "node_id": "ws-alpha",
                        "attestation_score": 97.0,
                        "ollama_vs_deterministic_agreement": 0.8,
                        "model_quality": {"ollama_cycles": 5, "agreed_cycles": 4, "disagreed_cycles": 1, "fallback_cycles": 0, "tier1_overrides": 0, "contradictions": 1},
                    },
                    {
                        "node_id": "ws-beta",
                        "attestation_score": 95.0,
                        "ollama_vs_deterministic_agreement": 0.5,
                        "model_quality": {"ollama_cycles": 2, "agreed_cycles": 1, "disagreed_cycles": 1, "fallback_cycles": 1, "tier1_overrides": 0, "contradictions": 1},
                    },
                ],
                "model_quality_summary": {
                    "fleet_agreement_rate": 0.714,
                    "total_ollama_cycles": 7,
                    "total_agreed_cycles": 5,
                    "total_fallbacks": 1,
                    "total_overrides": 0,
                    "total_contradictions": 2,
                },
                "fleet_knowledge_gaps": [shared_gap, hive_only_gap],
            }),
            encoding="utf-8",
        )

        server, runtime = create_server(self.cfg, enable_journal_watcher=False)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]

            # 1. GET /api/v1/knowledge-loop
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/v1/knowledge-loop", headers={"Host": f"127.0.0.1:{port}"})
            kl_resp = conn.getresponse()
            self.assertEqual(kl_resp.status, 200)
            kl_data = json.loads(kl_resp.read().decode("utf-8"))
            conn.close()

            opt = kl_data["optional"]
            self.assertEqual(opt["fleet_gaps_count"], 2)
            self.assertEqual(opt["fleet_model_quality"]["fleet_agreement_rate"], 0.714)
            # Identical shared_gap from bridge + hive must be deduplicated -> 2 unique items
            recent = opt["recent_gaps"]
            self.assertEqual(len(recent), 2)
            by_node = {g["source_node"]: g for g in recent}
            self.assertEqual(by_node["ws-alpha"]["active_model"], "qwen2.5:0.5b")
            self.assertEqual(by_node["ws-alpha"]["skill_refs"], ["SH-01"])
            self.assertEqual(by_node["ws-alpha"]["hardware_tier"], 1)
            self.assertEqual(by_node["ws-beta"]["anomaly_code"], "PEER_MODEL_CONTRADICTION")

            # Also verify ConsoleRuntime.get_knowledge_loop_state preserves 4-arg backwards compatibility
            legacy_4arg = runtime.get_knowledge_loop_state({}, {}, {}, {})
            self.assertIn("fleet_gaps_count", legacy_4arg["optional"])

            # Gate 2 Challenger regression: microsecond +00:00 from bridge/JSONL and whole-second Z from Hive deduplicate cleanly
            micro_gap = {
                "timestamp_utc": "2026-12-13T19:00:00.123456+00:00",
                "source": "peer_question",
                "topic": "peer_question:cross_fmt_dedup",
                "anomaly_code": "PEER_QUESTION",
                "source_node": "ws-alpha",
                "active_model": "qwen2.5:0.5b",
                "skill_refs": ["SH-01"],
                "hardware_tier": 1,
            }
            z_gap = {**micro_gap, "timestamp_utc": "2026-12-13T19:00:00Z"}
            dedup_kl = runtime.get_knowledge_loop_state(
                raw_local={"recent_user_gaps": []},
                ollama={"installed_models": []},
                bridge_data={"connected": True, "knowledge_gaps": {"daemon_unresolved_gaps": 1, "daemon_resolved_gaps": 0, "recent_gaps": [micro_gap]}},
                journal_summary={},
                hive_data={"connected": True, "fleet_knowledge_gaps": [z_gap], "model_quality_summary": None},
            )
            self.assertEqual(len(dedup_kl["optional"]["recent_gaps"]), 1)
            self.assertEqual(dedup_kl["optional"]["recent_gaps"][0]["topic"], "peer_question:cross_fmt_dedup")

            # 2. GET /api/v1/hive/status
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/v1/hive/status", headers={"Host": f"127.0.0.1:{port}"})
            hv_resp = conn.getresponse()
            self.assertEqual(hv_resp.status, 200)
            hv_data = json.loads(hv_resp.read().decode("utf-8"))
            conn.close()

            self.assertEqual(hv_data["model_quality_summary"]["fleet_agreement_rate"], 0.714)
            self.assertEqual(len(hv_data["fleet_knowledge_gaps"]), 2)
            nodes_map = {n["node_id"]: n for n in hv_data["connected_nodes"]}
            self.assertEqual(nodes_map["ws-alpha"]["ollama_vs_deterministic_agreement"], 0.8)
            self.assertEqual(nodes_map["ws-beta"]["ollama_vs_deterministic_agreement"], 0.5)
        finally:
            server.shutdown()
            server.server_close()
            runtime.stop()


class TestFrontendXssSafeRendering(unittest.TestCase):
    def test_app_js_renders_fleet_gaps_and_agreement_xss_safely(self) -> None:
        app_js = (REPO_ROOT / "sentinel_console" / "static" / "app.js").read_text(encoding="utf-8")

        # Knowledge loop gap chips escape source_node and active_model via esc()
        self.assertIn("esc(g.source_node)", app_js)
        self.assertIn("esc(g.active_model)", app_js)
        self.assertIn("kl-gap-chip", app_js)
        self.assertIn("opt.fleet_gaps_count", app_js)
        self.assertIn("opt.fleet_model_quality", app_js)

        # Hive node cards render Agreement: via textContent (lines.push -> p.textContent = ln)
        self.assertIn("n.ollama_vs_deterministic_agreement", app_js)
        self.assertIn("Agreement: ${pct}%", app_js)
        self.assertIn("p.textContent = ln;", app_js)


if __name__ == "__main__":
    unittest.main()
