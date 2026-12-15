import copy
from pathlib import Path
import tempfile
import unittest

from agentguard.alert_workbench import AlertWorkbench
from agentguard.server import private_write
from agentguard.sources import SourceError


class FakeTraffic:
    def __init__(self, bundles=None):
        self.bundles = bundles or {}

    def get(self, identifier):
        if identifier not in self.bundles:
            raise SourceError("missing", 404)
        return copy.deepcopy(self.bundles[identifier])


class FakeApp:
    def __init__(self, data_dir, analyses=None, traffic=None):
        self.data_dir = Path(data_dir)
        self.analyses = analyses or {}
        self.traffic = FakeTraffic(traffic)

    def get_analysis(self, identifier):
        return copy.deepcopy(self.analyses.get(identifier))


def external_alert(**patch):
    value = {
        "external_id": "suricata-1001",
        "producer": "Suricata",
        "title": "Modbus write observed",
        "severity": "high",
        "observed_at": "2026-11-04T01:00:00Z",
        "description": "Synthetic external sensor assertion",
        "src_ip": "192.0.2.10",
        "dst_ip": "192.0.2.20",
        "protocol": "modbus_tcp",
        "modbus": {"transaction_id": 7, "unit_id": 1, "function_code": 16,
                   "address": 100, "quantity": 2},
        "references": {
            "analysis_id": "a" * 16,
            "record_ids": ["L000001"],
            "traffic_analysis_id": "b" * 16,
            "flow_ids": ["F-1"],
        },
    }
    value.update(patch)
    return value


class AlertWorkbenchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        analysis = {
            "id": "a" * 16,
            "audit": {"valid": True},
            "records": [{
                "id": "L000001", "line": 1, "sha256": "c" * 64, "host": "hmi",
                "timestamp_iso": "2026-11-04T01:00:00+00:00", "service": "sysmon",
                "kind": "event", "fields": {"EventID": 3},
            }],
        }
        traffic = {
            "id": "b" * 16,
            "audit": {"valid": True},
            "result": {"flows": [{
                "id": "F-1", "start_time": "2026-11-04T01:00:00Z",
                "end_time": "2026-11-04T01:00:01Z",
                "src_ip": "192.0.2.10", "src_port": 50000,
                "dst_ip": "192.0.2.20", "dst_port": 502, "protocol": "tcp",
                "bytes_to_server": 20, "bytes_to_client": 12,
            }]},
        }
        self.app = FakeApp(self.temp.name, {"a" * 16: analysis}, {"b" * 16: traffic})
        self.manager = AlertWorkbench(self.app, private_write)

    def tearDown(self):
        self.temp.cleanup()

    def assets(self, authorized=True):
        source = self.manager.put_asset({
            "name": "HMI", "kind": "workstation", "addresses": ["192.0.2.10"],
            "zone": "控制区", "criticality": "high", "protocols": ["modbus_tcp"],
        })
        target = self.manager.put_asset({
            "name": "PLC-1", "kind": "controller", "addresses": ["192.0.2.20"],
            "zone": "现场设备区", "criticality": "high", "protocols": ["modbus_tcp"],
        })
        if authorized:
            source = self.manager.put_asset({
                "name": "HMI", "kind": "workstation", "addresses": ["192.0.2.10"],
                "zone": "控制区", "criticality": "high", "protocols": ["modbus_tcp"],
                "authorized_peers": [target["id"]],
            }, source["id"])
        return source, target

    def test_asset_graph_uses_only_manual_registry(self):
        source, target = self.assets()
        graph = self.manager.asset_graph()
        self.assertEqual(graph["counts"], {"nodes": 2, "edges": 1})
        self.assertEqual(graph["edges"][0]["source"], "asset-" + source["id"])
        self.assertEqual(graph["edges"][0]["target"], "asset-" + target["id"])
        self.assertEqual(graph["edges"][0]["assessment"], "manually_registered")

    def test_external_alert_is_idempotent_and_conflict_is_rejected(self):
        first = self.manager.ingest_alert(external_alert())
        second = self.manager.ingest_alert(external_alert())
        self.assertFalse(first["duplicate"])
        self.assertTrue(second["duplicate"])
        self.assertEqual(first["alert"]["id"], second["alert"]["id"])
        with self.assertRaises(SourceError) as caught:
            self.manager.ingest_alert(external_alert(title="changed"))
        self.assertEqual(caught.exception.status, 409)

    def test_post_alert_roles_read_only_explicit_references(self):
        self.assets(authorized=True)
        alert = self.manager.ingest_alert(external_alert())["alert"]
        reviewed = self.manager.investigate(alert["id"])
        self.assertEqual(reviewed["status"], "advised")
        self.assertEqual(reviewed["review"]["outcome"], "complete")
        roles = reviewed["review"]["roles"]
        self.assertEqual(roles["log_agent"]["records"][0]["id"], "L000001")
        self.assertEqual(roles["traffic_agent"]["flows"][0]["id"], "F-1")
        self.assertEqual(roles["asset_agent"]["authorization_relation"], "registered_authorized")
        self.assertEqual(roles["protocol_agent"]["observations"][0]["operation"], "write")
        self.assertFalse(roles["critic_agent"]["checks"]["model_used"])
        self.assertEqual(reviewed["review"]["reporter_agent"]["assessment"], "needs_human_review")
        self.assertGreaterEqual(reviewed["review"]["processing_ms"], 0)

    def test_missing_evidence_and_asset_yield_partial_advice(self):
        alert = self.manager.ingest_alert(external_alert(
            references={"analysis_id": "d" * 16, "record_ids": ["L000001"]},
            src_ip="203.0.113.1", dst_ip="203.0.113.2",
        ))["alert"]
        reviewed = self.manager.investigate(alert["id"])
        self.assertEqual(reviewed["status"], "advised")
        self.assertEqual(reviewed["review"]["outcome"], "partial")
        self.assertEqual(reviewed["review"]["roles"]["log_agent"]["status"], "unavailable")
        self.assertEqual(reviewed["review"]["roles"]["asset_agent"]["authorization_relation"], "unknown")

    def test_token_is_hashed_rotated_and_survives_restart(self):
        token = self.manager.rotate_token()["ingest_token"]
        self.assertTrue(self.manager.authenticate(token))
        persisted = (Path(self.temp.name) / "alert_workbench.json").read_text()
        self.assertNotIn(token, persisted)
        replacement = self.manager.rotate_token()["ingest_token"]
        self.assertFalse(self.manager.authenticate(token))
        restarted = AlertWorkbench(self.app, private_write)
        self.assertTrue(restarted.authenticate(replacement))

    def test_shared_address_is_not_automatically_merged(self):
        self.manager.put_asset({
            "name": "Gateway", "kind": "gateway", "addresses": ["192.0.2.1"],
            "zone": "边界", "criticality": "medium",
        })
        with self.assertRaises(SourceError) as caught:
            self.manager.put_asset({
                "name": "Other", "kind": "device", "addresses": ["192.0.2.1"],
                "zone": "边界", "criticality": "low",
            })
        self.assertEqual(caught.exception.status, 409)

    def test_model_reporter_keeps_only_claims_with_in_scope_citations(self):
        self.assets(authorized=False)
        alert = self.manager.ingest_alert(external_alert())["alert"]

        def fake_model(payload):
            self.assertIn("asset_agent:authorization_relation", payload["citable_references"])
            return {"findings": [
                {"claim": "工程站到 PLC 的写操作未在资产表登记", "check": "核对变更单",
                 "evidence": ["asset_agent:authorization_relation", "protocol_agent:function_code", "log_agent:L000001"]},
                {"claim": "日志显示攻击者已横向移动", "check": "", "evidence": ["log_agent:L999999"]},
                {"claim": "PLC 已确认入侵", "check": "", "evidence": ["alert:title"]},
                {"claim": "没有引用的结论", "check": "", "evidence": []},
            ], "tool_requests": []}

        reviewed = self.manager.investigate(alert["id"], use_model=True, _model_call=fake_model)
        reporter = reviewed["review"]["model_reporter"]
        self.assertEqual([item["claim"] for item in reporter["accepted"]], ["工程站到 PLC 的写操作未在资产表登记"])
        reasons = {item["claim"]: item["reason"] for item in reporter["rejected"]}
        self.assertIn("范围外", reasons["日志显示攻击者已横向移动"])
        self.assertIn("已确认入侵", reasons["PLC 已确认入侵"])
        self.assertIn("引用为空", reasons["没有引用的结论"])
        self.assertTrue(reviewed["review"]["roles"]["critic_agent"]["checks"]["model_used"])
        self.assertEqual(reviewed["status"], "advised")

    def test_model_reporter_failure_keeps_host_advice(self):
        from agentguard.model import ModelError
        alert = self.manager.ingest_alert(external_alert())["alert"]

        def failing(_):
            raise ModelError("timeout", code="timeout")

        reviewed = self.manager.investigate(alert["id"], use_model=True, _model_call=failing)
        self.assertEqual(reviewed["review"]["model_reporter"]["status"], "failed")
        self.assertEqual(reviewed["review"]["model_reporter"]["error"], "timeout")
        self.assertTrue(reviewed["review"]["reporter_agent"]["suggestions"])
        second = self.manager.ingest_alert(external_alert(external_id="other"))["alert"]
        with self.assertRaises(SourceError) as caught:
            self.manager.investigate(second["id"], use_model=True)
        self.assertEqual(caught.exception.status, 409)
        self.assertEqual(self.manager.get_alert(second["id"])["status"], "received")

    def test_soc_demo_triage_intel_graph_and_feedback(self):
        result = self.manager.run_soc_demo()
        self.assertGreater(result["summary"]["alerts"], 100)
        self.assertTrue(result["attack_chains"])
        again = self.manager.run_soc_demo()
        self.assertEqual(again["summary"]["alerts"], result["summary"]["alerts"])
        self.assertEqual(len(self.manager.list_intel()["reports"]), 1)
        top = result["incidents"][0]
        self.assertTrue(any(f["name"] == "intel_hit" for f in result["incidents"][1]["factors"] + top["factors"]))
        graph = self.manager.threat_graph()
        kinds = graph["counts"]["by_kind"]
        for kind in ("asset", "incident", "technique", "mitigation", "report", "ipv4"):
            self.assertIn(kind, kinds)
        self.assertTrue(any(e["kind"] == "seen_in_incident" for e in graph["edges"]))
        labeled = self.manager.label_incident(top["id"], {"label": "true_positive"})
        self.assertEqual(next(r for r in labeled["incidents"] if r["id"] == top["id"])["feedback"], 1)
        with self.assertRaises(SourceError):
            self.manager.label_incident(top["id"], {"label": "maybe"})
        restarted = AlertWorkbench(self.app, private_write)
        self.assertEqual(restarted.state["incident_feedback"][top["id"]], 1)

    def test_intel_model_requires_configured_paid_endpoint(self):
        self.app.settings = {"base_url": "", "model": "", "api_key": ""}
        with self.assertRaises(SourceError) as caught:
            self.manager.add_intel({"title": "x", "text": "203.0.113.5", "use_model": True})
        self.assertEqual(caught.exception.status, 409)
        report = self.manager.add_intel({"title": "x", "text": "203.0.113.5 and T1110"})
        self.assertEqual(report["method"], "rule")
        self.assertEqual(self.manager.get_intel(report["id"])["counts"], {"attack_technique": 1, "ipv4": 1})

    def test_three_bounded_modbus_samples_cover_relation_and_failure(self):
        catalog = self.manager.sample_catalog()
        self.assertEqual(catalog["protocol"], "modbus_tcp")
        self.assertEqual(len(catalog["scenarios"]), 3)

        read = self.manager.run_sample("authorized_read")
        self.assertEqual(read["alert"]["status"], "advised")
        self.assertEqual(
            read["alert"]["review"]["roles"]["asset_agent"]["authorization_relation"],
            "registered_authorized",
        )

        write = self.manager.run_sample("unregistered_write")
        self.assertEqual(
            write["alert"]["review"]["roles"]["asset_agent"]["authorization_relation"],
            "not_registered",
        )
        self.assertEqual(
            write["alert"]["review"]["roles"]["protocol_agent"]["observations"][0]["operation"],
            "write",
        )

        failed = self.manager.run_sample("evidence_unavailable")
        self.assertEqual(failed["alert"]["review"]["outcome"], "partial")
        self.assertEqual(failed["alert"]["review"]["roles"]["log_agent"]["status"], "unavailable")
        duplicate = self.manager.run_sample("authorized_read")
        self.assertTrue(duplicate["duplicate"])
        self.assertEqual(duplicate["alert"]["id"], read["alert"]["id"])

