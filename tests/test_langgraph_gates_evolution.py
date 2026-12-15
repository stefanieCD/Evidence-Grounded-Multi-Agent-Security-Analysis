"""Comprehensive tests for LangGraph StateGraph orchestration, Admission/Exit gates,
8KB context budget cropping, and full offline self-evolution (discover -> A/B -> promote -> rollback).
"""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from agentguard.alert_workbench import AlertWorkbench
from agentguard.evolution import EvolutionManager, PROBLEM_TAXONOMY, run_offline_ab_eval
from agentguard.graph_orchestrator import langgraph_status
from agentguard.multi_agent import MultiAgentRunner
from agentguard.orchestration_gates import (
    crop_evidence_context,
    estimate_context_capacity,
    evaluate_admission,
    evaluate_exit,
)
from agentguard.orchestration_policy import (
    PolicyRegistry,
    apply_policy_to_plan,
    compose_prompt,
    default_policy,
    validate_policy,
)
from agentguard.server import Application, Handler, private_write


class LangGraphOrchestrationTests(unittest.TestCase):
    def test_state_graph_executes_langgraph_when_available_and_matches_stdlib_fallback(self):
        status = langgraph_status()
        run_auto = MultiAgentRunner(
            "lg-auto-0001",
            {"orchestration": "multi_agent_v1", "scenario": "mixed", "mode": "demo", "policy": "full"},
            {},
            lambda _r: None,
        ).execute()
        run_fallback = MultiAgentRunner(
            "lg-fb-0001",
            {
                "orchestration": "multi_agent_v1",
                "scenario": "mixed",
                "mode": "demo",
                "policy": "full",
                "graph_backend": "stdlib_fallback",
            },
            {},
            lambda _r: None,
        ).execute()

        self.assertTrue(run_auto["audit"]["valid"])
        self.assertTrue(run_fallback["audit"]["valid"])
        graph_auto = run_auto["collaboration"]["graph"]
        graph_fb = run_fallback["collaboration"]["graph"]
        expected_backend = "langgraph" if status["langgraph_available"] else "stdlib_fallback"
        self.assertEqual(graph_auto["backend"], expected_backend)
        self.assertEqual(graph_fb["backend"], "stdlib_fallback")
        self.assertGreaterEqual(graph_auto["checkpoint_count"], 6)
        nodes = [step["node"] for step in graph_auto["node_trace"]]
        self.assertEqual(
            nodes,
            ["intake", "admission_gate", "planner", "workers", "critic", "host_verify", "exit_gate"],
        )
        self.assertEqual(
            {f["rule"] for f in run_auto["findings"]},
            {f["rule"] for f in run_fallback["findings"]},
        )
        self.assertEqual(graph_auto["exit_gate"]["decision"], "migrate_to_tool")
        self.assertIn("admission_gate", graph_auto["mermaid"])

    def test_policy_changes_role_division_and_dag_dependencies(self):
        policy = default_policy()
        policy["id"] = "POL-test-dag"
        policy["version"] = 2
        policy["role_division"] = "split_high_volume_logs"
        policy["dependency_topology"] = "config_before_log"
        policy["prompt_profile"]["strict_citation_reminder"] = True
        validated = validate_policy(policy)

        custom = {
            "name": "分片与依赖测试",
            "auth_logs": [
                {"user": "alice", "ip": "198.51.100.1", "result": "failure", "timestamp": f"2026-12-01T00:00:0{i}+08:00"}
                for i in range(6)
            ] + [
                {"user": "root", "ip": "198.51.100.2", "result": "success", "timestamp": "2026-12-01T00:01:00+08:00"},
            ],
            "config": {"permit_root_login": True, "password_auth": True, "admin_bind": "0.0.0.0"},
        }
        run = MultiAgentRunner(
            "lg-pol-0001",
            {
                "orchestration": "multi_agent_v1",
                "scenario": "mixed",
                "custom_data": custom,
                "mode": "demo",
                "policy": "full",
                "orchestration_policy": validated,
            },
            {},
            lambda _r: None,
        ).execute()
        self.assertTrue(run["audit"]["valid"])
        tasks = run["collaboration"]["tasks"]
        log_tasks = [t for t in tasks if t["role"] == "log"]
        cfg_tasks = [t for t in tasks if t["role"] == "config"]
        self.assertEqual(len(log_tasks), 2)
        self.assertEqual(len(cfg_tasks), 1)
        for lt in log_tasks:
            self.assertIn(cfg_tasks[0]["id"], lt["depends_on"])
        prompt = compose_prompt("BASE", validated, "worker_directive")
        self.assertIn("BASE", prompt)
        self.assertIn("引用硬约束", prompt)


class AdmissionExitGateTests(unittest.TestCase):
    def _alert(self, **patch):
        base = {
            "id": "a" * 16,
            "external_id": "ext-1",
            "producer": "Suricata",
            "title": "Modbus 写寄存器",
            "severity": "high",
            "observed_at": "2026-12-15T01:00:00Z",
            "src_ip": "198.51.100.10",
            "dst_ip": "198.51.100.20",
            "protocol": "modbus_tcp",
            "modbus": {"transaction_id": 1, "unit_id": 1, "function_code": 16, "address": 100, "quantity": 2},
        }
        base.update(patch)
        return base

    def test_8kb_context_cropper_keeps_payload_within_budget(self):
        alert = self._alert(description="超长描述 " * 200)
        views = {
            "log_agent": {
                "agent": "log_agent",
                "status": "complete",
                "records": [
                    {
                        "id": f"L{i:06d}",
                        "line": i,
                        "host": "eng-01",
                        "timestamp_iso": "2026-12-15T01:00:00Z",
                        "service": "sysmon",
                        "kind": "event",
                        "fields": {"EventID": 3, "Detail": "x" * 300},
                    }
                    for i in range(1, 45)
                ],
                "limitations": [],
            },
            "traffic_agent": {"agent": "traffic_agent", "status": "complete", "flows": [{"id": "F-1", "src_ip": "198.51.100.10", "dst_ip": "198.51.100.20", "protocol": "TCP"}], "limitations": []},
            "asset_agent": {"agent": "asset_agent", "status": "complete", "source_asset": {"id": "s1", "name": "ENG", "zone": "运维区"}, "target_asset": {"id": "t1", "name": "PLC", "zone": "现场区"}, "authorization_relation": "not_registered", "limitations": []},
            "protocol_agent": {"agent": "protocol_agent", "status": "complete", "observations": [{"kind": "function_code", "value": 16, "operation": "write"}], "limitations": []},
        }
        cropped = crop_evidence_context(alert, views, budget_bytes=8192)
        self.assertGreater(cropped["raw_bytes"], 8192)
        self.assertLessEqual(cropped["cropped_bytes"], 8192)
        self.assertTrue(cropped["within_budget"])
        self.assertTrue(cropped["truncated"])
        self.assertGreater(cropped["omitted_records"], 0)
        cap = estimate_context_capacity(budget_bytes=8192)
        self.assertGreater(cap["estimated_max_cited_records"], 10)

    def test_admission_three_outcomes(self):
        good_views = {
            "log_agent": {"agent": "log_agent", "status": "complete", "records": [{"id": "L1"}], "limitations": []},
            "traffic_agent": {"agent": "traffic_agent", "status": "complete", "flows": [{"id": "F1"}], "limitations": []},
            "asset_agent": {"agent": "asset_agent", "status": "complete", "source_asset": {"id": "s", "zone": "运维区"}, "target_asset": {"id": "t", "zone": "现场区"}, "authorization_relation": "not_registered", "limitations": []},
            "protocol_agent": {"agent": "protocol_agent", "status": "complete", "observations": [{"value": 16}], "limitations": []},
        }
        admitted = evaluate_admission(self._alert(), good_views, incident={"priority": "P1"})
        self.assertEqual(admitted["decision"], "admit")
        self.assertTrue(admitted["admitted"])

        low_views = {
            **good_views,
            "asset_agent": {"agent": "asset_agent", "status": "complete", "source_asset": {"id": "s", "zone": "控制区"}, "target_asset": {"id": "t", "zone": "控制区"}, "authorization_relation": "registered_authorized", "limitations": []},
            "protocol_agent": {"agent": "protocol_agent", "status": "complete", "observations": [{"value": 3}], "limitations": []},
        }
        stay = evaluate_admission(
            self._alert(severity="low", modbus={"transaction_id": 1, "unit_id": 1, "function_code": 3, "address": 1, "quantity": 1}),
            low_views,
            incident={"priority": "P3"},
        )
        self.assertEqual(stay["decision"], "stay_sequential")

        bad_views = {
            "log_agent": {"agent": "log_agent", "status": "unavailable", "records": [], "limitations": ["不可读"]},
            "traffic_agent": {"agent": "traffic_agent", "status": "unavailable", "flows": [], "limitations": ["不可读"]},
            "asset_agent": {"agent": "asset_agent", "status": "partial", "source_asset": None, "target_asset": None, "authorization_relation": "unknown", "limitations": ["缺资产"]},
            "protocol_agent": {"agent": "protocol_agent", "status": "not_requested", "observations": [], "limitations": []},
        }
        rejected = evaluate_admission(self._alert(protocol=None, modbus=None), bad_views)
        self.assertEqual(rejected["decision"], "reject_to_upstream")

    def test_exit_three_outcomes(self):
        alert = self._alert()
        complete_review = {
            "digest": "d" * 64,
            "roles": {"critic_agent": {"unresolved_roles": []}},
            "model_reporter": {"accepted": [{"claim": "ok", "status": "verified_citations"}], "rejected": []},
        }
        mig = evaluate_exit(alert, review=complete_review)
        self.assertEqual(mig["decision"], "migrate_to_tool")
        self.assertTrue(mig["migration_packet"]["read_only"])

        partial_review = {
            "digest": "d" * 64,
            "roles": {
                "log_agent": {"limitations": ["缺日志"]},
                "critic_agent": {"unresolved_roles": ["log_agent"]},
            },
        }
        hold = evaluate_exit(alert, review=partial_review)
        self.assertEqual(hold["decision"], "hold_for_evidence")
        self.assertTrue(hold["missing_evidence"])

        ret = evaluate_exit(alert, review=None, run={"status": "failed", "audit": {"valid": False}, "findings": []})
        self.assertEqual(ret["decision"], "return_to_upstream")


class OfflineSelfEvolutionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.app = Application(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_nine_problem_taxonomy_and_failure_discovery_from_historical_runs(self):
        self.assertEqual(len(PROBLEM_TAXONOMY), 9)
        # Seed a historical multi-agent run with 8 auth records + rejected candidate + degraded status
        fake_run = {
            "id": "1" * 16,
            "status": "degraded",
            "findings": [],
            "rejected_findings": [{"rule": "root_login", "reason": "引用越界"}],
            "collaboration": {
                "tasks": [
                    {"id": "T001", "role": "log", "evidence_ids": [f"E{i}" for i in range(8)], "depends_on": [], "status": "completed", "fallback": "deterministic_rules"},
                    {"id": "T002", "role": "config", "evidence_ids": ["E9"], "depends_on": [], "status": "completed"},
                ],
                "metrics": {"rechecks": 2},
            },
        }
        self.app.runs[fake_run["id"]] = fake_run

        proposed = self.app.evolution.propose()
        kinds = {item["kind"] for item in proposed["created"]}
        self.assertTrue({"role_imbalance_failure", "dependency_gap_failure", "prompt_citation_failure", "recheck_loop_inefficiency"} <= kinds)
        for item in proposed["created"]:
            self.assertIn("candidate_policy", item)
            self.assertTrue(item["policy_diff"])

    def test_offline_ab_compare_promote_and_rollback(self):
        result = self.app.evolution.auto_evolve(auto_promote=True)
        self.assertGreaterEqual(len(result["compared"]), 3)
        self.assertIsNotNone(result["selected_candidate_id"])
        self.assertIsNotNone(result["promoted_policy"])

        promoted_id = result["promoted_policy"]["id"]
        self.assertEqual(self.app.policy_registry.active()["id"], promoted_id)
        self.assertNotEqual(promoted_id, "POL-baseline-v1")

        # Persistence across restart
        reloaded = PolicyRegistry(self.app, private_write)
        self.assertEqual(reloaded.active()["id"], promoted_id)
        self.assertTrue(reloaded.status()["chain_valid"])

        # Rollback back to baseline
        rb = self.app.evolution.rollback_policy("POL-baseline-v1", "回归测试回滚")
        self.assertEqual(rb["active_policy"]["id"], "POL-baseline-v1")
        self.assertTrue(rb["status"]["chain_valid"])

    def test_http_endpoints_for_gates_policy_and_evolution(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.app = self.app
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            def call(path, method="GET", body=None, csrf=True):
                headers = {"Accept": "application/json"}
                data = None
                if method != "GET":
                    headers["Content-Type"] = "application/json"
                    if csrf:
                        headers["X-CSRF-Token"] = self.app.token
                    data = json.dumps({} if body is None else body).encode("utf-8")
                req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method)
                with urllib.request.urlopen(req, timeout=20) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8"))

            code, orch = call("/api/collaboration")
            self.assertEqual(code, 200)
            self.assertIn("graph_runtime", orch)
            self.assertIn("active_policy", orch)

            code, sample = call("/api/alert-workbench/samples/unregistered_write", "POST", {})
            self.assertEqual(code, 201)
            alert_id = sample["alert"]["id"]
            self.assertIn("admission_gate", sample["alert"]["review"])
            self.assertIn("exit_gate", sample["alert"]["review"])

            code, gates = call(f"/api/alerts/{alert_id}/gates")
            self.assertEqual(code, 200)
            self.assertEqual(gates["admission"]["decision"], "admit")
            self.assertEqual(gates["exit"]["decision"], "migrate_to_tool")

            code, pol = call("/api/orchestration/policy")
            self.assertEqual(code, 200)
            self.assertEqual(pol["active_policy_id"], "POL-baseline-v1")

            code, ev = call("/api/evolution/auto-evolve", "POST", {"auto_promote": True})
            self.assertEqual(code, 200)
            self.assertIsNotNone(ev["promoted_policy"])

            code, rb = call("/api/orchestration/policy/rollback", "POST", {"policy_id": "POL-baseline-v1"})
            self.assertEqual(code, 200)
            self.assertEqual(rb["active_policy"]["id"], "POL-baseline-v1")
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
