from copy import deepcopy
import json
import os
import tempfile
import time
import unittest
from unittest.mock import patch

from agentguard.server import Application
from agentguard import batch
from agentguard.security import verify_bundle
from agentguard.windows_delta import prepare
from agentguard.windows_runtime import start
from agentguard.windows_investigation_audit import verify_investigation
from tests.test_windows_case import event
from tests.test_windows_context_runtime import source


class WindowsDeltaTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {"AGENTGUARD_API_KEY": "", "AGENTGUARD_BASE_URL": "", "AGENTGUARD_MODEL": ""})
        self.env.start()
        self.temp = tempfile.TemporaryDirectory()
        self.app = Application(self.temp.name)
        self.child = event(second=10, ProcessGuid="{child}", ParentProcessGuid="{parent}", Image="net.exe", CommandLine="net user review /add")
        self.a = source("a", [self.child, event(10, second=11, SourceProcessGUID="{child}", TargetProcessGUID="{other}", SourceImage="net.exe", TargetImage="normal.exe")])
        self.b = source("b", [event(second=9, ProcessGuid="{parent}", Image="cmd.exe")])
        self.app.save_source_analysis(self.a)
        self.seed = self.run_request({"analysis_id": self.a["id"], "adaptive": True, "hayabusa_mode": "skip", "context_scope": "incident"})

    def tearDown(self):
        self.app.integrations.close()
        self.temp.cleanup()
        self.env.stop()

    def run_request(self, fields, run_id=None):
        result = start(self.app, {"orchestration": "windows_multi_agent_v1", "mode": "demo", **fields}, run_id=run_id)
        ident = result["id"]
        if ident is None:
            return result
        until = time.monotonic()+10
        while ident in self.app.active_runners and time.monotonic() < until:
            time.sleep(.01)
        self.assertNotIn(ident, self.app.active_runners)
        return self.app.get_run(ident)

    def update(self, source_run=None, analysis=None, **extra):
        analysis = analysis or self.b
        self.app.save_source_analysis(analysis)
        return self.run_request({"delta_source_run_id": (source_run or self.seed)["id"], "context_analysis_ids": [analysis["id"]], **extra})

    def test_late_parent_uses_only_delta_tasks_preserves_source_and_resolves(self):
        before = deepcopy(self.seed)
        run = self.update()
        self.assertEqual(run["status"], "completed", run["summary"])
        self.assertTrue(verify_bundle(run)["valid"], run["audit"])
        inv = run["collaboration"]["investigation"]
        self.assertEqual(inv["coverage"]["new_records"], 1)
        self.assertTrue(any(q["kind"] == "parent_process" and q["status"] == "resolved" for q in inv["issues"]))
        self.assertEqual(run["collaboration"]["plan"]["source"], "host_live_delta")
        self.assertTrue(all(t["new_evidence_ids"] and t["action"] == "live_evidence_delta" for t in run["collaboration"]["tasks"]))
        self.assertEqual(self.app.get_run(self.seed["id"]), before)
        self.assertNotIn("source_bundle", json.dumps(inv))
        self.assertEqual(self.update(run), {"id": None, "skipped": True, "reason": "未发现与案件有关且尚未分析的新原始事件；不调用模型", "new_evidence_ids": []})

    def test_duplicate_and_unrelated_data_do_not_expand_existing_unselected_records(self):
        for incoming in (source("c", [self.child]), source("d", [event(host="foreign", second=9, ProcessGuid="{parent}")])):
            self.app.save_source_analysis(incoming)
            result = prepare(self.app, self.seed["id"], [incoming["id"]])
            self.assertFalse(result["eligible"], result)
        self.assertEqual(self.app.active, 0)

    def test_semantic_json_duplicate_never_calls_model(self):
        raw = json.dumps(self.child, sort_keys=True, separators=(",", ":"))
        duplicate = batch.AnalysisRunner("c"*16, {"format": "windows_event", "filename": "semantic.jsonl", "text": raw}).execute()
        self.assertNotEqual(duplicate["records"][0]["sha256"], self.a["records"][0]["sha256"])
        self.app.save_source_analysis(duplicate)
        self.assertFalse(prepare(self.app, self.seed["id"], [duplicate["id"]])["eligible"])

    def test_second_arrival_carries_unmatched_issue_ledger(self):
        first = self.update()
        activity = source("c", [event(3, second=12, ProcessGuid="{child}", Image="net.exe", DestinationIp="192.0.2.10", DestinationPort="443")])
        second = self.update(first, activity)
        self.assertTrue(second["audit"]["valid"], second["audit"])
        proof = second["collaboration"]["investigation"]["live_delta"]
        self.assertTrue(any(q["kind"] == "parent_process" for q in proof["prior_issues"]))
        self.assertEqual(proof["new_analysis_ids"], [activity["id"]])
        self.assertEqual(len(proof["new_evidence_ids"]), 1)
        self.assertFalse(prepare(self.app, second["id"], [activity["id"]])["eligible"])

    def test_original_batch_mutation_refused_before_run(self):
        self.app.save_source_analysis(source("a", [event(second=10, ProcessGuid="{changed}")]))
        self.app.save_source_analysis(self.b)
        with self.assertRaisesRegex(ValueError, "不一致"):
            prepare(self.app, self.seed["id"], [self.b["id"]])
        self.assertEqual(self.app.active, 0)

    def test_provenance_count_and_old_analysis_forgery_rejected(self):
        run = self.update()
        for change in (lambda inv: inv["coverage"].update(new_records=2),
                       lambda inv: inv["evidence_requests"][0]["evidence_origins"][inv["live_delta"]["new_evidence_ids"][0]].update(analysis_id="f"*16)):
            forged = deepcopy(run)
            change(forged["collaboration"]["investigation"])
            self.assertTrue(verify_investigation(forged))
        forged = deepcopy(run)
        forged["collaboration"]["tasks"][0]["new_evidence_ids"] = []
        self.assertTrue(verify_investigation(forged))

    def test_reserved_run_identifier_is_idempotent_boundary(self):
        self.app.save_source_analysis(self.b)
        request = {"delta_source_run_id": self.seed["id"], "context_analysis_ids": [self.b["id"]]}
        run = self.run_request(request, run_id="d"*16)
        self.assertEqual(run["id"], "d"*16)
        with self.assertRaisesRegex(ValueError, "已经存在"):
            self.run_request(request, run_id="d"*16)
        reloaded = Application(self.temp.name)
        self.assertTrue(reloaded.get_run(run["id"])["audit"]["valid"])
        reloaded.integrations.close()

    def test_api_transport_gets_new_evidence_tasks_and_critic_without_planner(self):
        from agentguard.windows_delta import DeltaWindowsRunner
        from tests.test_windows_adaptive import AdaptiveWindowsTests
        from tests.test_multiagent_acceptance import SETTINGS
        self.app.save_source_analysis(self.b)
        prepared = prepare(self.app, self.seed["id"], [self.b["id"]])
        calls = []
        mock_model = AdaptiveWindowsTests().model
        def model(settings, role, evidence, candidates=None, **kwargs):
            context = json.loads(kwargs["messages"][0]["content"])
            calls.append((role, context))
            self.assertNotEqual(role, "planner")
            if role != "critic":
                self.assertTrue(set(context["task"]["evidence_ids"]) & set(prepared["new_evidence_ids"]))
                self.assertTrue(all(set(i["evidence_ids"]) & set(prepared["new_evidence_ids"]) for i in context["indicators"]))
            return mock_model(settings, role, evidence, candidates, **kwargs)
        runner = DeltaWindowsRunner("d"*16, {"mode": "api", "max_calls": 8}, prepared, SETTINGS)
        with patch("agentguard.multi_agent.call_model", side_effect=model):
            run = runner.execute()
        self.assertEqual(run["status"], "completed", run["summary"])
        self.assertTrue(run["audit"]["valid"], run["audit"])
        self.assertEqual(len(calls), 3)
        self.assertEqual([role for role, _ in calls].count("critic"), 1)
        self.assertEqual(run["collaboration"]["investigation"]["issues"][0]["review"]["source"], "model")

    def test_new_parent_mixed_with_canonical_old_duplicate_is_one_delta(self):
        raw = "\n".join(json.dumps(row, sort_keys=True, separators=(",", ":")) for row in
                        [self.child, event(second=9, ProcessGuid="{parent}", Image="cmd.exe")])
        incoming = batch.AnalysisRunner("c"*16, {"format": "windows_event", "filename": "mixed.jsonl", "text": raw}).execute()
        run = self.update(analysis=incoming)
        self.assertEqual(run["status"], "completed", run["summary"])
        self.assertTrue(run["audit"]["valid"], run["audit"])
        self.assertEqual(run["collaboration"]["investigation"]["coverage"]["new_records"], 1)


if __name__ == "__main__":
    unittest.main()
