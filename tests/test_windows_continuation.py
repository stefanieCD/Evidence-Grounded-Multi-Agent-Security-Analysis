"""Continuation must originate in a sealed server run, never caller grants."""
from copy import deepcopy
from pathlib import Path
import unittest

from agentguard.security import verify_bundle
from agentguard.windows_runtime import _continuation, preview
from tests import test_windows_runtime as runtime_tests
from tests.test_windows_case import analysis, event


class WindowsContinuationTests(unittest.TestCase):
    setUp = runtime_tests.WindowsRuntimeTests.setUp
    tearDown = runtime_tests.WindowsRuntimeTests.tearDown
    finished = runtime_tests.WindowsRuntimeTests.finished

    def source_run(self):
        source = analysis([event(ProcessGuid="{child}", ParentProcessGuid="{absent}", Image="child.exe")])
        self.app.save_source_analysis(source)
        request = {**self.request, "analysis_id": source["id"], "adaptive": True}
        run = self.finished(self.app.start_run(request)["id"])
        self.assertTrue(run["audit"]["valid"], run["audit"])
        self.assertTrue(any(q["status"] == "unresolved" for q in run["collaboration"]["investigation"]["issues"]))
        return run

    def test_continuation_keeps_source_immutable_and_reloads_verified_proof(self):
        source = self.source_run()
        path = Path(self.temp.name)/"runs"/(source["id"]+".json")
        original = path.read_bytes()
        request = {"orchestration": "windows_multi_agent_v1", "continuation_run_id": source["id"], "mode": "demo"}
        view = preview(self.app, source["windows_case"]["source"]["analysis_id"], {"continuation_run_id": source["id"]})
        self.assertEqual(view["continuation"]["source_run_id"], source["id"])
        self.assertEqual(view["selected_incident"]["initial_evidence_ids"],
                         source["collaboration"]["investigation"]["coverage"]["disclosed_evidence_ids"])
        run = self.finished(self.app.start_run(request)["id"])
        self.assertNotEqual(run["id"], source["id"])
        self.assertEqual(run["status"], "completed", run["summary"])
        self.assertTrue(verify_bundle(run)["valid"], run["audit"])
        self.assertEqual(run["windows_case"], source["windows_case"])
        proof = run["collaboration"]["investigation"]["continuation"]
        self.assertEqual(proof["source_bundle"], source)
        self.assertEqual(path.read_bytes(), original)
        self.assertTrue(all(not event.get("data", {}).get("investigation", {}).get("continuation", {}).get("source_bundle")
                            for event in run["events"]))
        self.assertEqual(run["metrics"]["model_calls"], 0)

    def test_mixed_or_caller_authored_sources_are_rejected_before_slots(self):
        source = self.source_run()
        request = {"orchestration": "windows_multi_agent_v1", "continuation_run_id": source["id"], "mode": "demo"}
        changes = ({"analysis_id": "e"*16}, {"incident_id": "INC-"+"f"*16},
                   {"adaptive": False}, {"hayabusa_mode": "run"}, {"evidence_ids": ["L000001"]},
                   {"hayabusa_job_id": "a"*16}, {"continuation": {"disclosed_evidence_ids": ["E001"]}},
                   {"continuation_run_id": "../settings"})
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.app.start_run({**request, **change})
        self.assertEqual(self.app.active, 0)
        self.assertFalse(self.app.integrations.ledger["jobs"])

    def test_tampered_origin_and_changed_saved_batch_are_rejected(self):
        source = self.source_run()
        bad = deepcopy(source)
        bad["collaboration"]["investigation"]["issues"][0]["reason"] = "forged"
        self.app.runs[source["id"]] = bad
        with self.assertRaisesRegex(ValueError, "审计无效"):
            _continuation(self.app, source["id"])
        self.app.runs[source["id"]] = source
        changed = analysis([event(ProcessGuid="{different}", Image="different.exe")])
        self.app.save_source_analysis(changed)
        with self.assertRaisesRegex(ValueError, "不一致"):
            _continuation(self.app, source["id"])
        self.assertEqual(self.app.active, 0)

    def test_unfinished_origin_is_rejected(self):
        source = self.source_run()
        source["status"] = "running"
        self.app.runs[source["id"]] = source
        with self.assertRaisesRegex(ValueError, "已完成"):
            _continuation(self.app, source["id"])


if __name__ == "__main__":
    unittest.main()
