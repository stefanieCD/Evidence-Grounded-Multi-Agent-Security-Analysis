"""Cross-source grants are exercised through the real runtime, without API cost."""
from copy import deepcopy
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from agentguard import batch
from agentguard.server import Application
from agentguard.security import verify_bundle
from agentguard.windows_runtime import preview, _context_sources
from agentguard.windows_investigation_audit import verify_investigation
from tests.test_windows_case import event, hay_job, reseal_job


def source(ident, rows):
    return batch.AnalysisRunner(ident * 16, {"format": "windows_event", "filename": ident + ".jsonl",
        "text": "\n".join(json.dumps(row) for row in rows)}).execute()


class CrossSourceRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {"AGENTGUARD_BASE_URL": "", "AGENTGUARD_MODEL": "", "AGENTGUARD_API_KEY": ""})
        self.env.start()
        self.tmp = tempfile.TemporaryDirectory()
        self.app = Application(self.tmp.name)
        self.primary = source("a", [event(second=10, ProcessGuid="{child}", ParentProcessGuid="{parent}",
            Image="C:\\Windows\\net.exe", CommandLine="net user review /add"),
            event(10, second=11, SourceProcessGUID="{child}", TargetProcessGUID="{other}",
                  SourceImage="C:\\Windows\\net.exe", TargetImage="C:\\Windows\\normal.exe", GrantedAccess="0x1010")])
        self.parent = source("b", [event(second=9, ProcessGuid="{parent}", Image="C:\\Windows\\cmd.exe")])
        self.foreign = source("c", [event(host="win-b", second=9, ProcessGuid="{parent}", Image="bad-host.exe")])
        for s in (self.primary, self.parent, self.foreign):
            self.app.save_source_analysis(s)
        self.engine = patch("agentguard.hayabusa_adapter.status", return_value={"available": False})
        self.engine.start()

    def tearDown(self):
        self.app.integrations.close()
        self.engine.stop()
        self.tmp.cleanup()
        self.env.stop()

    def run_case(self, **changes):
        view = preview(self.app, self.primary["id"], {"adaptive": True, "context_analysis_ids": [self.parent["id"]]})
        self.assertTrue(view["eligible"], view.get("reasons"))
        rid = self.app.start_run({"orchestration": "windows_multi_agent_v1", "analysis_id": self.primary["id"],
            "hayabusa_mode": "skip", "mode": "demo", "adaptive": True,
            "incident_id": view["selected_incident"]["id"], "context_analysis_ids": [self.parent["id"]], **changes})["id"]
        until = time.monotonic()+15
        while time.monotonic() < until:
            if rid not in self.app.active_runners:
                return self.app.get_run(rid)
            time.sleep(.02)
        self.fail("Cross-source runtime did not complete")

    def test_cross_batch_parent_is_authorized_reviewed_and_auditable(self):
        run = self.run_case()
        self.assertEqual(run["status"], "completed", run["summary"])
        self.assertTrue(verify_bundle(run)["valid"], run["audit"])
        inv = run["collaboration"]["investigation"]
        self.assertGreater(inv["coverage"]["cross_batch_records"], 0)
        grants = [r for r in inv["evidence_requests"] if r.get("source_counts", {}).get("cross_batch_records")]
        self.assertTrue(grants)
        origins = grants[0]["evidence_origins"]
        self.assertTrue(any(o["analysis_id"] == self.parent["id"] and o["record_id"] == "L000001" for o in origins.values()))
        self.assertTrue(any(q["kind"] == "parent_process" and q["status"] == "resolved" for q in inv["issues"]))
        self.assertEqual(run["metrics"]["model_calls"], 0)
        self.assertIn("context_frozen", [s["stage"] for s in run["preparation"]["stages"]])
        reload = Application(self.tmp.name)
        self.assertTrue(reload.get_run(run["id"])["audit"]["valid"])
        reload.integrations.close()

    def test_provenance_and_counts_cannot_be_relabelled_after_grant(self):
        run = self.run_case()
        forged = deepcopy(run)
        inv = forged["collaboration"]["investigation"]
        request = next(r for r in inv["evidence_requests"] if r.get("evidence_origins"))
        next(iter(request["evidence_origins"].values()))["analysis_id"] = self.foreign["id"]
        self.assertTrue(verify_investigation(forged))

    def test_hayabusa_and_same_batch_other_incident_context_coexist(self):
        job = hay_job(self.primary)
        job["created_at"] = "2032-06-03T08:00:00Z"
        reseal_job(job)
        self.app.integrations.jobs[job["id"]] = job
        run = self.run_case(hayabusa_mode="reuse", hayabusa_job_id=job["id"])
        self.assertEqual(run["status"], "completed", run["summary"])
        self.assertTrue(run["audit"]["valid"], run["audit"])
        self.assertGreater(run["windows_case"]["context"]["coverage"]["same_batch_added_records"], 0)
        self.assertGreater(run["windows_case"]["context"]["coverage"]["cross_batch_added_records"], 0)
        self.assertEqual(run["windows_case"]["primary_case"]["source"]["hayabusa_job_id"], job["id"])

    def test_cross_batch_continuation_rechecks_original_sources(self):
        from agentguard.windows_runtime import _continuation
        run = self.run_case()
        # Network-context gap remains unresolved in this offline fixture.
        self.assertTrue(any(q["status"] == "unresolved" for q in run["collaboration"]["investigation"]["issues"]))
        original = _continuation(self.app, run["id"])
        self.assertEqual(original["case"], run["windows_case"])
        changed = source("b", [event(second=9, ProcessGuid="{changed}")])
        self.app.save_source_analysis(changed)
        with self.assertRaisesRegex(ValueError, "不一致"):
            _continuation(self.app, run["id"])
        forged = deepcopy(run)
        forged["collaboration"]["investigation"]["coverage"]["cross_batch_records"] += 1
        self.assertTrue(verify_investigation(forged))

    def test_default_search_skips_foreign_host_and_duplicate_imports(self):
        duplicate = source("d", [json.loads(r["raw"]) for r in self.primary["records"]])
        self.app.save_source_analysis(duplicate)
        view = preview(self.app, self.primary["id"], {})
        self.assertTrue(view["eligible"], view.get("reasons"))
        selected = view["context_search"]["selected_batch_ids"]
        self.assertIn(self.parent["id"], selected)
        self.assertNotIn(self.foreign["id"], selected)
        self.assertNotIn(duplicate["id"], selected)
        self.assertEqual(self.app.active, 0)
        self.assertFalse(list(Path(self.tmp.name).glob("runs/*.json")))

    def test_opt_out_keeps_original_case_and_invalid_scope_is_rejected_before_start(self):
        view = preview(self.app, self.primary["id"], {"context_scope": "incident"})
        self.assertTrue(view["eligible"])
        self.assertIsNone(view["context"])
        for fields in ({"context_window_seconds": 0}, {"context_window_seconds": True},
                       {"context_analysis_ids": ["../../settings.json"]},
                       {"context_scope": "all_hosts"}, {"context_analysis_ids": ["b"*16]*2},
                       {"adaptive": False, "context_scope": "same_host"}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                preview(self.app, self.primary["id"], fields)
        self.assertFalse(self.app.integrations.ledger["jobs"])


if __name__ == "__main__":
    unittest.main()
