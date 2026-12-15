"""Rolling snapshots must retain historical de-duplication proof, regardless of UUID order."""
from copy import deepcopy
import os
import tempfile
import time
import unittest
from unittest.mock import patch

from agentguard.security import digest, verify_bundle
from agentguard.server import Application
from agentguard.windows_case import build_case
from agentguard.windows_delta import verify_delta
from agentguard.windows_runtime import start
from tests.test_windows_case import event, seal_case
from tests.test_windows_context_runtime import source


class RollingDeltaProofTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {"AGENTGUARD_API_KEY": "", "AGENTGUARD_BASE_URL": "", "AGENTGUARD_MODEL": ""})
        self.env.start()
        self.resources = []

    def tearDown(self):
        for app, tmp in self.resources:
            app.public_streams.close()
            app.live_cases.close()
            app.sources.close()
            app.integrations.close()
            tmp.cleanup()
        self.env.stop()

    def chain(self, identifiers):
        tmp = tempfile.TemporaryDirectory()
        app = Application(tmp.name)
        self.resources.append((app, tmp))
        rows = [event(second=10, ProcessGuid="{child}", ParentProcessGuid="{parent}", Image="net.exe", CommandLine="net user proof /add"),
                event(3, second=11, ProcessGuid="{child}", Image="net.exe", DestinationIp="203.0.113.7", DestinationPort="443"),
                event(second=9, ProcessGuid="{parent}", Image="cmd.exe"),
                event(22, second=12, ProcessGuid="{child}", Image="net.exe", QueryName="proof.example")]
        runs, analyses = [], []
        for index, ident in enumerate(["0"] + list(identifiers)):
            analysis = source(ident, rows[:index+1])
            analyses.append(analysis)
            app.save_source_analysis(analysis)
            fields = {"analysis_id": analysis["id"], "adaptive": True, "context_scope": "incident", "hayabusa_mode": "skip"} if not runs else {
                "delta_source_run_id": runs[-1]["id"], "context_analysis_ids": [analysis["id"]]}
            result = start(app, {"orchestration": "windows_multi_agent_v1", "mode": "demo", **fields})
            until = time.monotonic() + 10
            while result["id"] in app.active_runners and time.monotonic() < until:
                time.sleep(.005)
            self.assertNotIn(result["id"], app.active_runners)
            run = app.get_run(result["id"])
            self.assertEqual("completed", run["status"], run["summary"])
            self.assertTrue(verify_bundle(run)["valid"], run["audit"])
            if index:
                self.assertEqual(1, run["collaboration"]["investigation"]["coverage"]["new_records"])
                self.assertEqual(0, run["metrics"]["model_calls"])
            runs.append(run)
        return runs, analyses

    def test_three_rounds_succeed_for_newest_and_oldest_source_sort_orders(self):
        for identifiers in [("e", "c", "a"), ("a", "c", "e"), ("c", "e", "b"), ("b", "a", "d")]:
            with self.subTest(identifiers=identifiers):
                runs, _ = self.chain(identifiers)
                self.assertEqual(4, len(runs[-1]["windows_case"]["evidence"]))

    def test_omitted_old_source_has_recomputable_case_and_remains_outside_tasks(self):
        runs, _ = self.chain(("e", "c", "a"))
        current = runs[-1]
        case = current["windows_case"]
        proof = current["collaboration"]["investigation"]["live_delta"]
        historical = proof["historical_source_cases"]
        summaries = {row["analysis_id"]: row for row in case["context"]["source_summaries"]}
        current_manifest_ids = {row["analysis_id"] for row in case["record_manifest"]}
        self.assertTrue(historical)
        for prior in historical:
            sid = prior["source"]["analysis_id"]
            self.assertEqual(0, summaries[sid]["selected_records"])
            self.assertNotIn(sid, current_manifest_ids)
            self.assertEqual(prior["source"]["analysis_digest"], summaries[sid]["analysis_digest"])
        visible = {e["id"] for e in case["evidence"]}
        self.assertTrue(all(set(task["evidence_ids"]) <= visible for task in current["collaboration"]["tasks"]))
        self.assertNotIn("historical_source_cases", runs[1]["collaboration"]["investigation"]["live_delta"])
        verify_delta(runs[1])  # Previous-format proofs continue to validate.

    def test_tampered_historical_proofs_rejected_after_outer_digest_resealed(self):
        runs, analyses = self.chain(("e", "c", "a"))
        original = runs[2]
        self.assertTrue(original["collaboration"]["investigation"]["live_delta"]["historical_source_cases"])
        def altered_source(case):
            case["source"]["analysis_digest"] = "f" * 64
            seal_case(case)
        changes = [
            lambda proof: proof.pop("historical_source_cases"),
            lambda proof: proof["historical_source_cases"][0]["evidence"][0]["content"].update(raw="forged"),
            lambda proof: altered_source(proof["historical_source_cases"][0]),
            lambda proof: proof["historical_source_cases"].append(deepcopy(proof["historical_source_cases"][0])),
            lambda proof: proof.update(historical_source_cases=[build_case(analyses[1], None, ["L000001", "L000002"])]),
        ]
        for index, change in enumerate(changes):
            with self.subTest(mutation=index):
                modified = deepcopy(original)
                proof = modified["collaboration"]["investigation"]["live_delta"]
                change(proof)
                proof["proof_digest"] = digest({k: v for k, v in proof.items() if k != "proof_digest"})
                with self.assertRaises(ValueError):
                    verify_delta(modified)


if __name__ == "__main__":
    unittest.main()
