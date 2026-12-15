"""Keep source-bound unanswered questions visible without reanalyzing them."""
from copy import deepcopy
import unittest
from unittest.mock import patch

from agentguard.security import verify_bundle, digest
from agentguard.windows_delta import verify_delta
from tests import test_windows_delta as delta_fixture
from tests.test_windows_case import event
from tests.test_windows_context_runtime import source


class DeltaHistoryProjectionTests(unittest.TestCase):
    def setUp(self):
        self.helper = delta_fixture.WindowsDeltaTests()
        self.helper.setUp()
        self.addCleanup(self.helper.tearDown)
        with patch("agentguard.multi_agent.call_model", side_effect=AssertionError("offline test must not call a model")):
            self.first = self.helper.update(analysis=source("c", [
                event(11, second=12, ProcessGuid="{child}", Image="net.exe", TargetFilename="C:\\fixture\\later.txt")]))
        self.assertTrue(verify_bundle(self.first)["valid"], self.first["audit"])

    def test_unmatched_parent_stays_visible_as_historical_not_reopened_work(self):
        inv = self.first["collaboration"]["investigation"]
        parent = next(q for q in inv["live_delta"]["prior_issues"] if q["kind"] == "parent_process")
        self.assertEqual(parent["status"], "unresolved")
        self.assertFalse(any(q["kind"] == "parent_process" for q in inv["issues"]))
        initial = next(e for e in self.first["events"] if e["kind"] == "investigation_started")
        projected = initial["data"]["investigation"]["live_delta"]
        self.assertIn(parent, projected["prior_issues"])
        self.assertEqual(projected["prior_issues_digest"], digest(projected["prior_issues"]))
        self.assertEqual(projected["source_run_id"], self.helper.seed["id"])
        self.assertEqual(projected["source_run_digest"], digest(self.helper.seed))
        self.assertEqual(projected["source_event_anchor"], self.helper.seed["events"][-1]["hash"])
        self.assertEqual(projected["prior_issues"], inv["live_delta"]["prior_issues"])
        self.assertFalse(initial["data"]["investigation"]["issues"])
        self.assertTrue(all(t["new_evidence_ids"] for t in self.first["collaboration"]["tasks"]))
        self.assertEqual(self.first["metrics"]["model_calls"], 0)

    def test_later_matching_parent_reopens_question_without_changing_frozen_prior(self):
        with patch("agentguard.multi_agent.call_model", side_effect=AssertionError("offline test must not call a model")):
            later = self.helper.update(self.first, self.helper.b)
        self.assertTrue(verify_bundle(later)["valid"], later["audit"])
        inv = later["collaboration"]["investigation"]
        parent = next(q for q in inv["issues"] if q["kind"] == "parent_process")
        self.assertEqual(parent["status"], "resolved")
        self.assertEqual(parent["source_status"], "unresolved")
        prior = next(q for q in inv["live_delta"]["prior_issues"] if q["kind"] == "parent_process")
        self.assertEqual(prior["status"], "unresolved")
        self.assertEqual(parent["anchor_ids"], prior["anchor_ids"])
        self.assertTrue(any(e["kind"] == "issue_reopened" and e["data"]["issue"]["id"] == parent["id"] for e in later["events"]))
        for event_row in later["events"]:
            snapshot = event_row.get("data", {}).get("investigation")
            if snapshot:
                self.assertEqual(snapshot["live_delta"]["prior_issues"], inv["live_delta"]["prior_issues"])
        self.assertEqual(later["metrics"]["model_calls"], 0)

    def test_projection_cannot_rewrite_historical_result_or_source_identity(self):
        for key in ("prior_issues", "prior_issues_digest", "source_run_id", "source_run_digest", "source_event_anchor", "proof_digest"):
            with self.subTest(field=key):
                forged = deepcopy(self.first)
                event_row = next(e for e in forged["events"] if e["kind"] == "investigation_started")
                projection = event_row["data"]["investigation"]["live_delta"]
                if key == "prior_issues":
                    projection[key][0]["status"] = "rewritten"
                else:
                    projection[key] = "0" * len(projection[key])
                with self.assertRaisesRegex(ValueError, "历史问题"):
                    verify_delta(forged)

    def test_previous_projection_format_keeps_its_original_verification_policy(self):
        old_format = deepcopy(self.first)
        old_format["collaboration"]["investigation"].pop("history_projection_version")
        for event_row in old_format["events"]:
            snapshot = event_row.get("data", {}).get("investigation")
            if snapshot:
                snapshot.pop("history_projection_version", None)
                for key in ("prior_issues", "prior_issues_digest", "proof_digest"):
                    snapshot["live_delta"].pop(key, None)
        # Semantic compatibility only. No old saved bundle is modified or
        # relabeled as freshly hash-sealed by this fixture transformation.
        verify_delta(old_format)


if __name__ == "__main__":
    unittest.main()
