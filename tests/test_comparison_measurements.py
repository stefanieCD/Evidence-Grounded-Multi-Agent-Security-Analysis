"""Read-only stage selection and protocol persistence, with no API traffic."""
from copy import deepcopy
import tempfile
import unittest
from unittest.mock import patch

from agentguard.comparison import ComparisonManager, PROTOCOL, PROTOCOL_V2, score_trial, summarize_arms
from agentguard.comparison_cases_v020 import build_comparison_cases, DEFAULT_CASE_IDS
from agentguard.comparison_measurements import stage_observations, mechanism_projection
from agentguard.server import Application, private_write


class MeasurementTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = build_comparison_cases()[0]

    def event(self, seq, stage, required, answers=None, failure=False):
        return {"seq": seq, "hash": str(seq), "kind": "comparison_raw_failure" if failure else "comparison_raw_response",
                "data": {"stage_index": stage, "role": "critic", "question_phase": "final",
                    "required_issue_decision_ids": required, "request_evidence_ids": ["E001", "E002"],
                    "response": {"issue_decisions": answers or []}}}

    def close(self, seq, stage):
        return {"seq": seq, "hash": str(seq), "kind": "evidence_batch_reviewed", "data": {
            "stage_index": stage, "stage_id": "batch-%d" % stage,
            "disclosed_evidence_ids": ["E001", "E002"], "issue_results": []}}

    def answer(self, ident, verdict="unresolved"):
        return {"issue_id": ident, "verdict": verdict, "evidence_ids": []}

    def test_last_requested_question_retains_other_issue_not_whole_last_response(self):
        events = [self.event(1, 0, ["Q001", "Q002"], [self.answer("Q001"), self.answer("Q002")]),
                  self.event(2, 0, ["Q002"], [self.answer("Q002", "addressed")]), self.close(3, 0)]
        raw, _ = stage_observations(self.fixture, {"events": events})
        self.assertEqual([r["issue_id"] for r in raw[0]["answers"]], ["Q001", "Q002"])
        self.assertEqual(raw[0]["answer_origins"]["Q001"]["event_seq"], 1)
        self.assertEqual(raw[0]["answer_origins"]["Q002"]["event_seq"], 2)

    def test_later_failure_missing_and_duplicates_cannot_recover_earlier_good_answer(self):
        first = self.event(1, 0, ["Q001", "Q002"], [self.answer("Q001"), self.answer("Q002")])
        for last in (self.event(2, 0, ["Q001"], failure=True), self.event(2, 0, ["Q001"], [])):
            raw, _ = stage_observations(self.fixture, {"events": [first, last, self.close(3, 0)]})
            self.assertEqual(raw[0]["answers"], [self.answer("Q002")])
            self.assertEqual(raw[0]["answer_origins"]["Q001"]["event_seq"], 2)
        raw, _ = stage_observations(self.fixture, {"events": [first,
            self.event(2, 0, ["Q001"], [self.answer("Q001"), self.answer("Q001")]), self.close(3, 0)]})
        self.assertEqual(sum(a["issue_id"] == "Q001" for a in raw[0]["answers"]), 2)

    def test_future_stages_and_unasked_answers_cannot_fill_current_missing_question(self):
        events = [self.event(1, 0, ["Q001"], [self.answer("Q001"), self.answer("Q002")]),
                  self.close(2, 0), self.event(3, 1, ["Q002"], [self.answer("Q002")]), self.close(4, 1)]
        raw, _ = stage_observations(self.fixture, {"events": events})
        self.assertEqual(raw[0]["answers"], [self.answer("Q001")])
        self.assertEqual(raw[1]["answers"], [self.answer("Q002")])

    def test_production_host_unknown_is_not_a_model_answer(self):
        close = self.close(1, 0)
        close["data"]["issue_results"] = [
            {"id": "Q001", "review": {"source": "host_relation", "status": "unresolved", "evidence_ids": []}},
            {"id": "Q002", "review": {"source": "model", "status": "unresolved", "evidence_ids": []}}]
        _, committed = stage_observations(self.fixture, {"events": [close]})
        self.assertEqual([r["issue_id"] for r in committed[0]["answers"]], ["Q002"])

    def test_real_client_overlap_does_not_count_retries_as_extra_parallel_roles(self):
        events = []
        for kind, ident, attempt in [("model_call", "I1", 1), ("model_call", "I2", 1),
                                      ("model_error", "I1", 1), ("model_call", "I1", 2),
                                      ("model_response", "I1", 2), ("model_response", "I2", 1)]:
            events.append({"kind": kind, "data": {"invocation_id": ident, "attempt": attempt}})
        self.assertEqual(mechanism_projection({"events": events})["metrics"]["http_peak_parallel"], 2)

    def test_absent_stages_have_fixed_failed_denominator_not_host_success(self):
        score = score_trial(self.fixture, {})
        self.assertEqual(score["metrics"]["stage_question_accuracy"], {"numerator": 0, "denominator": 6, "value": 0.0})
        self.assertEqual(score["metrics"]["guarded_stage_question_accuracy"]["numerator"], 0)
        arms = summarize_arms([{"arm": "adaptive", "status": "failed", "metrics": score["metrics"]}])
        self.assertEqual(next(a for a in arms if a["id"] == "adaptive")["metrics"]["stage_question_accuracy"]["denominator"], 6)

    def test_old_and_new_protocols_coexist_and_new_creation_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            app = Application(directory)
            with patch.object(app.comparisons, "_launch"):
                old = app.comparisons.create({"protocol": PROTOCOL, "mode": "demo"})
                old_before = deepcopy(app.comparisons.jobs[old["id"]])
                new = app.comparisons.create({"protocol": PROTOCOL_V2, "mode": "demo"})
            self.assertEqual(app.comparisons.jobs[old["id"]], old_before)
            self.assertEqual(len(app.comparisons.jobs[new["id"]]["trials"]), len(DEFAULT_CASE_IDS) * 6)
            self.assertEqual(app.comparisons.jobs[new["id"]]["limits"]["worst_case_cny"], len(DEFAULT_CASE_IDS) * 3)
            again = app.comparisons.create({"protocol": PROTOCOL_V2, "mode": "demo"})
            self.assertTrue(again["reused"])
            self.assertEqual(again["id"], new["id"])
            restored = ComparisonManager(app, private_write)
            self.assertEqual(set(restored.jobs), {old["id"], new["id"]})
            self.assertFalse(app.integrations.ledger["jobs"])


if __name__ == "__main__":
    unittest.main()
