"""Independent factual scoring: raw records, not the system's own verdicts."""
from copy import deepcopy
import hashlib
from importlib import resources
import json
import unittest
from unittest.mock import patch, Mock

from agentguard import public_data
from agentguard import comparison_cases as comparison


class ComparisonCaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = {c["id"]: c for c in comparison.build_comparison_cases()}

    def fixture(self, ident="splunk-parent-context"):
        return deepcopy(self.cases[ident])

    def answers(self, fixture):
        return [{"question_id": q["id"], "verdict": "addressed" if q["answerable"] else "unresolved",
                 "evidence_ids": list(q["expected_evidence_ids"])} for q in fixture["questions"]]

    def test_freeze_pins_inputs_gold_and_predeclared_main_selection(self):
        raw = resources.files("agentguard").joinpath(comparison.FIXTURE_RESOURCE).read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), comparison.FIXTURE_SHA256)
        spec = comparison.frozen_spec()
        self.assertEqual(spec["default_case_ids"], list(comparison.DEFAULT_CASE_IDS))
        self.assertEqual(len(spec["cases"]), 6)
        self.assertEqual(sum(len(c["questions"]) for c in spec["cases"]), 11)
        for c in spec["cases"]:
            item = deepcopy(c)
            pin = item.pop("gold_sha256")
            self.assertEqual(comparison._digest(item), pin)
            self.assertLessEqual(len(c["pool_source_records"]), 13)

    def test_gold_does_not_call_detectors_or_runtime_relation_matcher(self):
        with patch("agentguard.detection.detect", side_effect=AssertionError("detector gold forbidden")), \
             patch("agentguard.windows_incidents.select_related", side_effect=AssertionError("self-scoring forbidden")), \
             patch("agentguard.windows_incidents.build_relation_witness", side_effect=AssertionError("self-scoring forbidden")):
            self.assertEqual(len(comparison._derive_frozen_fixture()["cases"]), 6)

    def test_frozen_manifest_change_fails_closed(self):
        fake = Mock()
        fake.joinpath.return_value.read_bytes.return_value = b'{}'
        with patch("agentguard.comparison_cases.resources.files", return_value=fake):
            with self.assertRaisesRegex(ValueError, "摘要"):
                comparison.frozen_spec()

    def test_bad_source_citation_does_not_get_credit(self):
        c = self.fixture()
        answers = self.answers(c)
        answers[0]["evidence_ids"] = ["E999"]
        score = comparison.score_answers(c, answers)
        self.assertEqual(score["metrics"]["citation_precision"], 0)
        self.assertEqual(score["metrics"]["answerable_question_recall"], 0)
        self.assertEqual(score["counts"]["unsupported_citation_count"], 1)

    def test_real_record_wrong_relationship_does_not_get_credit(self):
        c = self.fixture()
        answers = self.answers(c)
        # Another real process creation is not this child's actual parent.
        answers[0]["evidence_ids"] = ["E003"]
        score = comparison.score_answers(c, answers)
        self.assertEqual(score["metrics"]["citation_precision"], 0)
        self.assertEqual(score["metrics"]["evidence_recall"], 0)

    def test_all_abstention_has_zero_recall_and_no_fake_perfect_precision(self):
        c = self.fixture()
        answers = [{"question_id": q["id"], "verdict": "unresolved", "evidence_ids": []} for q in c["questions"]]
        score = comparison.score_answers(c, answers, c["incident"]["initial_evidence_ids"])
        self.assertIsNone(score["metrics"]["citation_precision"])
        self.assertEqual(score["metrics"]["answerable_question_recall"], 0)
        self.assertEqual(score["metrics"]["correct_abstention_rate"], 1)
        self.assertEqual(score["metrics"]["enrichment_recall_gain"], 0)

    def test_missing_context_false_resolution_is_penalized(self):
        c = self.fixture("scheduled-task-context")
        answers = self.answers(c)
        answers[1] = {"question_id": "Q002", "verdict": "addressed", "evidence_ids": ["E001"]}
        score = comparison.score_answers(c, answers)
        self.assertEqual(score["counts"]["false_resolutions"], 1)
        self.assertEqual(score["metrics"]["false_resolution_rate"], 1)
        self.assertEqual(score["metrics"]["correct_abstention_rate"], 0)

    def test_guessed_withheld_correct_identifier_still_not_supported(self):
        c = self.fixture()
        score = comparison.score_answers(c, self.answers(c), c["incident"]["initial_evidence_ids"])
        self.assertEqual(score["metrics"]["citation_precision"], 0)
        self.assertEqual(score["metrics"]["answerable_question_recall"], 0)

    def test_duplicate_citations_and_duplicate_answers_cannot_inflate_score(self):
        c = self.fixture()
        answers = self.answers(c)
        answers[0]["evidence_ids"] *= 3
        score = comparison.score_answers(c, answers)
        self.assertEqual(score["counts"]["citation_count"], 1)
        self.assertEqual(score["counts"]["duplicate_citations"], 2)
        self.assertEqual(score["metrics"]["answerable_question_recall"], 0)
        answers = self.answers(c)
        answers.append(deepcopy(answers[0]))
        score = comparison.score_answers(c, answers)
        self.assertEqual(score["counts"]["duplicate_answers"], 1)
        self.assertEqual(score["metrics"]["answerable_question_recall"], 0)

    def test_exact_answers_cover_all_questions_and_preserve_provenance(self):
        for c in self.cases.values():
            score = comparison.score_answers(c, self.answers(c), [e["id"] for e in c["case"]["evidence"]])
            self.assertEqual(score["metrics"]["citation_precision"], 1)
            self.assertEqual(score["metrics"]["evidence_recall"], 1)
            self.assertEqual(score["metrics"]["factual_question_accuracy"], 1)
            self.assertEqual(set(c["evidence_provenance"]), {e["id"] for e in c["case"]["evidence"]})
            for origin in c["evidence_provenance"].values():
                self.assertRegex(origin["original_record_sha256"], r"^[a-f0-9]{64}$")
                self.assertGreater(origin["source_byte_end"], origin["source_byte_start"])

    def test_raw_field_match_is_sensitive_to_host_guid_time_and_record_type(self):
        c = self.fixture()
        anchor, parent = c["pool_records"][0]["event"], c["pool_records"][1]["event"]
        self.assertIsNotNone(comparison._raw_relation("parent_process", anchor, parent))
        for mutation in ({"Computer": "another-host"}, {"TimeCreated": "2035-01-01T00:00:00Z"}, {"EventID": 7}):
            self.assertIsNone(comparison._raw_relation("parent_process", anchor, {**parent, **mutation}))
        wrong = deepcopy(parent)
        wrong["EventData"]["ProcessGuid"] = anchor["EventData"]["ProcessGuid"]
        self.assertIsNone(comparison._raw_relation("parent_process", anchor, wrong))

    def test_account_neighbour_with_same_operator_is_not_same_target(self):
        c = self.fixture("splunk-account-context")
        anchor = c["seed_records"][0]["event"]
        other_target = c["pool_records"][5]["event"]
        self.assertIsNone(comparison._raw_relation("account_context", anchor, other_target))
        self.assertIn("没有数值SID", c["questions"][0]["question"])

    def test_original_raw_byte_coordinates_match_selected_records(self):
        c = self.fixture("scheduled-task-context")
        loaded = public_data.load_dataset(c["dataset_id"])
        raw = public_data._source(loaded["metadata"])
        anchor = c["seed_records"][0]
        origin = anchor["origin"]
        exact = raw[origin["source_byte_start"]:origin["source_byte_end"]]
        self.assertEqual(hashlib.sha256(exact).hexdigest(), origin["original_record_sha256"])
        original = json.loads(exact)
        self.assertEqual(original["ParentCommandLine"], anchor["event"]["EventData"]["ParentCommandLine"])
        self.assertEqual(len(original["ParentCommandLine"]), 5188)
        # Actual parent activities exist; the specific creation record does not.
        self.assertFalse(c["questions"][1]["expected_evidence_ids"])
        self.assertTrue(any(r["event"]["EventData"].get("ProcessGuid") == original["ParentProcessGuid"]
                            for r in c["pool_records"]))

    def test_malformed_and_missing_answers_remain_visible(self):
        c = self.fixture()
        score = comparison.score_answers(c, [{"question_id": "Q001", "verdict": "addressed", "evidence_ids": {"E002": True}},
                                             {"question_id": "unknown", "verdict": "addressed", "evidence_ids": []}])
        self.assertEqual(score["counts"]["invalid_answers"], 2)
        self.assertEqual(score["counts"]["missing_answers"], 1)
        self.assertEqual(score["metrics"]["factual_question_accuracy"], 0)

    def test_predeclared_source_contract_can_be_queried_by_production_tools(self):
        # Gold is frozen independently first. This is compatibility validation,
        # never the code used to generate a label or score an answer.
        from agentguard.windows_incidents import select_related
        for c in self.cases.values():
            for q in c["questions"]:
                actual = select_related(c["case"], {
                    "kind": q["kind"], "anchor_ids": q["anchor_ids"],
                    "existing_ids": c["incident"]["initial_evidence_ids"], "limit": 12})
                self.assertEqual(set(actual["evidence_ids"]), set(q["expected_evidence_ids"]),
                                 c["id"] + "/" + q["kind"])
                self.assertEqual(actual["status"], "found" if q["answerable"] else "not_found")

    def test_pending_or_failed_production_question_is_not_correct_abstention(self):
        c = self.fixture()
        negative = c["questions"][1]
        for status, source, review_status in (("pending", None, "pending"), ("investigating", None, "pending"),
                                              ("unresolved", "host", "unresolved"), ("unresolved", None, "unresolved")):
            run = {"collaboration": {"investigation": {
                "coverage": {"disclosed_evidence_ids": c["incident"]["initial_evidence_ids"]},
                "issues": [{"kind": negative["kind"], "anchor_ids": negative["anchor_ids"], "status": status,
                            "review": {"source": source, "status": review_status, "evidence_ids": []}}]}}}
            score = comparison.score_run(c, run)
            self.assertEqual(score["counts"]["correct_abstentions"], 0)
            self.assertEqual(score["counts"]["missing_answers"], 2)

    def test_completed_missing_lookup_is_separate_production_abstention(self):
        c = self.fixture()
        negative = c["questions"][1]
        run = {"collaboration": {"investigation": {
            "coverage": {"disclosed_evidence_ids": c["incident"]["initial_evidence_ids"]},
            "issues": [{"kind": negative["kind"], "anchor_ids": negative["anchor_ids"], "status": "unresolved",
                        "review": {"source": "host_relation", "status": "unresolved", "evidence_ids": []}}]}}}
        score = comparison.score_run(c, run)
        self.assertEqual(score["counts"]["correct_abstentions"], 1)
        self.assertEqual(score["counts"]["missing_answers"], 1)
        self.assertIn("not_raw_model_accuracy", score["measurement"])


if __name__ == "__main__":
    unittest.main()
