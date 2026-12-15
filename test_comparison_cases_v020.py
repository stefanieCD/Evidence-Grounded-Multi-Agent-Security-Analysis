import hashlib
import json
import unittest
from copy import deepcopy
from unittest.mock import patch

from agentguard import comparison_cases_v020 as cc, public_data
from agentguard.comparison_runners import ComparisonFixedRunner


class StagedFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixtures = cc.build_comparison_cases()

    def test_frozen_spec_recomputes_all_raw_relationships(self):
        spec = cc.frozen_spec()
        self.assertEqual(spec["protocol"], "windows-ablation-v2")
        self.assertEqual(len(spec["cases"]), 4)
        self.assertEqual(sum(len(f["case"]["evidence"]) for f in self.fixtures), 30)

    def test_stages_partition_all_records_and_seed_only_first(self):
        for fixture in self.fixtures:
            stages = fixture["stages"]
            all_ids = [i for s in stages for i in s["evidence_ids"]]
            self.assertEqual(len(all_ids), len(set(all_ids)))
            self.assertEqual(set(all_ids), {e["id"] for e in fixture["case"]["evidence"]})
            self.assertEqual(stages[0]["evidence_ids"], fixture["incident"]["initial_evidence_ids"])
            for q in fixture["questions"]:
                self.assertLessEqual(set(q["anchor_ids"]), set(stages[0]["evidence_ids"]))
            for i, stage in enumerate(stages):
                self.assertEqual(stage["available_evidence_ids"], [e for s in stages[:i+1] for e in s["evidence_ids"]])

    def test_initial_plan_has_real_independent_process_and_network(self):
        for fixture in self.fixtures:
            runner = ComparisonFixedRunner("fixture-check", {"mode": "demo"}, fixture)
            plan = runner._deterministic_plan()
            self.assertEqual({p["role"] for p in plan}, {"process", "network"})
            self.assertTrue(all(not p["depends_on"] for p in plan))
            self.assertTrue(set(plan[0]["evidence_ids"]).isdisjoint(plan[1]["evidence_ids"]))

    def test_original_byte_hashes_and_normalized_events_match_full_source(self):
        catalog = {r["id"]: r for r in public_data.catalog()["datasets"]}
        for fixture in self.fixtures:
            meta = catalog[fixture["dataset_id"]]
            raw = public_data._source(meta)
            for row in fixture["pool_records"]:
                p = row["origin"]
                original = raw[p["source_byte_start"]:p["source_byte_end"]]
                self.assertEqual(hashlib.sha256(original).hexdigest(), p["original_record_sha256"])
                self.assertEqual(public_data._event(original, meta["source"]["format"]), row["event"])
                self.assertEqual(p["original_timestamp"], row["event"]["TimeCreated"])
                self.assertEqual(p["original_host"], row["event"]["Computer"])

    def test_new_splunk_records_outside_previous_excerpt_are_identified(self):
        for fixture in self.fixtures[:2]:
            self.assertTrue(all(not r["origin"]["in_previous_public_excerpt"] for r in fixture["pool_records"]))
        self.assertTrue(all(r["origin"]["in_previous_public_excerpt"] for r in self.fixtures[2]["pool_records"]))

    def test_same_image_is_not_process_identity(self):
        fixture = self.fixtures[1]
        rows = fixture["pool_records"]
        self.assertEqual(rows[0]["event"]["EventData"]["Image"], rows[1]["event"]["EventData"]["Image"])
        self.assertNotEqual(rows[0]["event"]["EventData"]["ProcessGuid"], rows[1]["event"]["EventData"]["ProcessGuid"])
        self.assertEqual(fixture["questions"][1]["expected_evidence_ids"], [])
        score = cc.score_answers(fixture, [{"issue_id": "Q002", "verdict": "addressed", "evidence_ids": ["E002"]}])
        self.assertEqual(score["counts"]["false_resolutions"], 1)
        self.assertEqual(score["counts"]["supported_citation_count"], 0)

    def test_temporal_inconsistency_is_preserved_not_repaired(self):
        fixture = self.fixtures[2]
        witnesses = fixture["questions"][1]["witnesses"]
        self.assertEqual(len(witnesses), 3)
        self.assertTrue(all(w["elapsed_seconds"] < 0 for w in witnesses))
        self.assertEqual({w["source_record"] for w in witnesses}, {378, 388, 391})
        self.assertIn("original_timestamp_inconsistency", fixture["freeze"]["mechanisms"])

    def test_late_parent_missing_two_stages_then_available(self):
        for fixture in self.fixtures[:2]:
            self.assertEqual([s["questions"][0]["answerable_now"] for s in fixture["gold_by_stage"]], [False, False, True])
            self.assertTrue(all(s["questions"][0]["answerable_final"] for s in fixture["gold_by_stage"]))

    def test_historical_opinion_binds_exact_original_anchor_and_parent(self):
        fixture = self.fixtures[3]
        proof = fixture["freeze"]["historical_opinion_proof"]
        self.assertTrue(proof["audit_validated"])
        self.assertFalse(proof["api_response_body_retained"])
        self.assertEqual({m["original_evidence_id"]: m["source_record"] for m in proof["source_record_mapping"]},
                         {"E008": 4396, "E021": 4436})
        prior = fixture["prior_opinions"][0]
        self.assertEqual(prior["anchor_ids"], fixture["questions"][0]["anchor_ids"])
        self.assertEqual(prior["source_run_id"], "91270cce66974f00")
        self.assertEqual(prior["source_app_version"], "0.10.0")
        self.assertTrue(prior["historical_only"])
        self.assertTrue(prior["review_excerpt_only"])
        self.assertEqual(prior["opinion_type"], "candidate_vote")
        self.assertEqual(prior["raw_vote"], {"candidate_id": "S001-C01", "verdict": "reject",
                         "reason": "E021未提供父进程创建记录，无法确认父子关系"})
        self.assertEqual(prior["source_vote_digest"], cc.digest(prior["raw_vote"]))
        self.assertEqual(prior["source_task_id"], "S001")
        self.assertEqual(prior["source_question_id"], "Q001")
        self.assertEqual(prior["source_event_seq"], 21)
        self.assertNotIn("review", prior)
        self.assertNotIn("ParentProcessGuid", prior["raw_vote"]["reason"])
        self.assertNotIn("{733", prior["raw_vote"]["reason"])
        self.assertFalse(proof["future_raw_fields_in_model_excerpt"])
        self.assertEqual([g["questions"][0]["answerable_now"] for g in fixture["gold_by_stage"]], [False, False, True])

    def test_history_cannot_be_rebound_to_altered_raw_anchor(self):
        fixture = self.fixtures[3]
        rows = {r["origin"]["source_record"]: deepcopy(r) for r in fixture["pool_records"]}
        rows[4396]["event"]["EventData"]["ProcessGuid"] = "{00000000-0000-0000-0000-000000000001}"
        with self.assertRaisesRegex(ValueError, "原文不完全一致"):
            cc._historical_opinion(rows)
        with patch.object(cc, "HISTORY_SHA256", "0" * 64):
            with self.assertRaisesRegex(ValueError, "源文件摘要"):
                cc._historical_opinion(rows)

    def test_selection_and_manifest_tampering_fail_closed(self):
        with self.assertRaises(ValueError):
            cc.build_comparison_cases([cc.DEFAULT_CASE_IDS[0], cc.DEFAULT_CASE_IDS[0]])
        with self.assertRaises(ValueError):
            cc.build_comparison_cases(["arbitrary-file"])
        with patch.object(cc, "FIXTURE_SHA256", "0" * 64):
            with self.assertRaisesRegex(ValueError, "摘要"):
                cc.frozen_spec()
        with patch.object(cc, "_derive_frozen_fixture", return_value={}):
            with self.assertRaisesRegex(ValueError, "字段关系"):
                cc.frozen_spec()


class StagedScoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = cc.build_comparison_cases([cc.DEFAULT_CASE_IDS[0]])[0]

    def readouts(self):
        return [{"stage_index": i, "stage_id": s["stage_id"],
            "disclosed_evidence_ids": list(s["available_evidence_ids"]),
            "issue_decisions": [{"issue_id": q["question_id"],
                "verdict": "addressed" if q["expected_evidence_ids"] else "unresolved",
                "evidence_ids": list(q["expected_evidence_ids"])} for q in s["questions"]]}
            for i, s in enumerate(self.fixture["gold_by_stage"])]

    def test_correct_stage_answers_count_pending_and_incremental_gain(self):
        result = cc.score_stages(self.fixture, self.readouts())
        self.assertEqual(result["counts"]["question_stages"], 6)
        self.assertEqual(result["counts"]["correct_question_stages"], 6)
        self.assertEqual(result["counts"]["correct_pending_abstentions"], 3)
        self.assertEqual(result["counts"]["newly_available_evidence_count"], 4)
        self.assertEqual(result["counts"]["newly_disclosed_expected_evidence_count"], 4)
        self.assertEqual(result["metrics"]["stage_citation_precision"], 1)
        self.assertEqual(result["metrics"]["new_arrival_retrieval_recall"], 1)

    def test_late_answer_cannot_be_backfilled_into_earlier_stage(self):
        rows = self.readouts()
        rows[0]["issue_decisions"][0] = {"issue_id": "Q001", "verdict": "addressed", "evidence_ids": ["E006"]}
        rows[0]["disclosed_evidence_ids"].append("E006")
        result = cc.score_stages(self.fixture, rows)
        first = result["stages"][0]["score"]
        self.assertEqual(first["counts"]["supported_citation_count"], 0)
        self.assertEqual(first["counts"]["unsupported_citation_count"], 1)
        self.assertEqual(result["counts"]["premature_resolutions"], 1)

    def test_available_but_not_disclosed_record_is_not_valid_model_citation(self):
        rows = self.readouts()
        rows[2]["disclosed_evidence_ids"] = ["E001", "E002", "E005"]
        result = cc.score_stages(self.fixture, rows)
        last = result["stages"][2]["score"]
        self.assertEqual(last["counts"]["supported_citation_count"], 1)
        self.assertEqual(last["counts"]["unsupported_citation_count"], 3)
        self.assertEqual(last["counts"]["newly_disclosed_expected_evidence_count"], 0)

    def test_missing_stages_keep_fixed_denominator(self):
        result = cc.score_stages(self.fixture, [self.readouts()[-1]])
        self.assertEqual(result["counts"]["question_stages"], 6)
        self.assertEqual(result["counts"]["missing_stage_observations"], 2)
        self.assertEqual(result["counts"]["correct_question_stages"], 2)
        self.assertEqual(result["counts"]["missing_answers"], 4)

    def test_duplicate_stage_is_not_best_of_multiple_answers(self):
        rows = self.readouts()
        rows.append(deepcopy(rows[-1]))
        result = cc.score_stages(self.fixture, rows)
        self.assertEqual(result["stages"][2]["valid_observation_count"], 2)
        self.assertEqual(result["counts"]["missing_stage_observations"], 1)
        self.assertEqual(result["counts"]["missing_answers"], 2)

    def test_unknown_or_contradictory_stage_identity_is_rejected(self):
        rows = self.readouts()
        rows[0]["stage_id"] = "batch-2"
        rows.append({"stage_index": 99, "issue_decisions": []})
        result = cc.score_stages(self.fixture, rows)
        self.assertEqual(result["counts"]["invalid_stage_observations"], 2)
        self.assertEqual(result["counts"]["missing_stage_observations"], 1)

    def test_stage_id_only_snapshot_is_accepted(self):
        rows = self.readouts()
        for r in rows:
            del r["stage_index"]
        self.assertEqual(cc.score_stages(self.fixture, rows)["counts"]["correct_question_stages"], 6)

    def test_answer_scope_cannot_borrow_another_tasks_disclosed_record(self):
        rows = self.readouts()
        # All four target records have reached the stage, but the last parent
        # answer saw only network material and the network answer saw E005.
        rows[2]["answer_disclosed_evidence_ids"] = {
            "Q001": ["E001", "E005"], "Q002": ["E001", "E005"]}
        result = cc.score_stages(self.fixture, rows)
        last = result["stages"][2]["score"]
        self.assertTrue(last["answer_scope_checked"])
        self.assertEqual(last["counts"]["supported_citation_count"], 1)
        self.assertEqual(last["counts"]["unsupported_citation_count"], 3)
        self.assertEqual(last["counts"]["supported_answered_questions"], 0)
        self.assertEqual(last["counts"]["disclosed_expected_evidence_count"], 4)
        self.assertEqual(result["metrics"]["new_arrival_retrieval_recall"], 1)
        self.assertEqual(last["metrics"]["citation_precision"], 0.25)

    def test_missing_per_answer_scope_denies_without_hiding_invalid_answers(self):
        rows = self.readouts()
        rows[2]["answer_disclosed_evidence_ids"] = {"Q001": ["E001", "E006"]}
        rows[2]["issue_decisions"].append(deepcopy(rows[2]["issue_decisions"][0]))
        rows[2]["issue_decisions"].append({"issue_id": "Q999", "verdict": "addressed", "evidence_ids": ["E006"]})
        last = cc.score_stages(self.fixture, rows)["stages"][2]["score"]
        self.assertEqual(last["counts"]["invalid_answers"], 2)
        self.assertEqual(last["counts"]["duplicate_answers"], 1)
        self.assertEqual(last["counts"]["supported_answered_questions"], 0)
        self.assertEqual(last["counts"]["unsupported_citation_count"], 3)
        self.assertEqual(last["questions"][1]["answer_disclosed_evidence_ids"], [])
        self.assertEqual(last["counts"]["disclosed_expected_evidence_count"], 4)

    def test_unsolicited_known_question_is_counted_without_overwriting_last_required_answer(self):
        rows = self.readouts()
        rows[2]["invalid_contract_answers"] = [{"event_seq": 99,
            "required_issue_decision_ids": ["Q001"],
            "answer": {"issue_id": "Q002", "verdict": "unresolved", "evidence_ids": []}}]
        result = cc.score_stages(self.fixture, rows)
        self.assertEqual(result["counts"]["correct_question_stages"], 6)
        self.assertEqual(result["counts"]["invalid_contract_answers"], 1)
        self.assertEqual(result["counts"]["invalid_answers"], 1)
        rows[2]["invalid_contract_answers"] = {"malformed": "envelope"}
        self.assertEqual(cc.score_stages(self.fixture, rows)["counts"]["invalid_contract_answers"], 1)

    def test_empty_output_has_no_invented_perfect_precision(self):
        result = cc.score_stages(self.fixture, [])
        self.assertIsNone(result["metrics"]["stage_citation_precision"])
        self.assertEqual(result["metrics"]["stage_question_accuracy"], 0)
        self.assertEqual(result["counts"]["missing_answers"], 6)


if __name__ == "__main__":
    unittest.main()
