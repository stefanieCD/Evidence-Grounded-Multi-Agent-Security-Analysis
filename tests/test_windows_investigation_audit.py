"""Independent recomputation catches invented enrichment and solved states."""
from copy import deepcopy
import unittest
from unittest.mock import patch

from agentguard.security import verify_bundle, digest
from agentguard.windows_case import build_case
from agentguard.windows_adaptive import AdaptiveWindowsRunner
from agentguard.windows_investigation_audit import verify_investigation
from tests.test_windows_multi_agent import material
from tests.test_windows_events import run as analyze


class InvestigationAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        case = build_case(analyze(material()))
        ids = [e["id"] for e in case["evidence"] if e["content"]["fields"].get("ProcessGuid") == "{b}"]
        cls.result_run = AdaptiveWindowsRunner("investigation-audit", {"mode": "demo", "policy": "full"}, case,
            incident={"id": "test-incident", "initial_evidence_ids": ids,
                      "total_record_count": len(case["record_manifest"])}).execute()

    def test_actual_supplementation_and_export_recompute(self):
        self.assertEqual(self.result_run["status"], "completed", self.result_run["summary"])
        self.assertTrue(any(r["status"] == "received" for r in self.result_run["collaboration"]["investigation"]["evidence_requests"]))
        self.assertEqual(verify_investigation(self.result_run), [])
        self.assertTrue(verify_bundle(self.result_run)["valid"], self.result_run["audit"])

    def test_fabricated_new_evidence_does_not_verify(self):
        changed = deepcopy(self.result_run)
        request = next(r for r in changed["collaboration"]["investigation"]["evidence_requests"] if r["status"] == "received")
        request["evidence_ids"] = ["E001"]
        self.assertTrue(verify_investigation(changed))

    def test_missing_task_cannot_be_relabelled_resolved(self):
        changed = deepcopy(self.result_run)
        issue = next(q for q in changed["collaboration"]["investigation"]["issues"] if q["status"] == "resolved")
        issue["task_ids"] = []
        self.assertTrue(verify_investigation(changed))

    def test_initial_task_cannot_be_granted_future_evidence_retroactively(self):
        changed = deepcopy(self.result_run)
        request = next(r for r in changed["collaboration"]["investigation"]["evidence_requests"] if r["status"] == "received")
        changed["collaboration"]["tasks"][0]["evidence_ids"].extend(request["evidence_ids"])
        self.assertTrue(verify_investigation(changed))

    def test_coverage_cannot_claim_whole_batch_was_read(self):
        changed = deepcopy(self.result_run)
        changed["collaboration"]["investigation"]["coverage"]["disclosed_records"] += 1
        self.assertTrue(verify_investigation(changed))

    def test_unregistered_issue_cannot_relabel_an_initial_task_as_supplement(self):
        changed = deepcopy(self.result_run)
        task = changed["collaboration"]["tasks"][0]
        task["issue_id"] = "Q999"
        task["round"] = 1
        self.assertTrue(verify_investigation(changed))

    def test_indicator_coverage_is_recomputed(self):
        changed = deepcopy(self.result_run)
        changed["collaboration"]["investigation"]["coverage"].update(
            pool_indicators=999, disclosed_indicators=999, withheld_indicators=0)
        self.assertTrue(verify_investigation(changed))


class InvestigationContinuationAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from tests.test_windows_adaptive import AdaptiveWindowsTests
        from tests.test_multiagent_acceptance import SETTINGS
        helper = AdaptiveWindowsTests()

        def disagreement(settings, role, evidence, candidates=None, **kwargs):
            answer, usage = helper.model(settings, role, evidence, candidates, **kwargs)
            if role == "critic":
                for row in answer.get("issue_decisions", []):
                    if row["issue_id"] == "Q001":
                        row.update(verdict="unresolved", evidence_ids=[], reason="Need exact parent field clarification")
            return answer, usage

        with patch("agentguard.multi_agent.call_model", side_effect=disagreement):
            cls.source = helper.runner(max_calls=6).execute()
        if not verify_bundle(cls.source)["valid"]:
            raise AssertionError(cls.source["audit"])
        inv, case = cls.source["collaboration"]["investigation"], cls.source["windows_case"]
        continuation = {"source_run_id": cls.source["id"], "source_run_digest": digest(cls.source),
            "source_case_digest": digest(case), "source_event_anchor": cls.source["events"][-1]["hash"],
            "disclosed_evidence_ids": inv["coverage"]["disclosed_evidence_ids"],
            "issues": [deepcopy(q) for q in inv["issues"] if q["status"] == "unresolved"], "source_bundle": cls.source}
        incident = deepcopy(inv["incident"])
        incident["initial_evidence_ids"] = continuation["disclosed_evidence_ids"]
        with patch("agentguard.multi_agent.call_model", side_effect=helper.model):
            cls.continued_run = AdaptiveWindowsRunner("continuation-audit", {"mode": "api", "policy": "full", "max_calls": 8},
                case, SETTINGS, incident=incident, continuation=continuation).execute()

    def changed(self):
        result = deepcopy(self.continued_run)
        return result, result["collaboration"]["investigation"]

    def test_zero_new_records_can_close_exact_question_using_real_reused_evidence(self):
        inv = self.continued_run["collaboration"]["investigation"]
        self.assertEqual(inv["schema_version"], 2)
        self.assertEqual(inv["coverage"]["new_records"], 0)
        self.assertEqual(inv["followup_rounds"][0]["new_evidence_ids"], [])
        self.assertEqual(set(inv["followup_rounds"][0]["reused_evidence_ids"]), {"E001", "E002"})
        self.assertEqual(inv["issues"][0]["status"], "resolved")
        self.assertEqual(inv["issues"][0]["source_review"]["status"], "unresolved")
        self.assertEqual(self.continued_run["metrics"]["model_calls"], 2)
        self.assertEqual(verify_investigation(self.continued_run), [])
        self.assertTrue(verify_bundle(self.continued_run)["valid"], self.continued_run["audit"])

    def test_relationship_witness_cannot_swap_parent_for_grandparent_field(self):
        result, inv = self.changed()
        inv["issues"][0]["relationship_witness"]["matches"][0]["checks"][0]["right"]["field"] = "fields.ParentProcessGuid"
        self.assertTrue(verify_investigation(result))

    def test_reused_records_cannot_inflate_new_counts(self):
        result, inv = self.changed()
        inv["followup_rounds"][0]["new_evidence_ids"] = ["E001"]
        inv["coverage"]["new_records"] = 1
        self.assertTrue(verify_investigation(result))

    def test_followup_query_cannot_switch_to_unmatched_process_anchor(self):
        result, inv = self.changed()
        inv["evidence_requests"][0]["anchor_ids"] = ["E002"]
        inv["followup_rounds"][0]["query"]["anchor_ids"] = ["E002"]
        self.assertTrue(verify_investigation(result))

    def test_followup_task_cannot_claim_other_disclosed_question_evidence(self):
        result, inv = self.changed()
        result["collaboration"]["tasks"][0]["evidence_ids"].append("E003")
        result["collaboration"]["tasks"][0]["reused_evidence_ids"].append("E003")
        self.assertTrue(verify_investigation(result))

    def test_prior_disagreement_history_cannot_be_deleted(self):
        result, inv = self.changed()
        inv["issues"][0]["review_history"].pop(0)
        self.assertTrue(verify_investigation(result))

    def test_source_proof_is_required_even_when_digests_are_present(self):
        result, inv = self.changed()
        inv["continuation"].pop("source_bundle")
        self.assertTrue(verify_investigation(result))

    def test_forged_source_disclosure_is_not_accepted(self):
        result, inv = self.changed()
        inv["continuation"]["disclosed_evidence_ids"].append("E004")
        inv["initial_evidence_ids"].append("E004")
        self.assertTrue(verify_investigation(result))

    def test_source_digest_and_original_bundle_must_both_match(self):
        result, inv = self.changed()
        inv["continuation"]["source_run_digest"] = "f" * 64
        self.assertTrue(verify_investigation(result))
        result, inv = self.changed()
        inv["continuation"]["source_bundle"]["collaboration"]["investigation"]["issues"][0]["reason"] = "rewritten"
        inv["continuation"]["source_run_digest"] = digest(inv["continuation"]["source_bundle"])
        self.assertTrue(verify_investigation(result))

    def test_final_model_review_history_must_correspond_to_actual_event(self):
        result, inv = self.changed()
        inv["issues"][0]["review_history"][-1]["event_seq"] = 1
        self.assertTrue(verify_investigation(result))


if __name__ == "__main__":
    unittest.main()
