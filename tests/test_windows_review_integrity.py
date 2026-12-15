"""Atomic review admission and bounded fair evidence work; no remote calls."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

from agentguard.security import verify_bundle
from agentguard.windows_case import build_case
from tests.test_windows_case import analysis, event
from tests import test_windows_adaptive as adaptive_fixture
from tests.test_multiagent_acceptance import usage
from tests.test_model_reliability import Clock


class WindowsReviewIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.helper = adaptive_fixture.AdaptiveWindowsTests()

    def test_missing_issue_answers_are_repaired_before_followup_spends_more_work(self):
        finals = []
        def model(settings, role, evidence, candidates=None, **kwargs):
            answer, cost = self.helper.model(settings, role, evidence, candidates, **kwargs)
            context = self.helper.context(kwargs)
            if role == "critic" and context["question_phase"] == "final":
                finals.append(deepcopy(kwargs["messages"]))
                if len(finals) == 1:
                    answer["issue_decisions"] = []
            return answer, cost
        with patch("agentguard.multi_agent.call_model", side_effect=model):
            run = self.helper.runner().execute()
        repairs = run["collaboration"]["review"]["repairs"]
        self.assertEqual(len(repairs), 1)
        self.assertEqual(repairs[0]["status"], "accepted")
        self.assertEqual(len(finals), 2)
        self.assertTrue(repairs[0]["required_issue_decision_ids"])
        feedback = json.loads(finals[1][-1]["content"])
        self.assertIn("遗漏", feedback["validation_error"])
        self.assertIn("unresolved", feedback["instruction"])
        self.assertEqual(run["collaboration"]["investigation"]["followup_rounds"], [])
        self.assertTrue(all(q["status"] == "resolved" for q in run["collaboration"]["investigation"]["issues"]))
        self.assertEqual(run["status"], "completed")
        self.assertTrue(verify_bundle(run)["valid"])

    def test_invalid_candidate_response_cannot_precommit_addressed_issue(self):
        finals = []
        def model(settings, role, evidence, candidates=None, **kwargs):
            answer, cost = self.helper.model(settings, role, evidence, candidates, **kwargs)
            context = self.helper.context(kwargs)
            if role == "critic" and context["question_phase"] == "final":
                finals.append(1)
                if len(finals) == 1:
                    answer["decisions"].append({"candidate_id": "forged-candidate", "verdict": "accept", "reason": "bad"})
                else:
                    for row in answer["issue_decisions"]:
                        row.update(verdict="unresolved", evidence_ids=[], reason="仍有真实分歧")
            return answer, cost
        with patch("agentguard.multi_agent.call_model", side_effect=model):
            run = self.helper.runner().execute()
        repair = run["collaboration"]["review"]["repairs"][0]
        self.assertTrue(all(q["verdict"] == "addressed" for q in repair["original_response"]["issue_decisions"]))
        self.assertEqual(repair["status"], "accepted")
        issues = run["collaboration"]["investigation"]["issues"]
        self.assertTrue(all(q["status"] == "unresolved" for q in issues))
        self.assertTrue(all(row["status"] == "unresolved" for q in issues for row in q["review_history"]))
        self.assertFalse(any(e["kind"] == "issue_reviewed" and e["data"]["issue"]["review"]["status"] == "addressed" for e in run["events"]))
        self.assertTrue(verify_bundle(run)["valid"])

    def test_invalid_response_cannot_create_a_model_question(self):
        runner = self.helper.runner()
        runner._prepare_input()
        before = deepcopy(runner._investigation["issues"])
        def invalid(settings, role, evidence, candidates=None, **kwargs):
            kwargs["on_attempt"]()
            return {"reason": "bad vote", "decisions": [{"candidate_id": "fake", "verdict": "accept", "reason": "bad"}],
                    "rechecks": [], "questions": [{"kind": "account_context", "anchor_ids": list(runner._views), "reason": "test"}],
                    "issue_decisions": []}, usage()
        with patch("agentguard.multi_agent.call_model", side_effect=invalid) as call:
            _, source = runner._model_review([], False)
        self.assertEqual(call.call_count, 2)
        self.assertEqual(source, "fallback")
        self.assertEqual(runner._investigation["issues"], before)
        self.assertEqual(runner.r["collaboration"]["review"]["repairs"][0]["status"], "rejected")

    def test_duplicate_issue_verdicts_never_become_last_writer_success(self):
        def model(settings, role, evidence, candidates=None, **kwargs):
            answer, cost = self.helper.model(settings, role, evidence, candidates, **kwargs)
            if answer.get("issue_decisions"):
                answer["issue_decisions"] = [answer["issue_decisions"][0], deepcopy(answer["issue_decisions"][0])]
            return answer, cost
        with patch("agentguard.multi_agent.call_model", side_effect=model):
            run = self.helper.runner().execute()
        self.assertTrue(all(q["status"] == "unresolved" for q in run["collaboration"]["investigation"]["issues"]))
        self.assertLessEqual(len(run["collaboration"]["review"]["repairs"]), 2)
        self.assertTrue(all(q["status"] == "rejected" for q in run["collaboration"]["review"]["repairs"]))
        self.assertTrue(verify_bundle(run)["valid"])

    def test_repair_keeps_original_phase_deadline_and_model(self):
        clock, observed = Clock(), []
        runner = self.helper.runner()
        runner._prepare_input()
        def model(settings, role, evidence, candidates=None, **kwargs):
            kwargs["on_attempt"]()
            observed.append((settings["model"], kwargs["timeout"]))
            if len(observed) == 1:
                clock.value += 60
                return {"reason": "missing shape", "decisions": [], "rechecks": []}, usage()
            return {"reason": "review", "decisions": [], "rechecks": [], "questions": [], "issue_decisions": []}, usage()
        with patch("agentguard.multi_agent.time.monotonic", side_effect=clock.monotonic), patch("agentguard.multi_agent.call_model", side_effect=model):
            _, source = runner._model_review([], False)
        self.assertEqual(source, "model")
        self.assertEqual(len(observed), 2)
        self.assertEqual(observed[0][0], observed[1][0])
        self.assertAlmostEqual(observed[1][1], 15, places=6)
        self.assertTrue(any(e["kind"] == "model_call" and e["data"]["model_selection"].get("semantic_repair_of") for e in runner.r["events"]))

    def test_two_disagreements_receive_fair_followup_turns(self):
        case = build_case(analysis([
            event(ProcessGuid="{parent}", Image="parent-withheld-marker.exe"),
            event(second=1, ProcessGuid="{child}", ParentProcessGuid="{parent}", Image="child-seed.exe"),
            event(3, second=2, ProcessGuid="{child}", DestinationIp="192.0.2.17", DestinationPort="443"),
            event(11, second=3, ProcessGuid="{parent}", TargetFilename="C:\\fixture\\parent-new.txt"),
        ]))
        def model(settings, role, evidence, candidates=None, **kwargs):
            answer, cost = self.helper.model(settings, role, evidence, candidates, **kwargs)
            for row in answer.get("issue_decisions", []):
                row.update(verdict="unresolved", evidence_ids=[], reason="仍有待核对的问题")
            return answer, cost
        with patch("agentguard.multi_agent.call_model", side_effect=model):
            run = self.helper.runner(case=case).execute()
        inv = run["collaboration"]["investigation"]
        self.assertEqual([r["issue_ids"] for r in inv["followup_rounds"]], [["Q001"], ["Q002"]])
        scheduled = [e["data"] for e in run["events"] if e["kind"] == "followup_scheduled"]
        self.assertEqual(scheduled[1]["followup_counts"], {"Q002": 0, "Q001": 1})
        self.assertTrue(all(q["status"] == "unresolved" and q["followup_count"] == 1 for q in inv["issues"]))
        self.assertTrue(verify_bundle(run)["valid"])

    def test_second_question_reuses_already_disclosed_relation_without_new_record_count(self):
        runner = self.helper.runner(mode="demo")
        runner._prepare_input()
        runner._investigation["issues"] = []
        anchors = list(runner._views)
        runner._open_issue("process_activity", anchors, "model", "检查进程的活动")
        runner._open_issue("network_context", anchors, "model", "独立检查网络字段关系")
        with patch("agentguard.multi_agent.call_model") as call:
            self.assertTrue(runner._supplement())
            runner._resolve_issues()
        call.assert_not_called()
        inv = runner._investigation
        first, second = inv["evidence_requests"]
        self.assertTrue(first["evidence_ids"])
        self.assertEqual(second["evidence_ids"], [])
        self.assertTrue(second["reused_evidence_ids"])
        self.assertEqual(second["status"], "received")
        self.assertTrue(set(second["reused_evidence_ids"]) <= set(first["evidence_ids"]))
        self.assertEqual(inv["coverage"]["new_records"], len(first["evidence_ids"]))
        self.assertTrue(all(q["status"] == "resolved" for q in inv["issues"]))
        task = runner._tasks[inv["issues"][1]["task_ids"][0]]
        self.assertEqual(task["new_evidence_ids"], [])
        self.assertTrue(set(second["reused_evidence_ids"]) <= set(task["reused_evidence_ids"]))

    def test_anchor_order_does_not_create_a_second_equivalent_question(self):
        case = adaptive_fixture.fixture()
        ids = [e["id"] for e in case["evidence"] if e["content"]["fields"].get("ProcessGuid") == "{child}"][:2]
        runner = self.helper.runner(case=case, initial=ids)
        runner._prepare_input()
        runner._investigation["issues"] = []
        runner._open_issue("process_activity", ids, "model", "already requested")
        runner._accept_model_questions([{"kind": "process_activity", "anchor_ids": list(reversed(ids)), "reason": "same relationship"}])
        self.assertEqual(len(runner._investigation["issues"]), 1)
        self.assertEqual(runner._investigation["issues"][0]["anchor_ids"], ids)

    def test_reused_receipts_seal_and_reject_unrelated_or_missing_original_provenance(self):
        from agentguard.windows_investigation_audit import verify_investigation
        runner = self.helper.runner(mode="demo")
        def questions():
            anchors = list(runner._views)
            runner._open_issue("process_activity", anchors, "host_gap", "核对活动")
            runner._open_issue("network_context", anchors, "host_gap", "核对网络字段")
        runner._open_host_questions = questions
        run = runner.execute()
        self.assertTrue(verify_bundle(run)["valid"], run["audit"])
        self.assertEqual(verify_investigation(run), [])
        inv = run["collaboration"]["investigation"]
        self.assertTrue(inv["evidence_requests"][1]["reused_evidence_ids"])
        self.assertGreater(inv["coverage"]["reused_records"], 0)
        changed = deepcopy(run)
        changed["collaboration"]["investigation"]["evidence_requests"][1]["reused_evidence_ids"] = ["E999"]
        self.assertIn("重用", " ".join(verify_investigation(changed)))
        changed = deepcopy(run)
        changed["collaboration"]["investigation"]["evidence_requests"][1]["reused_provenance"] = {"fake_source": True}
        self.assertIn("来源", " ".join(verify_investigation(changed)))
        changed = deepcopy(run)
        second_task = next(t for t in changed["collaboration"]["tasks"] if t.get("issue_id") == "Q002")
        second_task["new_evidence_ids"] = second_task["reused_evidence_ids"]
        self.assertIn("混淆", " ".join(verify_investigation(changed)))


if __name__ == "__main__":
    unittest.main()
