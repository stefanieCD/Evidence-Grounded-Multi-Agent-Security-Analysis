"""Offline transport doubles verify staged control flow, never measured results."""
from copy import deepcopy
import json
import threading
import time
import unittest
from unittest.mock import patch

from agentguard.comparison_cases_v020 import build_comparison_cases
from agentguard.comparison_runners import RUNNERS
from agentguard.model import ModelError
from agentguard.multi_agent import MultiAgentRunner, RunDeadline
from agentguard.security import verify_bundle
from agentguard.windows_context_flow import validate_arrival_batches
from agentguard.windows_incidents import select_related
from agentguard.windows_investigation_audit import verify_investigation
from tests.test_multiagent_acceptance import usage

SETTINGS = {"base_url": "https://api.siliconflow.cn/v1", "api_key": "offline-never-sent",
            "model": "Qwen/Qwen3.5-35B-A3B", "routing_mode": "fixed", "role_models": {}}


def model_double(runner, observed, disagreement=False, reject=False, failure=False, repair=False):
    lock, active = threading.Lock(), [0, 0]
    repair_pending = [repair]
    def model(settings, role, evidence, candidates=None, **kwargs):
        contexts = []
        for message in kwargs.get("messages", []):
            try:
                value = json.loads(message["content"])
                if isinstance(value, dict):
                    contexts.append(value)
            except (ValueError, KeyError):
                pass
        context = next((c for c in reversed(contexts) if "question_phase" in c or "task" in c
                        or "required_evidence_ids" in c or "questions" in c and "evidence" in c), {})
        stage = runner._batch_stage
        with lock:
            active[0] += 1
            active[1] = max(active)
            observed.append({"role": role, "stage": stage, "context": deepcopy(context),
                             "evidence_ids": [e["id"] for e in evidence], "model": settings["model"]})
        try:
            kwargs["on_attempt"]()
            time.sleep(.02)  # Deliberate test-only overlap of transport doubles.
            if "questions" in context and "evidence" in context and "question_phase" not in context:
                return {"reason": "测试替身末次回答", "questions": [], "issue_decisions": [
                    {"issue_id": q["id"], "verdict": "unresolved", "evidence_ids": [], "reason": "测试替身不作评分答案"}
                    for q in context["questions"]], "decisions": [], "rechecks": []}, usage()
            if role == "planner":
                return {"reason": "独立角色", "tasks": [{"id": "P%03d" % n, "role": r, "goal": "检查原始日志",
                    "evidence_ids": scope["evidence_ids"], "depends_on": []}
                    for n, (r, scope) in enumerate(context["role_catalog"].items(), 1)]}, usage()
            if role != "critic":
                return {"findings": [{"indicator_id": i["id"], "evidence_ids": i["evidence_ids"]}
                        for i in context["indicators"][:12]], "tool_requests": []}, usage()
            if failure and stage == 1 and context.get("question_phase") == "final":
                raise ModelError("offline transport failure", code="timeout", retryable=False, http_attempted=True)
            answers = []
            for q in context.get("investigating_questions", []):
                matches = list(dict.fromkeys(m["evidence_id"] for m in q["relationship_witness"]["matches"]))
                unsolved = disagreement and stage == 1 and context.get("investigation_cycle", 0) == 0 and bool(matches)
                answers.append({"issue_id": q["id"], "verdict": "addressed" if matches and not unsolved else "unresolved",
                                "evidence_ids": matches if not unsolved else [],
                                "reason": "离线替身保留分歧" if unsolved else "核对原文字段"})
            if repair_pending[0] and stage == 1 and context.get("question_phase") == "final":
                answers = []  # Explicit malformed offline fixture; repair must retain the actual evidence scope.
                repair_pending[0] = False
            return {"reason": "离线控制流核对", "questions": [], "issue_decisions": answers,
                    "decisions": [{"candidate_id": c["id"], "verdict": "reject" if reject else "accept",
                                   "reason": "离线替身明确反对" if reject else "引用完整"}
                                  for c in candidates or []], "rechecks": []}, usage()
        finally:
            with lock:
                active[0] -= 1
    return model, active


class StagedComparisonRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixtures = build_comparison_cases()

    def runner(self, arm="adaptive", mode="api", fixture=None):
        return RUNNERS[arm]("b"*16, {"mode": mode, "policy": "full", "max_calls": 24,
            "deadline_seconds": 240, "max_parallel": 1 if arm == "single" else 3,
            "budget_cny": .5 if mode == "api" else 0}, fixture or self.fixtures[0], SETTINGS)

    def test_all_arms_receive_every_batch_and_seal_without_future_leak(self):
        for arm in RUNNERS:
            with self.subTest(arm=arm):
                runner, observed = self.runner(arm), []
                model, active = model_double(runner, observed)
                with patch("agentguard.multi_agent.call_model", side_effect=model):
                    run = runner.execute()
                self.assertEqual(run["status"], "completed", run["summary"])
                self.assertTrue(verify_bundle(run)["valid"], run["audit"])
                investigation = run["collaboration"]["investigation"]
                self.assertEqual([s["stage_index"] for s in investigation["batch_stages"]], [0, 1, 2])
                self.assertTrue(all(s["status"] == "reviewed" for s in investigation["batch_stages"]))
                for row in observed:
                    available = set().union(*(set(s["evidence_ids"]) for s in runner._arrival_batches[:row["stage"]+1]))
                    self.assertLessEqual(set(row["evidence_ids"]), available)
                    encoded = json.dumps(row["context"])
                    self.assertNotIn("expected_evidence_ids", encoded)
                    self.assertNotIn("gold_by_stage", encoded)
                reviews = [r for r in observed if r["context"].get("question_phase") == "final"]
                self.assertEqual({r["stage"] for r in reviews}, {0, 1, 2})
                for stage in range(3):
                    self.assertTrue(any(set(r["context"]["required_issue_decision_ids"]) == {"Q001", "Q002"}
                                        for r in reviews if r["stage"] == stage))
                self.assertEqual({r["model"] for r in observed}, {SETTINGS["model"]})
                self.assertLessEqual(run["metrics"]["model_calls"], 24)
                self.assertGreaterEqual(active[1], 2 if arm != "single" else 1)
                if arm == "single":
                    self.assertEqual(active[1], 1)
                    self.assertEqual({r["role"] for r in observed}, {"critic"})

    def test_fixed_late_parent_is_retrieved_after_two_real_missing_reviews(self):
        runner, observed = self.runner("fixed"), []
        model, _ = model_double(runner, observed)
        with patch("agentguard.multi_agent.call_model", side_effect=model):
            run = runner.execute()
        stages = run["collaboration"]["investigation"]["batch_stages"]
        parent = [next(q for q in s["issue_results"] if q["id"] == "Q001") for s in stages]
        self.assertEqual([p["review"]["source"] for p in parent], ["model"]*3)
        self.assertEqual([p["status"] for p in parent], ["unresolved", "unresolved", "resolved"])
        self.assertEqual(len(run["collaboration"]["investigation"]["followup_rounds"]), 0)
        expected = self.fixtures[0]["questions"][0]["expected_evidence_ids"]
        self.assertEqual(parent[-1]["review"]["evidence_ids"], expected)

    def test_actual_unresolved_output_triggers_recheck_for_single_and_adaptive(self):
        for arm in ("single", "adaptive", "fixed"):
            runner, observed = self.runner(arm), []
            model, _ = model_double(runner, observed, disagreement=True)
            with patch("agentguard.multi_agent.call_model", side_effect=model):
                run = runner.execute()
            self.assertTrue(run["audit"]["valid"], run["audit"])
            followups = run["collaboration"]["investigation"]["followup_rounds"]
            self.assertEqual(len(followups), 0 if arm == "fixed" else 1)
            conflicts = [e for e in run["events"] if e["kind"] == "evidence_review_disagreement"]
            self.assertEqual(len(conflicts), 1)
            if arm != "fixed":
                self.assertEqual(followups[0]["batch_stage"], 1)
                self.assertEqual(followups[0]["status"], "reviewed")
                self.assertEqual(followups[0]["stop_reason"], "resolved")
                latest = [e["data"] for e in run["events"] if e["kind"] == "comparison_raw_response"
                          and e["data"].get("review_cycle") == 1 and e["data"]["role"] == "critic"][-1]
                self.assertEqual(latest["required_issue_decision_ids"], ["Q002"])
                self.assertTrue(latest["request_evidence_ids"])

    def test_valid_model_candidate_rejection_distinct_from_field_disagreement(self):
        runner, observed = self.runner(), []
        model, _ = model_double(runner, observed, reject=True)
        with patch("agentguard.multi_agent.call_model", side_effect=model):
            run = runner.execute()
        conflicts = [e for e in run["events"] if e["kind"] == "model_candidate_disagreement"]
        self.assertTrue(conflicts)
        self.assertTrue(all(e["data"]["candidate_source"].startswith("model:") for e in conflicts))
        self.assertFalse(any(e["kind"] == "evidence_review_disagreement" for e in run["events"]))
        self.assertTrue(run["audit"]["valid"], run["audit"])

    def test_missing_transport_answer_has_stage_and_requested_question_scope(self):
        runner, observed = self.runner(), []
        model, _ = model_double(runner, observed, failure=True)
        with patch("agentguard.multi_agent.call_model", side_effect=model):
            run = runner.execute()
        failed = [e["data"] for e in run["events"] if e["kind"] == "comparison_raw_failure"
                  and e["data"]["stage_index"] == 1]
        self.assertTrue(failed)
        self.assertTrue(any(r["required_issue_decision_ids"] == ["Q001", "Q002"] for r in failed))
        self.assertEqual(failed[-1]["error_code"], "timeout")
        self.assertTrue(failed[-1]["request_evidence_ids"])
        self.assertTrue(run["audit"]["valid"], run["audit"])

    def test_audit_rejects_forged_batch_authority_and_future_query(self):
        run = self.runner("fixed", "demo").execute()
        changed = deepcopy(run)
        changed["collaboration"]["investigation"]["evidence_requests"][0]["available_evidence_ids"].append("E008")
        self.assertTrue(verify_investigation(changed))
        changed = deepcopy(run)
        changed["collaboration"]["investigation"]["batch_stages"][1]["arrived_evidence_ids"].append("E008")
        self.assertTrue(verify_investigation(changed))
        changed = deepcopy(run)
        changed["collaboration"]["tasks"][-1]["batch_stage"] = 0
        self.assertTrue(verify_investigation(changed))

    def test_batch_validation_rejects_duplicate_incomplete_and_future_seed(self):
        fixture = self.fixtures[0]
        for mutate in (lambda b: b[1]["evidence_ids"].append(b[0]["evidence_ids"][0]),
                       lambda b: b[2]["evidence_ids"].pop(),
                       lambda b: b.reverse()):
            stages = deepcopy(fixture["stages"])
            mutate(stages)
            with self.assertRaises(ValueError):
                validate_arrival_batches(fixture["case"], stages, fixture["incident"]["initial_evidence_ids"])

    def test_query_keeps_full_original_case_but_cannot_search_future(self):
        fixture = self.fixtures[0]
        request = {"kind": "parent_process", "anchor_ids": ["E001"], "existing_ids": ["E001", "E002"], "limit": 12}
        result = select_related(fixture["case"], request, available_ids=set(fixture["stages"][0]["evidence_ids"]))
        self.assertEqual(result["status"], "not_found")
        result = select_related(fixture["case"], request)
        self.assertEqual(result["evidence_ids"], fixture["questions"][0]["expected_evidence_ids"])
        self.assertEqual(MultiAgentRunner.CALL_LIMIT, 16)
        self.assertEqual(MultiAgentRunner.DEADLINE_LIMIT, 180)

    def test_all_demo_paths_preserve_original_raw_pool(self):
        for fixture in self.fixtures:
            for arm in RUNNERS:
                run = self.runner(arm, "demo", fixture).execute()
                self.assertEqual(run["status"], "completed")
                self.assertTrue(run["audit"]["valid"], run["audit"])
                self.assertEqual(run["windows_case"], fixture["case"])
                self.assertEqual(run["metrics"]["model_calls"], 0)

    def test_stopped_after_arrival_is_sealed_without_claiming_stage_complete(self):
        runner = self.runner("fixed", "demo")
        release = runner._release_batch
        def stop(stage):
            release(stage)
            if stage == 2:
                raise RunDeadline()
        with patch.object(runner, "_release_batch", side_effect=stop):
            run = runner.execute()
        self.assertEqual(run["status"], "degraded")
        self.assertTrue(run["audit"]["valid"], run["audit"])
        stages = run["collaboration"]["investigation"]["batch_stages"]
        self.assertEqual(stages[-1]["status"], "incomplete")

    def test_semantic_repair_keeps_original_evidence_scope_and_required_questions(self):
        runner, observed = self.runner("fixed"), []
        model, _ = model_double(runner, observed, repair=True)
        with patch("agentguard.multi_agent.call_model", side_effect=model):
            run = runner.execute()
        self.assertEqual(run["status"], "completed", run["summary"])
        self.assertTrue(run["audit"]["valid"], run["audit"])
        repairs = run["collaboration"]["review"]["repairs"]
        self.assertEqual(len(repairs), 1)
        self.assertEqual(repairs[0]["status"], "accepted")
        raw = [e["data"] for e in run["events"] if e["kind"] == "comparison_raw_response"
               and e["data"].get("stage_index") == 1 and e["data"]["question_phase"] == "final"
               and e["data"]["role"] == "critic"]
        self.assertEqual(len(raw), 2)
        self.assertEqual(raw[0]["request_evidence_ids"], raw[1]["request_evidence_ids"])
        self.assertIn("E005", raw[1]["request_evidence_ids"])
        self.assertEqual(raw[1]["required_issue_decision_ids"], ["Q001", "Q002"])

    def test_same_historical_reference_is_not_an_inherited_verdict_or_permission(self):
        fixture = next(f for f in self.fixtures if f.get("prior_opinions"))
        delivered = []
        for arm in RUNNERS:
            runner = self.runner(arm, "demo", fixture)
            runner._prepare_input()
            issue = runner._issue("Q001")
            self.assertEqual(issue["status"], "pending")
            self.assertEqual(issue["task_ids"], [])
            self.assertEqual(issue["evidence_ids"], [])
            self.assertEqual(issue["review_history"], [])
            self.assertNotIn("source_review", issue)
            self.assertEqual(runner._issue_verdicts, {})
            self.assertIsNone(runner._investigation["continuation"])
            self.assertEqual(set(runner._views), {"E001", "E002"})
            opinion = runner._unverified_opinions(issue)["opinions"][0]
            self.assertEqual(opinion["source_run_id"], "91270cce66974f00")
            self.assertEqual(opinion["reference_provenance"]["original_evidence_ids"], ["E021"])
            self.assertTrue(opinion["reference_provenance"]["review_excerpt_only"])
            self.assertEqual(opinion["opinion_type"], "candidate_vote")
            self.assertEqual(opinion["status"], "unverified_reference")
            self.assertEqual(opinion["raw_vote"], fixture["prior_opinions"][0]["raw_vote"])
            self.assertNotIn("ParentProcessGuid", json.dumps(opinion))
            delivered.append(opinion)
        self.assertEqual(delivered[0], delivered[1])
        self.assertEqual(delivered[1], delivered[2])

    def test_historical_reference_rejects_anchor_digest_or_authority_substitution(self):
        fixture = next(f for f in self.fixtures if f.get("prior_opinions"))
        for mutate in (lambda p: p.update(anchor_ids=["E002"]),
                       lambda p: p["raw_vote"].update(reason="改写的意见"),
                       lambda p: p["raw_vote"].update(evidence_ids=["E021"]),
                       lambda p: p.update(inherit_permissions=True),
                       lambda p: p.update(historical_only=False)):
            changed = deepcopy(fixture)
            mutate(changed["prior_opinions"][0])
            with self.assertRaises(ValueError):
                self.runner(fixture=changed)

    def test_historical_disagreement_is_not_counted_as_new_model_disagreement(self):
        fixture = next(f for f in self.fixtures if f.get("prior_opinions"))
        runner, observed = self.runner("adaptive", fixture=fixture), []
        model, _ = model_double(runner, observed)
        with patch("agentguard.multi_agent.call_model", side_effect=model):
            run = runner.execute()
        self.assertTrue(run["audit"]["valid"], run["audit"])
        self.assertEqual(run["status"], "completed")
        references = [e for e in run["events"] if e["kind"] == "comparison_prior_opinion"]
        self.assertEqual(len(references), 1)
        self.assertIs(references[0]["data"]["current_model_disagreement"], False)
        self.assertFalse(any(e["kind"] in ("model_candidate_disagreement", "evidence_review_disagreement")
                             for e in run["events"]))
        self.assertTrue(any("91270cce66974f00" in json.dumps(r["context"]) for r in observed[:-1]))
        self.assertNotIn("91270cce66974f00", json.dumps(observed[-1]["context"]))


if __name__ == "__main__":
    unittest.main()
