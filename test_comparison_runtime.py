"""Nonpaid acceptance of real-runtime comparison ablations and accounting."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from agentguard.comparison import (ComparisonManager, fixed_settings, score_trial,
                                  summarize_arms, PROTOCOL, code_fingerprint)
from agentguard.comparison_cases import build_comparison_cases, DEFAULT_CASE_IDS
from agentguard.comparison_runners import RUNNERS, ComparisonAdaptiveRunner
from agentguard.model import ModelError
from agentguard.multi_agent import RunDeadline
from agentguard.security import verify_bundle
from agentguard.server import Application, private_write
from agentguard.windows_adaptive import AdaptiveWindowsRunner
from tests.test_multiagent_acceptance import usage


SETTINGS = fixed_settings({"base_url": "https://api.siliconflow.cn/v1", "api_key": "mock-never-sent"})


def model_double(fixture, observed):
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
        observed.append({"role": role, "model": settings["model"], "context": deepcopy(context),
                         "messages": deepcopy(kwargs.get("messages", []))})
        kwargs["on_attempt"]()
        if "questions" in context and "evidence" in context and "question_phase" not in context:
            ids = {e["id"] for e in evidence}
            answers = [{"issue_id": q["id"], "verdict": "addressed" if set(q["expected_evidence_ids"]) & ids else "unresolved",
                        "evidence_ids": [i for i in q["expected_evidence_ids"] if i in ids], "reason": "核对原文字段"}
                       for q in fixture["questions"]]
            return {"reason": "原文核对", "questions": [], "issue_decisions": answers,
                    "decisions": [], "rechecks": []}, usage()
        if role == "planner":
            tasks = [{"id": "P%03d" % index, "role": r, "goal": "检查授权原文",
                      "evidence_ids": scope["evidence_ids"], "depends_on": []}
                     for index, (r, scope) in enumerate(context["role_catalog"].items(), 1)]
            return {"reason": "按角色核查", "tasks": tasks}, usage()
        if role != "critic":
            return {"findings": [{"indicator_id": i["id"], "evidence_ids": i["evidence_ids"]}
                                 for i in context["indicators"][:12]], "tool_requests": []}, usage()
        issues = []
        for q in context.get("investigating_questions", []):
            ids = [m["evidence_id"] for m in q["relationship_witness"]["matches"]]
            issues.append({"issue_id": q["id"], "verdict": "addressed" if ids else "unresolved",
                           "evidence_ids": ids, "reason": "字段直接匹配"})
        return {"reason": "独立字段核对", "questions": [], "issue_decisions": issues,
                "decisions": [{"candidate_id": c["id"], "verdict": "accept", "reason": "引用完整"}
                              for c in candidates or []], "rechecks": []}, usage()
    return model


class ComparisonRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixtures = build_comparison_cases(DEFAULT_CASE_IDS)

    def runner(self, arm="adaptive", mode="api", fixture=None):
        return RUNNERS[arm]("a" * 16, {"mode": mode, "policy": "full", "max_calls": 16,
            "deadline_seconds": 180, "max_parallel": 1 if arm == "single" else 3,
            "budget_cny": .4 if mode == "api" else 0}, fixture or self.fixtures[0], SETTINGS)

    def test_all_arms_use_actual_production_case_and_seal(self):
        for fixture in self.fixtures:
            for arm in RUNNERS:
                with self.subTest(case=fixture["id"], arm=arm):
                    run = self.runner(arm, "demo", fixture).execute()
                    self.assertEqual(run["status"], "completed")
                    self.assertTrue(verify_bundle(run)["valid"], run["audit"])
                    self.assertEqual(run["windows_case"], fixture["case"])
                    self.assertEqual(run["metrics"]["model_calls"], 0)

    def test_same_model_real_runtime_arms_and_common_readout(self):
        fixture = self.fixtures[0]
        for arm in RUNNERS:
            observed = []
            with patch("agentguard.multi_agent.call_model", side_effect=model_double(fixture, observed)):
                run = self.runner(arm).execute()
            self.assertTrue(run["audit"]["valid"], run["audit"])
            self.assertEqual(run["status"], "completed", run["summary"])
            self.assertEqual({o["model"] for o in observed}, {SETTINGS["model"]})
            metrics = score_trial(fixture, run)["metrics"]
            self.assertEqual(metrics["answer_accuracy"]["value"], 1)
            self.assertEqual(metrics["correct_abstention_rate"]["value"], 1)
            self.assertEqual(metrics["readout_model_calls"], 1)
            self.assertLessEqual(metrics["model_calls"], 16)
            self.assertGreaterEqual(metrics["elapsed_ms"], metrics["readout_elapsed_ms"])
            roles = [o["role"] for o in observed]
            self.assertEqual("planner" in roles, arm == "adaptive")
            if arm == "single":
                self.assertEqual(set(roles), {"critic"})
                self.assertTrue(any(len(o["messages"]) > 1 for o in observed[:-1]))
                self.assertTrue(all(t["model_calls"] == 0 for t in run["collaboration"]["tasks"]))
            readout = observed[-1]["context"]
            self.assertEqual({q["id"] for q in readout["questions"]}, {q["id"] for q in fixture["questions"]})
            self.assertEqual(readout["questions"][0]["question"], fixture["questions"][0]["question"])
            encoded = json.dumps(readout)
            for forbidden in ("expected_evidence_ids", "witnesses", "relationship_witness", "gold_sha256", "indicators"):
                self.assertNotIn(forbidden, encoded)
            self.assertEqual(len(readout["evidence"]), 2)

    def test_readout_missing_is_not_host_abstention(self):
        fixture = self.fixtures[0]
        run = self.runner("adaptive", "demo").execute()
        score = score_trial(fixture, run)
        self.assertEqual(score["metrics"]["answer_accuracy"], {"numerator": 0, "denominator": 2, "value": 0.0})
        self.assertEqual(score["metrics"]["correct_abstention_rate"]["numerator"], 0)
        self.assertEqual(score["metrics"]["guarded_answer_accuracy"]["value"], 1)
        self.assertIsNone(score["metrics"]["raw_support_precision"]["value"])

    def test_final_answer_cannot_gain_credit_from_later_disclosure(self):
        fixture = self.fixtures[0]
        runner = self.runner("adaptive", "demo")
        run = runner.execute()
        run["events"].append({"kind": "comparison_final_readout", "data": {
            "response": {"issue_decisions": [{"issue_id": "Q001", "verdict": "addressed",
                "evidence_ids": fixture["questions"][0]["expected_evidence_ids"]}]},
            "disclosed_evidence_ids": fixture["incident"]["initial_evidence_ids"]}})
        score = score_trial(fixture, run)
        self.assertEqual(score["metrics"]["answer_coverage"]["numerator"], 0)
        self.assertEqual(score["raw_score"]["counts"]["unsupported_citation_count"], 1)

    def test_readout_transport_failure_has_only_one_http_attempt(self):
        runner = self.runner()
        runner._prepare_input()
        calls = []
        def timeout(*args, **kwargs):
            calls.append(1)
            kwargs["on_attempt"]()
            raise ModelError("test timeout", code="timeout", retryable=True, http_attempted=True)
        with patch("agentguard.multi_agent.call_model", side_effect=timeout):
            runner._final_readout()
        self.assertEqual(len(calls), 1)
        self.assertEqual(runner.max_calls, 16)
        self.assertTrue(any(e["kind"] == "comparison_readout_missing" for e in runner.r["events"]))

    def test_core_timeout_still_uses_common_reserved_readout(self):
        runner = self.runner()
        with patch.object(AdaptiveWindowsRunner, "_execute_multi", side_effect=RunDeadline()), \
             patch.object(runner, "_final_readout") as readout:
            original = runner.deadline
            runner._execute_multi()
        readout.assert_called_once()
        self.assertEqual(runner.deadline, original)
        self.assertEqual(runner.r["status"], "degraded")

    def test_failure_aggregate_denominators_and_degraded_separate(self):
        score = score_trial(self.fixtures[0], {})
        rows = [{"arm": "adaptive", "status": s, "metrics": deepcopy(score["metrics"])}
                for s in ("failed", "degraded")]
        arm = next(a for a in summarize_arms(rows) if a["id"] == "adaptive")["metrics"]
        self.assertEqual(arm["answer_accuracy"]["denominator"], 4)
        self.assertEqual(arm["trials_failed"], 1)
        self.assertEqual(arm["trials_degraded"], 1)


class ComparisonPersistenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.app = Application(self.temp.name)
        self.manager = self.app.comparisons

    def freeze(self):
        with patch.object(self.manager, "_launch"):
            result = self.manager.create({"protocol": PROTOCOL, "mode": "demo"})
        return self.manager.jobs[result["id"]]

    def test_idempotency_and_full_case_snapshot(self):
        job = self.freeze()
        duplicate = self.manager.create({"protocol": PROTOCOL, "mode": "demo"})
        self.assertEqual(duplicate["id"], job["id"])
        self.assertTrue(duplicate["reused"])
        fixtures = self.manager._fixtures(job)
        self.assertEqual(len(job["trials"]), 24)
        for case_id in fixtures:
            rows = [t for t in job["trials"] if t["scenario_id"] == case_id]
            self.assertEqual(len(rows), 6)
            self.assertEqual({r["case_digest"] for r in rows}, {fixtures[case_id]["case"]["case_digest"]})
        self.assertEqual(self.manager._fixtures(job), fixtures)

    def test_restart_never_replays_dispatched_trial_and_preserves_denominator(self):
        job = self.freeze()
        job["status"] = "running"
        job["trials"][0]["status"] = "reserved"
        self.manager._persist(job)
        restored = ComparisonManager(self.app, private_write)
        state = restored.get(job["id"])
        self.assertEqual(state["status"], "paused")
        self.assertEqual(state["trials"][0]["status"], "interrupted")
        self.assertEqual(state["trials"][0]["metrics"]["answer_accuracy"]["denominator"], 2)
        self.assertIsNone(restored.active_id)
        self.assertEqual(sum(t["status"] == "pending" for t in state["trials"]), 23)

    def test_frozen_case_tamper_blocks_resume(self):
        job = self.freeze()
        job["status"] = "paused"
        path = self.manager.directory / (job["id"] + "-fixtures.json")
        fixtures = self.manager._read(path)
        fixtures[0]["title"] += "changed"
        private_write(path, fixtures)
        with self.assertRaises(ValueError):
            self.manager.control(job["id"], "resume")

    def test_code_change_blocks_resume(self):
        job = self.freeze()
        job["status"] = "paused"
        with patch("agentguard.comparison.code_fingerprint", return_value={}):
            with self.assertRaises(ValueError):
                self.manager.control(job["id"], "resume")

    def test_corrupt_journal_cannot_create_duplicate_paid_campaign(self):
        path = self.manager.directory / ("c" * 16 + ".json")
        path.write_text("{corrupt possibly charged journal", encoding="utf-8")
        restored = ComparisonManager(self.app, private_write)
        self.app.settings = deepcopy(SETTINGS)
        self.assertTrue(restored.list()["recovery_notices"])
        with self.assertRaises(ValueError):
            restored.create({"protocol": PROTOCOL, "mode": "api"})
        self.assertFalse(self.app.integrations.ledger["jobs"])

    def test_unexpected_dispatch_failure_marks_interrupted_never_queued(self):
        job = self.freeze()
        with patch.object(self.manager, "_trial", side_effect=OSError("disk fault")):
            self.manager._work(job["id"])
        state = self.manager.get(job["id"])
        self.assertEqual(state["status"], "paused")
        self.assertEqual(state["trials"][0]["status"], "interrupted")
        self.assertEqual(state["trials"][0]["metrics"]["answer_accuracy"]["denominator"], 2)
        self.assertEqual(sum(t["status"] == "pending" for t in state["trials"]), 23)

    def test_only_frozen_protocol_and_no_implicit_key_access(self):
        for request in ({}, {"protocol": PROTOCOL, "mode": "api", "model": "arbitrary"},
                        {"protocol": "anything", "mode": "demo"}):
            with self.assertRaises(ValueError):
                self.manager.create(request)
        self.assertEqual(len(self.manager.jobs), 0)
        before = deepcopy(self.app.settings)
        fixed_settings(self.app.settings)
        self.assertEqual(self.app.settings, before)

    def test_budget_preflight_uses_existing_cumulative_limit(self):
        self.app.settings = deepcopy(SETTINGS)
        self.app.integrations.ledger["prior_estimated_cny"] = 19
        with self.assertRaises(ValueError):
            self.manager.create({"protocol": PROTOCOL, "mode": "api"})
        self.assertFalse(self.manager.jobs)
        self.assertEqual(self.app.integrations.ledger["jobs"], {})


if __name__ == "__main__":
    unittest.main()
