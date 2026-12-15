"""Real local relationship queries with isolated model transport mocks."""
from copy import deepcopy
import json
import threading
import unittest
from unittest.mock import patch, Mock

from agentguard.model import ModelError
from agentguard.security import verify_bundle, digest
from agentguard.windows_adaptive import AdaptiveWindowsRunner
from agentguard.windows_case import build_case
from tests.test_windows_case import analysis, event
from tests.test_multiagent_acceptance import SETTINGS, approve, result, usage
from tests.test_model_resilience import ChunkResponse, response_packet


def fixture():
    return build_case(analysis([
        event(ProcessGuid="{parent}", Image="parent-withheld-marker.exe"),
        event(second=1, ProcessGuid="{child}", ParentProcessGuid="{parent}", Image="child-seed.exe"),
        event(3, second=2, ProcessGuid="{child}", DestinationIp="192.0.2.17", DestinationPort="443"),
        event(11, second=3, ProcessGuid="{child}", TargetFilename="C:\\fixture\\withheld.txt"),
        event(3, host="other-host", second=2, ProcessGuid="{child}", DestinationIp="192.0.2.99"),
    ]))


class AdaptiveWindowsTests(unittest.TestCase):
    def runner(self, case=None, initial=None, **request):
        case = case or fixture()
        ids = initial or [next(e["id"] for e in case["evidence"] if e["content"]["fields"].get("Image") == "child-seed.exe")]
        return AdaptiveWindowsRunner("adaptive-tests", {"mode": "api", "policy": "full", "max_calls": 16, **request}, case,
                                     SETTINGS, incident={"id": "I001", "title": "Fixture process context", "initial_evidence_ids": ids,
                                                         "total_record_count": len(case["record_manifest"])})

    @staticmethod
    def context(kwargs):
        return json.loads(kwargs["messages"][0]["content"])

    def model(self, settings, role, evidence, candidates=None, **kwargs):
        kwargs["on_attempt"]()
        context = self.context(kwargs)
        if kwargs.get("response_kind") == "plan":
            tasks = [{"id": role, "role": role, "goal": "Review disclosed evidence", "evidence_ids": scope["evidence_ids"], "depends_on": []}
                     for role, scope in context["role_catalog"].items() if scope["evidence_ids"]]
            return {"tasks": tasks, "reason": "Role-scoped seed review"}, usage()
        if kwargs.get("response_kind") == "review":
            answer = approve(candidates)
            answer["questions"] = [{"issue_id": q["id"], "kind": q["kind"], "anchor_ids": q["anchor_ids"],
                                    "reason": "Check the explicit missing context"} for q in context["open_questions"]]
            if context["question_phase"] == "initial" and context["open_questions"]:
                first = context["open_questions"][0]
                if first["kind"] == "parent_process":
                    answer["questions"].append({"kind": "network_context", "anchor_ids": first["anchor_ids"],
                                                "reason": "Independently check whether the child has a network context"})
            answer["issue_decisions"] = [{"issue_id": q["id"], "verdict": "addressed", "evidence_ids": q["evidence_ids"],
                                          "reason": "New same-host relation evidence answers the narrow context question"}
                                         for q in context["investigating_questions"]]
            return answer, usage()
        return result([{"indicator_id": item["id"], "evidence_ids": item["evidence_ids"]} for item in context["indicators"]]), usage()

    def test_real_query_withholds_pool_until_host_grant_then_reviews_questions(self):
        runner = self.runner()
        initial = set(runner._investigation["initial_evidence_ids"])
        before, after = [], []
        def model(settings, role, evidence, candidates=None, **kwargs):
            context = self.context(kwargs)
            if role == "planner" or (role == "critic" and context["question_phase"] == "initial") or context.get("task", {}).get("id", "").startswith("T"):
                self.assertLessEqual({e["id"] for e in evidence}, initial)
                self.assertNotIn("parent-withheld-marker", json.dumps(context))
                self.assertNotIn("192.0.2.17", json.dumps(context))
                if "role_catalog" in context:
                    self.assertLessEqual({i for scope in context["role_catalog"].values() for i in scope["evidence_ids"]}, initial)
                self.assertTrue(all(set(item["evidence_ids"]) <= initial for item in context.get("indicators", [])))
                before.append(role)
            else:
                after.append((role, {e["id"] for e in evidence}, context))
            return self.model(settings, role, evidence, candidates, **kwargs)
        with patch("agentguard.multi_agent.call_model", side_effect=model):
            run = runner.execute()
        self.assertEqual(run["status"], "completed", run["summary"])
        inv = run["collaboration"]["investigation"]
        self.assertEqual(inv["coverage"]["initial_records"], 1)
        self.assertEqual(inv["coverage"]["new_records"], 2)
        self.assertEqual({q["kind"] for q in inv["issues"]}, {"parent_process", "network_context"})
        self.assertTrue(all(q["status"] == "resolved" and q["review"]["source"] == "model" for q in inv["issues"]))
        self.assertEqual(inv["issues"][0]["requested_by"], ["host", "model"])
        self.assertEqual(inv["issues"][1]["source"], "model")
        self.assertEqual(inv["issues"][1]["requested_by"], ["model"])
        self.assertTrue(any("parent-withheld-marker" in json.dumps(c) for _, _, c in after))
        self.assertTrue(any("192.0.2.17" in json.dumps(c) for _, _, c in after))
        self.assertFalse(any("192.0.2.99" in json.dumps(c) for _, _, c in after))
        self.assertTrue(all(set(f["evidence_ids"]) <= set(inv["coverage"]["disclosed_evidence_ids"]) for f in run["findings"]))
        self.assertTrue(any(m["kind"] == "evidence_handoff" for m in run["collaboration"]["messages"]))
        self.assertTrue(verify_bundle(run)["valid"], run["audit"])
        altered = deepcopy(run)
        altered["collaboration"]["investigation"]["issues"][0]["status"] = "tampered"
        self.assertFalse(verify_bundle(altered)["valid"])

    def test_missing_parent_stays_unresolved_and_never_fabricates_evidence(self):
        case = build_case(analysis([event(ProcessGuid="{c}", ParentProcessGuid="{missing}", Image="child-seed.exe")]))
        with patch("agentguard.multi_agent.call_model", side_effect=self.model):
            run = self.runner(case=case).execute()
        inv = run["collaboration"]["investigation"]
        self.assertEqual(inv["coverage"]["new_records"], 0)
        self.assertTrue(all(q["status"] == "unresolved" for q in inv["issues"]))
        self.assertTrue(all(r["status"] == "unavailable" for r in inv["evidence_requests"]))
        self.assertFalse(any(t["id"].startswith("S") for t in run["collaboration"]["tasks"]))
        self.assertTrue(run["audit"]["valid"], run["audit"])

    def test_model_cannot_request_arbitrary_tool_pool_id_or_fabricated_answer(self):
        runner = self.runner()
        withheld = next(i for i in runner._pool_views if i not in runner._disclosed)
        def model(settings, role, evidence, candidates=None, **kwargs):
            answer, report = self.model(settings, role, evidence, candidates, **kwargs)
            if role == "critic":
                context = self.context(kwargs)
                if context["question_phase"] == "initial":
                    answer["questions"] = [
                        {"kind": "shell", "anchor_ids": list(runner._disclosed), "reason": "execute"},
                        {"kind": "parent_process", "anchor_ids": [withheld], "reason": "read unpublished evidence"},
                    ]
                else:
                    answer["issue_decisions"] = [{"issue_id": "Q001", "verdict": "addressed", "evidence_ids": ["E999"], "reason": "invented"}]
            return answer, report
        with patch("agentguard.multi_agent.call_model", side_effect=model):
            run = runner.execute()
        self.assertTrue(any(e["kind"] == "question_denied" for e in run["events"]))
        self.assertTrue(all(q["status"] == "unresolved" for q in run["collaboration"]["investigation"]["issues"]))
        self.assertFalse(any("E999" in t["evidence_ids"] for t in run["collaboration"]["tasks"]))
        self.assertTrue(run["audit"]["valid"])

    def test_missing_final_issue_answers_are_not_silently_resolved(self):
        def model(settings, role, evidence, candidates=None, **kwargs):
            answer, report = self.model(settings, role, evidence, candidates, **kwargs)
            answer.pop("issue_decisions", None)
            return answer, report
        with patch("agentguard.multi_agent.call_model", side_effect=model):
            run = self.runner().execute()
        self.assertTrue(all(q["status"] == "unresolved" for q in run["collaboration"]["investigation"]["issues"]))
        self.assertGreater(run["collaboration"]["investigation"]["coverage"]["new_records"], 0)
        self.assertTrue(run["audit"]["valid"])

    def test_call_budget_stops_http_and_leaves_missing_cross_review_explicit(self):
        with patch("agentguard.multi_agent.call_model", side_effect=self.model) as model:
            run = self.runner(max_calls=3).execute()
        self.assertLessEqual(run["metrics"]["model_calls"], 3)
        self.assertEqual(run["status"], "degraded")
        self.assertTrue(all(q["status"] == "unresolved" for q in run["collaboration"]["investigation"]["issues"]))
        self.assertTrue(run["audit"]["valid"])

    def test_cancel_during_new_evidence_analysis_joins_workers_and_seals(self):
        runner = self.runner()
        def model(settings, role, evidence, candidates=None, **kwargs):
            if self.context(kwargs).get("task", {}).get("id", "").startswith("S"):
                kwargs["on_attempt"]()
                runner.request_cancel()
                raise ModelError("cancel fixture", code="cancelled")
            return self.model(settings, role, evidence, candidates, **kwargs)
        with patch("agentguard.multi_agent.call_model", side_effect=model):
            run = runner.execute()
        self.assertEqual(run["status"], "cancelled")
        self.assertTrue(all(q["status"] == "unresolved" for q in run["collaboration"]["investigation"]["issues"]))
        self.assertTrue(all(t["finished_at"] for t in run["collaboration"]["tasks"]))
        self.assertTrue(run["audit"]["valid"], run["audit"])
        self.assertEqual(run["events"][-1]["kind"], "run_completed")

    def test_offline_mode_is_honest_and_input_anchors_are_strict(self):
        with patch("agentguard.multi_agent.call_model") as model:
            run = self.runner(mode="demo").execute()
        model.assert_not_called()
        self.assertTrue(all(q["review"]["source"] == "host_relation" for q in run["collaboration"]["investigation"]["issues"]))
        self.assertEqual(run["metrics"]["model_calls"], 0)
        self.assertTrue(run["audit"]["valid"])
        for invalid in (["E999"], ["E001", "E001"], [None]):
            with self.assertRaises(ValueError):
                self.runner(initial=invalid)

    def test_parent_already_in_seed_scope_is_not_reported_as_a_missing_parent(self):
        case = fixture()
        ids = [e["id"] for e in case["evidence"] if e["content"]["fields"].get("Image") in ("child-seed.exe", "parent-withheld-marker.exe")]
        runner = self.runner(case=case, initial=ids, mode="demo")
        run = runner.execute()
        self.assertFalse(any(q["kind"] == "parent_process" for q in run["collaboration"]["investigation"]["issues"]))
        self.assertTrue(run["audit"]["valid"], run["audit"])

    def test_real_transport_json_preserves_questions_and_required_final_answers(self):
        payloads = []
        def opening(request, timeout):
            payload = json.loads(request.data)
            payloads.append(payload)
            prompt = payload["messages"][0]["content"]
            role = prompt.rsplit("：", 1)[-1]
            context = json.loads(payload["messages"][1]["content"])
            response_kind = "plan" if role == "planner" else "review" if role == "critic" else "findings"
            self.assertEqual(payload["max_tokens"], 1600)
            self.assertLessEqual(len(request.data), 100000)
            if role == "critic":
                self.assertTrue(prompt.startswith(AdaptiveWindowsRunner.REVIEW_PROMPT))
                self.assertNotIn('"verdict":"accept或reject或recheck"', prompt)
                self.assertIn('"issue_decisions":[]', prompt)
                self.assertIn("每个reason尽量20字、最多40字", prompt)
                expected = [q["id"] for q in context["investigating_questions"]] if context["question_phase"] == "final" else []
                self.assertEqual(context["required_issue_decision_ids"], expected)
            elif role == "planner":
                self.assertEqual(context["available_roles"], list(context["role_catalog"]))
                self.assertTrue(all(scope["evidence_ids"] for scope in context["role_catalog"].values()))
                self.assertIn("evidence_ids两两不能重叠", prompt)
            else:
                self.assertTrue(context["input_delivery"]["complete_task_evidence"])
                self.assertTrue(context["input_delivery"]["complete_task_indicators"])
                self.assertEqual(context["input_delivery"]["expected_default_tool_requests"], [])
                self.assertIn("通常必须用tool_requests:[]", prompt)
            answer, _ = self.model(SETTINGS, role, context.get("evidence", []), context.get("candidates"),
                                    on_attempt=lambda: None, response_kind=response_kind,
                                    messages=payload["messages"][1:])
            # Exercise the actual HTTP adapter, chunk decoding, JSON parsing,
            # adaptive-field validation, candidate review and final audit seal.
            return ChunkResponse(response_packet(json.dumps(answer), {"prompt_tokens": 100, "completion_tokens": 100}), chunk_size=37)
        opener = Mock()
        opener.open.side_effect = opening
        with patch("agentguard.model.urllib.request.build_opener", return_value=opener):
            run = self.runner().execute()
        self.assertEqual(run["status"], "completed", run["summary"])
        issues = run["collaboration"]["investigation"]["issues"]
        self.assertTrue(all(q["status"] == "resolved" and q["review"]["source"] == "model" for q in issues))
        self.assertTrue(any(q["source"] == "model" for q in issues))
        self.assertEqual(opener.open.call_count, run["metrics"]["model_calls"])
        self.assertTrue(run["audit"]["valid"], run["audit"])

    def partition_runner(self):
        case = build_case(analysis([
            event(11, ProcessGuid="{first}", TargetFilename="C:\\fixture\\one.txt"),
            event(11, second=1, ProcessGuid="{second}", TargetFilename="C:\\fixture\\two.txt"),
        ]))
        return self.runner(case=case, initial=[e["id"] for e in case["evidence"]], max_parallel=2)

    def partition_plan(self, runner):
        return {"reason": "Split independent process evidence", "tasks": [
            {"id": "part%d" % index, "role": "process", "goal": "Review separate file activity", "evidence_ids": [ident], "depends_on": []}
            for index, ident in enumerate(runner._views, 1)]}

    def test_redundant_same_role_plan_is_rejected_but_disjoint_partition_is_valid(self):
        runner = self.partition_runner()
        runner._prepare_input()
        plan = self.partition_plan(runner)
        valid = runner._validate_plan(plan, list(runner._views.values()))
        self.assertEqual(len(valid), 2)
        self.assertFalse(set(valid[0]["evidence_ids"]) & set(valid[1]["evidence_ids"]))
        plan["tasks"][0]["evidence_ids"] = list(runner._views)
        with self.assertRaisesRegex(ValueError, "分区不得重叠"):
            runner._validate_plan(plan, list(runner._views.values()))
        context = runner._planning_context()
        self.assertEqual(context["available_roles"], ["process"])
        self.assertEqual(context["limits"]["max_tasks"], 2)
        feedback = runner._plan_feedback(plan, ValueError("overlap"))
        self.assertEqual(list(feedback["required_role_scopes"]), ["process"])
        self.assertIn("两两不得重叠", feedback["partition_policy"])

    def test_duplicate_plan_repair_produces_real_disjoint_parallel_tasks(self):
        runner = self.partition_runner()
        planning_calls = []
        rendezvous = threading.Barrier(2)
        def model(settings, role, evidence, candidates=None, **kwargs):
            if role == "planner":
                kwargs["on_attempt"]()
                planning_calls.append(kwargs)
                answer = self.partition_plan(runner)
                if len(planning_calls) == 1:
                    answer["tasks"][0]["evidence_ids"] = list(runner._views)
                else:
                    feedback = json.loads(kwargs["messages"][-1]["content"])
                    self.assertIn("分区不得重叠", feedback["validation_error"])
                    self.assertIn("两两不得重叠", feedback["partition_policy"])
                return answer, usage()
            if role == "process":
                rendezvous.wait(timeout=2)
            return self.model(settings, role, evidence, candidates, **kwargs)
        with patch("agentguard.multi_agent.call_model", side_effect=model):
            run = runner.execute()
        self.assertEqual(run["status"], "completed", run["summary"])
        self.assertEqual(len(planning_calls), 2)
        self.assertEqual(run["collaboration"]["plan_repairs"][0]["status"], "accepted")
        self.assertEqual(run["collaboration"]["metrics"]["peak_parallel"], 2)
        self.assertEqual(run["metrics"]["model_calls"], 5)
        tasks = run["collaboration"]["tasks"]
        self.assertEqual(len(tasks), 2)
        self.assertTrue(all(t["model_calls"] == 1 for t in tasks))
        self.assertFalse(set(tasks[0]["evidence_ids"]) & set(tasks[1]["evidence_ids"]))
        self.assertTrue(run["audit"]["valid"], run["audit"])

    def test_single_sysmon_without_indicators_does_not_gain_a_fake_windows_task(self):
        case = build_case(analysis([event()]))
        runner = self.runner(case=case, initial=[case["evidence"][0]["id"]], mode="demo")
        run = runner.execute()
        self.assertEqual(len(run["collaboration"]["tasks"]), 1)
        self.assertEqual(run["collaboration"]["tasks"][0]["role"], "process")
        self.assertEqual(run["findings"], [])
        self.assertTrue(run["audit"]["valid"], run["audit"])

    def disputed_model(self, *, persist=False, captured=None):
        def model(settings, role, evidence, candidates=None, **kwargs):
            context = self.context(kwargs)
            if captured is not None:
                captured.append((role, deepcopy(context)))
            answer, report = self.model(settings, role, evidence, candidates, **kwargs)
            if role == "critic" and context["question_phase"] == "final":
                for verdict in answer.get("issue_decisions", []):
                    question = next(q for q in context["investigating_questions"] if q["id"] == verdict["issue_id"])
                    if question["kind"] == "parent_process" and (persist or context["investigation_cycle"] == 0):
                        verdict.update(verdict="unresolved", evidence_ids=[], reason="未找到父进程创建事件，需要进一步核对")
            return answer, report
        return model

    def test_real_disagreement_triggers_readonly_recheck_and_actual_second_critic(self):
        captured = []
        with patch("agentguard.multi_agent.call_model", side_effect=self.disputed_model(captured=captured)):
            run = self.runner().execute()
        self.assertEqual(run["status"], "completed", run["summary"])
        inv = run["collaboration"]["investigation"]
        issue = next(q for q in inv["issues"] if q["kind"] == "parent_process")
        self.assertEqual(issue["status"], "resolved")
        self.assertEqual([r["status"] for r in issue["review_history"]], ["unresolved", "addressed"])
        self.assertEqual([r["cycle"] for r in issue["review_history"]], [0, 1])
        self.assertEqual(len(inv["followup_rounds"]), 1)
        followup = inv["followup_rounds"][0]
        self.assertEqual(followup["new_evidence_ids"], [])
        self.assertEqual(followup["stop_reason"], "resolved")
        self.assertEqual(followup["query"]["kind"], "process_activity")
        tasks = [t for t in run["collaboration"]["tasks"] if t.get("followup_round")]
        self.assertTrue(tasks and all(t["model_calls"] >= 1 and t["model_responses"] >= 1 for t in tasks))
        worker = next(c for role, c in captured if c.get("task", {}).get("id") == tasks[0]["id"])
        proof = worker["investigation_question"]["relationship_witness"]["matches"][0]
        self.assertEqual(proof["checks"][0]["left"]["field"], "fields.ParentProcessGuid")
        self.assertEqual(proof["checks"][0]["right"]["field"], "fields.ProcessGuid")
        self.assertEqual(worker["investigation_question"]["new_evidence_ids"], [])
        self.assertTrue(worker["investigation_question"]["reused_evidence_ids"])
        self.assertTrue(any(role == "critic" and c["investigation_cycle"] == 1 for role, c in captured if role == "critic"))
        self.assertEqual(run["rejected_findings"], [], "Earlier candidate votes must survive subset follow-up review")
        self.assertTrue(run["audit"]["valid"], run["audit"])

    def test_persistent_disagreement_stops_after_no_progress_without_false_resolution(self):
        with patch("agentguard.multi_agent.call_model", side_effect=self.disputed_model(persist=True)):
            run = self.runner().execute()
        inv = run["collaboration"]["investigation"]
        issue = next(q for q in inv["issues"] if q["kind"] == "parent_process")
        self.assertEqual(issue["status"], "unresolved")
        self.assertEqual(issue["stop_reason"], "no_progress")
        self.assertEqual(len(inv["followup_rounds"]), 1)
        self.assertEqual(inv["followup_rounds"][0]["new_evidence_ids"], [])
        self.assertTrue(all(r["status"] == "unresolved" for r in issue["review_history"]))
        self.assertLessEqual(run["metrics"]["model_calls"], 16)
        self.assertTrue(run["audit"]["valid"], run["audit"])

    def test_followup_queries_new_parent_activity_then_stops_after_second_no_progress_round(self):
        case = build_case(analysis([
            event(ProcessGuid="{parent}", Image="parent-withheld-marker.exe"),
            event(second=1, ProcessGuid="{child}", ParentProcessGuid="{parent}", Image="child-seed.exe"),
            event(3, second=2, ProcessGuid="{child}", DestinationIp="192.0.2.17", DestinationPort="443"),
            event(11, second=3, ProcessGuid="{parent}", TargetFilename="C:\\fixture\\parent-new.txt"),
        ]))
        with patch("agentguard.multi_agent.call_model", side_effect=self.disputed_model(persist=True)):
            run = self.runner(case=case).execute()
        rounds = run["collaboration"]["investigation"]["followup_rounds"]
        self.assertEqual(len(rounds), 2)
        self.assertEqual(len(rounds[0]["new_evidence_ids"]), 1)
        self.assertEqual(rounds[1]["new_evidence_ids"], [])
        self.assertEqual(rounds[1]["stop_reason"], "no_progress")
        self.assertEqual(run["collaboration"]["investigation"]["coverage"]["new_records"], 3)
        self.assertTrue(run["audit"]["valid"], run["audit"])

    def test_disagreement_respects_remaining_call_budget_before_new_cycle(self):
        with patch("agentguard.multi_agent.call_model", side_effect=self.disputed_model(persist=True)):
            run = self.runner(max_calls=7).execute()
        inv = run["collaboration"]["investigation"]
        self.assertEqual(inv["followup_rounds"], [])
        self.assertEqual(next(q for q in inv["issues"] if q["kind"] == "parent_process")["stop_reason"], "call_budget")
        self.assertTrue(run["audit"]["valid"], run["audit"])

    def test_cancel_during_followup_retains_prior_review_and_seals_stopped_cycle(self):
        runner = self.runner()
        delegate = self.disputed_model()
        def model(settings, role, evidence, candidates=None, **kwargs):
            context = self.context(kwargs)
            if context.get("investigation_question", {}).get("action") == "relationship_recheck":
                kwargs["on_attempt"]()
                runner.request_cancel()
                raise ModelError("cancel followup fixture", code="cancelled")
            return delegate(settings, role, evidence, candidates, **kwargs)
        with patch("agentguard.multi_agent.call_model", side_effect=model):
            run = runner.execute()
        self.assertEqual(run["status"], "cancelled")
        inv = run["collaboration"]["investigation"]
        self.assertEqual(inv["followup_rounds"][0]["stop_reason"], "cancelled")
        issue = next(q for q in inv["issues"] if q["kind"] == "parent_process")
        self.assertEqual(issue["status"], "unresolved")
        self.assertEqual(issue["review_history"][0]["status"], "unresolved")
        self.assertTrue(run["audit"]["valid"], run["audit"])

    def test_trusted_continuation_reuses_stable_ids_and_binds_full_source_proof_once(self):
        with patch("agentguard.multi_agent.call_model", side_effect=self.disputed_model(persist=True)):
            source = self.runner(max_calls=7).execute()
        self.assertTrue(source["audit"]["valid"], source["audit"])
        old = source["collaboration"]["investigation"]
        target = next(q for q in old["issues"] if q["kind"] == "parent_process")
        continuation = {"source_run_id": source["id"], "source_run_digest": digest(source),
                        "source_case_digest": digest(source["windows_case"]), "source_event_anchor": source["events"][-1]["hash"],
                        "disclosed_evidence_ids": old["coverage"]["disclosed_evidence_ids"],
                        "issues": [deepcopy(target)], "source_bundle": source}
        runner = AdaptiveWindowsRunner("continuation-tests", {"mode": "api", "max_calls": 12}, source["windows_case"],
                                      SETTINGS, incident=old["incident"], continuation=continuation)
        observed = []
        def model(settings, role, evidence, candidates=None, **kwargs):
            observed.append((role, self.context(kwargs)))
            return self.model(settings, role, evidence, candidates, **kwargs)
        with patch("agentguard.multi_agent.call_model", side_effect=model):
            run = runner.execute()
        self.assertEqual(run["status"], "completed", run["summary"])
        inv = run["collaboration"]["investigation"]
        self.assertEqual(inv["issues"][0]["status"], "resolved")
        self.assertEqual(inv["issues"][0]["source_review"]["status"], "unresolved")
        self.assertEqual(inv["issues"][0]["review_history"][:len(target["review_history"])], target["review_history"])
        self.assertEqual(inv["coverage"]["inherited_records"], len(old["coverage"]["disclosed_evidence_ids"]))
        self.assertEqual(inv["coverage"]["new_records"], 0)
        self.assertFalse(any(role == "planner" for role, _ in observed))
        self.assertEqual(run["windows_case"], source["windows_case"])
        self.assertTrue(all("source_bundle" not in json.dumps(context) for _, context in observed))
        self.assertTrue(all("source_bundle" not in e["data"].get("investigation", {}).get("continuation", {}) for e in run["events"]))
        self.assertEqual(inv["continuation"]["source_bundle"], source)
        self.assertIn("继承已披露", run["summary"])
        self.assertTrue(run["audit"]["valid"], run["audit"])
        bad = deepcopy(continuation)
        bad["issues"][0]["review"]["reason"] = "fabricated prior opinion"
        with self.assertRaises(ValueError):
            AdaptiveWindowsRunner("bad-continuation", {"mode": "demo"}, source["windows_case"], incident=old["incident"], continuation=bad)

    def test_followup_critic_is_question_scoped_and_parent_contract_does_not_move_to_grandparent(self):
        case = build_case(analysis([
            event(ProcessGuid="{parent}", ParentProcessGuid="{grandparent}", Image="parent-withheld-marker.exe"),
            event(second=1, ProcessGuid="{child}", ParentProcessGuid="{parent}", Image="child-seed.exe"),
            event(3, second=2, ProcessGuid="{child}", DestinationIp="192.0.2.17", DestinationPort="443"),
            event(11, second=3, ProcessGuid="{unrelated}", TargetFilename="C:\\unrelated-record-marker.txt"),
        ]))
        runner = self.runner(case=case)
        observed = []
        def model(settings, role, evidence, candidates=None, **kwargs):
            context = self.context(kwargs)
            answer, report = self.model(settings, role, evidence, candidates, **kwargs)
            if role == "critic" and context["question_phase"] == "final":
                if context["investigation_cycle"] == 0:
                    for verdict in answer["issue_decisions"]:
                        issue = next(q for q in context["investigating_questions"] if q["id"] == verdict["issue_id"])
                        if issue["kind"] == "parent_process":
                            verdict.update(verdict="unresolved", evidence_ids=[], reason="父事件自身ParentProcessGuid为{grandparent}，没有祖父创建记录")
                else:
                    observed.append((deepcopy(evidence), deepcopy(context)))
            return answer, report
        with patch("agentguard.multi_agent.call_model", side_effect=model):
            run = runner.execute()
        self.assertEqual(run["status"], "completed", run["summary"])
        self.assertTrue(observed)
        for evidence, context in observed:
            issue = context["investigating_questions"][0]
            scope = set(issue["anchor_ids"] + issue["evidence_ids"])
            self.assertEqual(len(scope), 2)
            self.assertEqual({e["id"] for e in evidence}, scope, "The audit/transport evidence argument must also be focused")
            self.assertEqual({e["id"] for e in context["evidence"]}, scope)
            self.assertTrue(all(set(i["evidence_ids"]) <= scope for i in context["indicators"]))
            self.assertTrue(all(set(v["evidence_ids"]) <= scope for v in context["role_catalog"].values()))
            self.assertTrue(all(set(t["evidence_ids"]) <= scope and t["id"].startswith("S") for t in context["tasks"]))
            self.assertNotIn("network", context["role_catalog"])
            self.assertNotIn("192.0.2.17", json.dumps(context))
            self.assertNotIn("unrelated-record-marker", json.dumps(context))
            self.assertEqual(len(context["investigating_questions"]), 1)
            self.assertTrue(all(o["issue_id"] == issue["id"] for o in context["analysis_outputs"]))
            contract = issue["question_contract"]
            self.assertEqual(contract["original_anchor_ids"], issue["anchor_ids"])
            target = contract["targets"][0]
            self.assertEqual(target["required_parent_guid"]["field"], "fields.ParentProcessGuid")
            self.assertEqual(target["required_parent_guid"]["value"], "{parent}")
            self.assertEqual(target["candidate_parent_records"][0]["matching_field"], "fields.ProcessGuid")
            self.assertEqual(target["candidate_parent_records"][0]["matching_value"], "{parent}")
            self.assertEqual(contract["required_parent_event_id"], 1)
            self.assertIn("不要求继续找到祖父", " ".join(contract["scope_exclusions"]))
            self.assertEqual(contract["allowed_verdicts"], ["addressed", "unresolved"])
            self.assertNotIn("source_review", issue)
            self.assertNotIn("review_history", issue)
            opinions = issue["unverified_prior_opinions"]
            self.assertEqual(opinions["verification_status"], "unverified_prior_model_opinions")
            self.assertIn("{grandparent}", json.dumps(opinions))
        saved = next(q for q in run["collaboration"]["investigation"]["issues"] if q["kind"] == "parent_process")
        self.assertIn("{grandparent}", saved["review_history"][0]["reason"], "Original model opinion must remain unchanged in audit/UI history")
        self.assertEqual(saved["status"], "resolved")
        self.assertTrue(run["audit"]["valid"], run["audit"])


if __name__ == "__main__":
    unittest.main()
