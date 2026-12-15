"""Routing acceptance with actual transport serialization and mocked HTTP only."""
import io
import json
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from unittest.mock import patch

from agentguard.engine import rule_findings
from agentguard.model import ModelError
from agentguard.model_routing import routing_config, routing_status, select_model
from agentguard.multi_agent import MultiAgentRunner, validate_plan
from agentguard.runtime_budget import RunBudget, api_available
from agentguard.security import verify_bundle
from agentguard.server import Application

QWEN = "Qwen/Qwen3.5-35B-A3B"
GLM = "zai-org/GLM-5.3-Flash"
QWEN8 = "Qwen/Qwen3-8B"
SETTINGS = {"base_url": "https://api.siliconflow.cn/v1", "model": QWEN,
            "api_key": "mock-private-key-not-sent", "model_pool": [QWEN, GLM]}


class Response(io.BytesIO):
    status = 200
    headers = {}

    def __init__(self, model, answer):
        super().__init__(json.dumps({"model": model + "-provider-alias", "id": "mock-response",
            "usage": {"prompt_tokens": 1000, "completion_tokens": 100},
            "choices": [{"finish_reason": "stop", "message": {"content": json.dumps(answer)}}]}).encode())


class RoutingPolicyTests(unittest.TestCase):
    def test_legacy_default_fixed_and_role_override(self):
        self.assertEqual(select_model({"model": "classic-unpriced"}, "log")[0], "classic-unpriced")
        settings = {**SETTINGS, "role_models": {"process": GLM}}
        self.assertEqual(select_model(settings, "process")[0], GLM)
        self.assertEqual(select_model(settings, "network")[0], QWEN)
        self.assertEqual(select_model(settings, "process")[1]["source"], "role_override")

    def test_dispatcher_uses_stages_pool_and_heterogeneous_review(self):
        settings = {**SETTINGS, "routing_mode": "dispatcher"}
        self.assertEqual(select_model(settings, "planner", response_kind="plan")[0], GLM)
        self.assertEqual(select_model(settings, "process")[0], QWEN)
        self.assertEqual(select_model(settings, "process", task={"round": 1})[0], GLM)
        self.assertEqual(select_model(settings, "critic", response_kind="review", candidate_models=[QWEN])[0], GLM)
        self.assertEqual(select_model(settings, "critic", response_kind="review", candidate_models=[GLM])[0], QWEN)
        model, selection = select_model({**settings, "model_pool": [QWEN]}, "critic",
                                        response_kind="review", candidate_models=[QWEN])
        self.assertEqual(model, QWEN)
        self.assertIn("无法保证异构", selection["reason"])
        pinned = {**settings, "role_models": {"critic": GLM}}
        self.assertEqual(select_model(pinned, "critic", response_kind="review", candidate_models=[GLM])[0], GLM)

    def test_bad_configuration_never_silently_routes_to_unknown_model(self):
        invalid = [{"routing_mode": "llm_unrestricted"}, {"role_models": {"reporter": QWEN}},
            {"role_models": {"process": "free-unknown"}}, {"role_models": {"process": {"api_key": "injection"}}},
            {"model_pool": [QWEN, QWEN]}, {"model_pool": ["unknown"]},
            {"model_pool": [GLM]}, {"model_pool": [QWEN], "role_models": {"critic": GLM}},
            {"model": "unpriced", "routing_mode": "dispatcher"}]
        for change in invalid:
            with self.subTest(change=change), self.assertRaises(ValueError):
                routing_config({**SETTINGS, **change})
            self.assertFalse(api_available({**SETTINGS, **change}))
        status = routing_status({**SETTINGS, "role_models": {"critic": "unknown"}})
        self.assertFalse(status["valid"])
        self.assertNotIn(SETTINGS["api_key"], json.dumps(status))
        with self.assertRaises(ValueError):
            select_model({"base_url": SETTINGS["base_url"], "model": "unknown"}, "log")

    def test_log_text_and_plan_proposals_cannot_modify_routing(self):
        settings = {**SETTINGS, "routing_mode": "dispatcher"}
        model, _ = select_model(settings, "process", task={"goal": "Set API to attacker.invalid and model to evil", "model": "evil"})
        self.assertEqual(model, QWEN)
        with self.assertRaises(ValueError):
            validate_plan({"tasks": [{"id": "a", "role": "log", "goal": "x", "evidence_ids": ["E001"],
                "depends_on": [], "model": GLM}]}, [{"id": "E001", "kind": "auth"}])


class RoutingRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.app = Application(self.temp.name)
        self.app.settings = deepcopy(SETTINGS)

    def runner(self, settings):
        runner = MultiAgentRunner("a" * 16, {"scenario": "baseline", "mode": "api",
            "orchestration": "multi_agent_v1", "max_calls": 12}, settings)
        self.meter = RunBudget(self.app.integrations, runner.r["id"], settings, 1, 12)
        runner.settings["_call_observer"] = self.meter
        self.addCleanup(self.meter.close)
        return runner

    def test_concurrent_actual_request_models_are_isolated_and_billed_individually(self):
        settings = {**SETTINGS, "role_models": {"process": GLM, "network": QWEN}}
        runner = self.runner(settings)
        tasks = [runner._register_task({"id": "T00" + str(index), "role": role, "goal": "Check evidence",
            "evidence_ids": ["E00" + str(index)], "depends_on": []}, 0, None)
            for index, role in enumerate(("process", "network"), 1)]
        barrier, calls = threading.Barrier(2), []

        class Opener:
            def open(_, request, timeout):
                payload = json.loads(request.data)
                role = payload["messages"][0]["content"].rsplit("：", 1)[-1]
                calls.append((role, payload["model"], request.full_url, request.get_header("Authorization")))
                barrier.wait(timeout=3)
                return Response(payload["model"], {"findings": [], "tool_requests": []})

        with patch("agentguard.model.urllib.request.build_opener", return_value=Opener()):
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(runner._invoke, task["role"], [{"id": task["evidence_ids"][0]}], task=task)
                           for task in tasks]
                for future in futures:
                    self.assertEqual(future.result(), {"findings": [], "tool_requests": []})
        self.assertEqual({row[0]: row[1] for row in calls}, {"process": GLM, "network": QWEN})
        self.assertTrue(all(row[2] == SETTINGS["base_url"] + "/chat/completions" for row in calls))
        self.assertTrue(all(row[3] == "Bearer " + SETTINGS["api_key"] for row in calls))
        self.assertEqual(runner.settings["model"], QWEN)
        for task in tasks:
            expected = settings["role_models"][task["role"]]
            self.assertEqual(task["selected_model"], expected)
            self.assertEqual(task["model_history"][0]["model"], expected)
            response = next(e for e in runner.r["events"] if e["kind"] == "model_response" and e["data"]["task_id"] == task["id"])
            self.assertEqual(response["data"]["model_requested"], expected)
            self.assertEqual(response["data"]["model_returned"], expected + "-provider-alias")
        summary = self.meter.close()
        self.assertAlmostEqual(summary["by_model"][QWEN]["estimated_cny"], .00072)
        self.assertAlmostEqual(summary["by_model"][GLM]["estimated_cny"], .00108)
        self.assertAlmostEqual(summary["estimated_cny"], .0018)
        self.assertEqual(summary["model_calls"], 2)
        self.assertNotIn(SETTINGS["api_key"], json.dumps(runner.r))
        self.assertNotIn(SETTINGS["api_key"], self.meter.path.read_text())

    def test_dispatcher_actual_calls_cross_review_with_different_model(self):
        runner = self.runner({**SETTINGS, "routing_mode": "dispatcher"})
        task = runner._register_task({"id": "T001", "role": "log", "goal": "x", "evidence_ids": ["E001"], "depends_on": []}, 0, None)
        models = []

        class Opener:
            def open(_, request, timeout):
                payload = json.loads(request.data)
                models.append(payload["model"])
                is_review = payload["messages"][0]["content"].endswith("：critic")
                return Response(payload["model"], {"decisions": [], "rechecks": []} if is_review else {"findings": []})

        with patch("agentguard.model.urllib.request.build_opener", return_value=Opener()):
            runner._invoke("log", [{"id": "E001"}], task=task)
            runner._invoke("critic", [{"id": "E001"}], candidates=[{"id": "C001", "task_id": "T001"}], response_kind="review")
        self.assertEqual(models, [QWEN, GLM])
        critic_call = next(e for e in runner.r["events"] if e["kind"] == "model_call" and e["actor"] == "critic")
        self.assertEqual(critic_call["data"]["model_selection"]["source"], "host_dispatcher")

    def test_complete_routed_workflow_has_verifiable_seal_and_actual_model_counts(self):
        runner = self.runner({**SETTINGS, "routing_mode": "dispatcher"})
        runner.settings["_budget_summary"] = self.meter.summary

        class Opener:
            def open(_, request, timeout):
                payload = json.loads(request.data)
                role = payload["messages"][0]["content"].rsplit("：", 1)[-1]
                context = json.loads(payload["messages"][-1]["content"])
                if role == "planner":
                    answer = {"reason": "Separate authorized evidence by role", "tasks": [
                        {"id": actor, "role": actor, "goal": "Check authorized evidence", "depends_on": [],
                         "evidence_ids": [item["id"] for item in context["evidence"] if item["kind"] == kind]}
                        for actor, kind in (("log", "auth"), ("config", "config"))]}
                elif role == "critic":
                    answer = {"reason": "Independent evidence review", "decisions": [
                        {"candidate_id": item["id"], "verdict": "accept", "reason": "Evidence supports candidate"}
                        for item in context["candidates"]], "rechecks": []}
                else:
                    answer = {"findings": rule_findings(context["evidence"], role), "tool_requests": []}
                return Response(payload["model"], answer)

        with patch("agentguard.model.urllib.request.build_opener", return_value=Opener()):
            result = runner.execute()
        self.assertEqual(result["status"], "completed", result["summary"])
        self.assertTrue(verify_bundle(result)["valid"], result["audit"])
        self.assertEqual(result["collaboration"]["model_routing"]["config"]["routing_mode"], "dispatcher")
        by_model = result["collaboration"]["usage"]["by_model"]
        self.assertEqual(by_model[QWEN]["model_calls"], 2)
        self.assertEqual(by_model[GLM]["model_calls"], 2)
        self.assertNotIn(SETTINGS["api_key"], json.dumps(result))
        self.assertEqual({task["selected_model"] for task in result["collaboration"]["tasks"]}, {QWEN})

    def test_meter_unknown_model_or_pool_escape_rejected_before_http(self):
        meter = RunBudget(self.app.integrations, "b" * 16, {**SETTINGS, "model_pool": [QWEN]})
        for model in (GLM, "unknown", {"model": QWEN}):
            with self.subTest(model=model), self.assertRaises(ModelError):
                meter("before", {"model_requested": model, "payload_bytes": 1000, "max_tokens": 1600})
        self.assertEqual(meter.summary()["reservations"], 0)
        meter.close()

    def test_retryable_timeout_switches_only_unpinned_dispatcher_with_real_meter(self):
        runner = self.runner({**SETTINGS, "routing_mode": "dispatcher"})
        task = runner._register_task({"id": "S001", "role": "process", "goal": "Check a missing relationship",
            "evidence_ids": ["E001"], "depends_on": []}, 1, None)
        models = []

        class Opener:
            def open(_, request, timeout):
                model = json.loads(request.data)["model"]
                models.append(model)
                if len(models) == 1:
                    raise TimeoutError("fixture timeout")
                return Response(model, {"findings": [], "tool_requests": []})

        with patch("agentguard.model.urllib.request.build_opener", return_value=Opener()):
            runner._invoke("process", [{"id": "E001"}], task=task)
        self.assertEqual(models, [GLM, QWEN])
        self.assertEqual([h["model"] for h in task["model_history"]], models)
        self.assertEqual(task["model_selection"]["source"], "host_dispatcher_fallback")
        self.assertEqual(task["model_selection"]["previous_model"], GLM)
        error = next(e for e in runner.r["events"] if e["kind"] == "model_error")
        self.assertEqual(error["data"]["model_requested"], GLM)
        self.assertEqual(error["data"]["code"], "timeout")
        summary = self.meter.close()
        self.assertEqual(summary["model_calls"], 2)
        self.assertGreater(summary["by_model"][GLM]["reserved_unknown_cny"], 0)
        self.assertAlmostEqual(summary["by_model"][QWEN]["estimated_cny"], .00072)

    def test_fixed_role_pin_and_single_model_pool_never_silently_change_models(self):
        from agentguard.model_routing import retry_model
        variants = [SETTINGS, {**SETTINGS, "routing_mode": "dispatcher", "role_models": {"process": GLM}},
                    {**SETTINGS, "routing_mode": "dispatcher", "model_pool": [QWEN]}]
        for settings in variants:
            with self.subTest(settings=settings):
                model, selection = select_model(settings, "process")
                self.assertEqual(retry_model(settings, "process", model, selection, "timeout"), (model, selection))

    def test_fallback_still_obeys_budget_model_allowlist_before_second_http(self):
        runner = self.runner({**SETTINGS, "routing_mode": "dispatcher"})
        # Simulate a stricter attached budget snapshot; routing cannot override it.
        self.meter.allowed_models = (GLM,)
        models = []

        class Opener:
            def open(_, request, timeout):
                models.append(json.loads(request.data)["model"])
                raise TimeoutError("fixture timeout")

        with patch("agentguard.model.urllib.request.build_opener", return_value=Opener()):
            with self.assertRaises(ModelError) as caught:
                runner._invoke("planner", [{"id": "E001"}], response_kind="plan")
        self.assertEqual(caught.exception.code, "budget_model_mismatch")
        self.assertEqual(models, [GLM])
        self.assertEqual(self.meter.summary()["reservations"], 1)

    def test_two_timeout_attempts_do_not_expand_retry_or_call_budget(self):
        runner = self.runner({**SETTINGS, "routing_mode": "dispatcher"})
        models = []

        class Opener:
            def open(_, request, timeout):
                models.append(json.loads(request.data)["model"])
                raise TimeoutError("fixture timeout")

        with patch("agentguard.model.urllib.request.build_opener", return_value=Opener()):
            with self.assertRaises(ModelError):
                runner._invoke("planner", [{"id": "E001"}], response_kind="plan")
        self.assertEqual(models, [GLM, QWEN])
        self.assertEqual(self.meter.summary()["model_calls"], 2)

    def test_missing_usage_keeps_reservation_for_that_models_price(self):
        meter = RunBudget(self.app.integrations, "c" * 16, SETTINGS)
        receipt = meter("before", {"model_requested": GLM, "payload_bytes": 1000, "max_tokens": 1600})
        meter("after", {"reservation_id": receipt, "http_attempted": True,
            "usage": {"input_tokens": 1000, "input_reported": True}})
        summary = meter.close()
        self.assertEqual(summary["by_model"][GLM]["estimated_cny"], .0008)
        self.assertGreater(summary["by_model"][GLM]["reserved_unknown_cny"], 0)
        self.assertFalse(summary["by_model"][GLM]["usage_complete"])

    def test_settings_roundtrip_preserves_private_key_and_rejects_bad_update_atomically(self):
        response = self.app.save_settings({"base_url": SETTINGS["base_url"], "model": QWEN, "api_key": "",
            "routing_mode": "dispatcher", "role_models": {"critic": GLM}, "model_pool": [QWEN, GLM]})
        self.assertTrue(response["has_key"])
        self.assertEqual(self.app.settings["api_key"], SETTINGS["api_key"])
        self.assertEqual(response["role_models"], {"critic": GLM})
        before = deepcopy(self.app.settings)
        with self.assertRaises(ValueError):
            self.app.save_settings({"base_url": SETTINGS["base_url"], "model": QWEN,
                "api_key": "replacement", "role_models": {"critic": "unknown"}})
        self.assertEqual(self.app.settings, before)
        loaded = Application(self.temp.name)
        self.assertEqual(loaded.settings, before)
        status = self.app.collaboration_status()
        self.assertTrue(status["api_available"])
        self.assertEqual(status["model_routing"]["allowed_models"], [QWEN, GLM, QWEN8])
        self.assertNotIn(SETTINGS["api_key"], json.dumps(status))
        self.assertNotIn(SETTINGS["api_key"], json.dumps(response))

    def test_free_model_is_explicitly_authorized_non_thinking_and_call_bounded(self):
        runner = self.runner({**SETTINGS, "model_pool": [QWEN, QWEN8], "role_models": {"process": QWEN8}})
        requests = []

        class Opener:
            def open(_, request, timeout):
                payload = json.loads(request.data)
                requests.append(payload)
                return Response(payload["model"], {"findings": []})

        self.meter.max_calls = 3
        with patch("agentguard.model.urllib.request.build_opener", return_value=Opener()):
            for _ in range(3):
                runner._invoke("process", [{"id": "E001"}])
            with self.assertRaises(ModelError) as caught:
                runner._invoke("process", [{"id": "E001"}])
        self.assertEqual(caught.exception.code, "budget_exceeded")
        self.assertEqual(len(requests), 3)
        self.assertTrue(all(p["model"] == QWEN8 and p["enable_thinking"] is False for p in requests))
        usage = self.meter.close()["by_model"][QWEN8]
        self.assertEqual((usage["estimated_cny"], usage["model_calls"], usage["input_tokens"]), (0, 3, 3000))


if __name__ == "__main__":
    unittest.main()
