"""Real loopback faults plus isolated scheduling tests. No remote API or key."""
import json
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from agentguard.model import ModelError
from agentguard.multi_agent import MultiAgentRunner, RunCancelled, RunDeadline
from agentguard.runtime_budget import RunBudget
from agentguard.security import verify_bundle
from agentguard.server import Application
from tests.test_model_resilience import ChunkResponse, response_packet
from tests.test_multiagent_acceptance import SETTINGS, approve, material, plan, result, usage


class Clock:
    def __init__(self):
        self.value = time.monotonic()

    def monotonic(self):
        return self.value

    def wait(self, seconds):
        self.value += seconds
        return False


class InvocationPolicyTests(unittest.TestCase):
    def runner(self, settings=None, callback=None, **request):
        return MultiAgentRunner("reliability-test", {
            "orchestration": "multi_agent_v1", "mode": "api", "policy": "full",
            "custom_data": material(), **request}, settings or SETTINGS, callback)

    def model(self, settings, role, evidence, candidates=None, **kwargs):
        kwargs["on_attempt"]()
        if kwargs.get("response_kind") == "plan":
            return plan(), usage()
        if kwargs.get("response_kind") == "review":
            return approve(candidates), usage()
        return result(), usage()

    def test_transient_error_recovers_without_losing_its_error_or_marking_fallback(self):
        calls = []
        def model(settings, role, evidence, candidates=None, **kwargs):
            calls.append(role)
            if len(calls) == 1:
                kwargs["on_attempt"]()
                raise ModelError("loopback timeout", code="timeout", retryable=True)
            return self.model(settings, role, evidence, candidates, **kwargs)
        runner = self.runner()
        with patch("agentguard.multi_agent.call_model", side_effect=model):
            run = runner.execute()
        self.assertEqual(run["status"], "completed")
        health = run["collaboration"]["model_health"]
        self.assertEqual(health["recovered_calls"], 1)
        self.assertEqual(health["unrecovered_calls"], 0)
        self.assertEqual(health["active_calls"], 0)
        self.assertEqual(health["attempt_errors"], 1)
        events = [e for e in run["events"] if e["data"].get("invocation_id") == "I0001"]
        kinds = [e["kind"] for e in events]
        for kind in ("model_error", "retry_scheduled", "retry_wait", "retry_started", "retry_recovered"):
            self.assertEqual(kinds.count(kind), 1)
        self.assertLess(kinds.index("retry_started"), kinds.index("retry_recovered"))
        self.assertNotIn("model_unavailable", kinds)
        self.assertTrue(verify_bundle(run)["valid"], run["audit"])

    def test_recovered_transport_does_not_erase_invalid_review_fallback(self):
        calls = []
        def model(settings, role, evidence, candidates=None, **kwargs):
            calls.append(role)
            if len(calls) == 1:
                kwargs["on_attempt"]()
                raise ModelError("temporary failure", code="transport_error", retryable=True)
            if role == "critic":
                kwargs["on_attempt"]()
                return {"decisions": "invalid", "rechecks": []}, usage()
            return self.model(settings, role, evidence, candidates, **kwargs)
        with patch("agentguard.multi_agent.call_model", side_effect=model):
            run = self.runner().execute()
        self.assertEqual(run["status"], "degraded")
        self.assertEqual(run["collaboration"]["model_health"]["recovered_calls"], 1)
        self.assertTrue(any(e["kind"] == "review_fallback" for e in run["events"]))
        self.assertTrue(verify_bundle(run)["valid"])

    def test_retry_after_two_seconds_waits_and_obeys_two_attempt_limit(self):
        runner, clock, calls = self.runner(), Clock(), []
        def model(settings, role, evidence, candidates=None, **kwargs):
            calls.append(clock.value)
            kwargs["on_attempt"]()
            raise ModelError("rate limit", code="http_429", retryable=True, retry_after_seconds=2)
        with patch("agentguard.multi_agent.time.monotonic", clock.monotonic), \
                patch.object(runner.cancel_event, "wait", side_effect=clock.wait), \
                patch("agentguard.multi_agent.call_model", side_effect=model):
            with self.assertRaises(ModelError):
                runner._invoke("planner", [], response_kind="plan")
        self.assertEqual(len(calls), 2)
        self.assertAlmostEqual(calls[1] - calls[0], 2)
        self.assertEqual(runner.r["metrics"]["model_retries"], 1)
        self.assertEqual(len([e for e in runner.r["events"] if e["kind"] == "retry_wait"]), 2)
        terminal = runner.r["events"][-1]
        self.assertEqual(terminal["kind"], "model_unavailable")
        self.assertEqual(terminal["data"]["retry_stop_reason"], "attempt_limit")

    def test_long_retry_after_does_not_retry_early(self):
        runner = self.runner()
        def model(*args, **kwargs):
            kwargs["on_attempt"]()
            raise ModelError("rate limit", code="http_429", retryable=True, retry_after_seconds=30)
        with patch("agentguard.multi_agent.call_model", side_effect=model) as call:
            with self.assertRaises(ModelError):
                runner._invoke("planner", [], response_kind="plan")
        self.assertEqual(call.call_count, 1)
        self.assertEqual(runner.r["events"][-1]["data"]["retry_stop_reason"], "retry_after_exceeds_limit")

    def test_second_attempt_has_only_remaining_phase_time(self):
        runner, clock, timeouts = self.runner(), Clock(), []
        def model(settings, role, evidence, candidates=None, **kwargs):
            timeouts.append(kwargs["timeout"])
            kwargs["on_attempt"]()
            clock.value += kwargs["timeout"]
            raise ModelError("timeout", code="timeout", retryable=True)
        with patch("agentguard.multi_agent.time.monotonic", clock.monotonic), \
                patch.object(runner.cancel_event, "wait", side_effect=clock.wait), \
                patch("agentguard.multi_agent.call_model", side_effect=model):
            with self.assertRaises(ModelError) as caught:
                runner._invoke("log", [])
        self.assertEqual(caught.exception.code, "phase_deadline_exceeded")
        self.assertEqual(len(timeouts), 2)
        self.assertLess(timeouts[1], timeouts[0])
        self.assertAlmostEqual(sum(timeouts) + .5,
            runner.r["execution_limits"]["phase_timeout_seconds"]["analysis"])
        self.assertEqual(runner.r["collaboration"]["model_health"]["unrecovered_calls"], 1)
        for attempt, timeout in enumerate(timeouts, 1):
            events = [e for e in runner.r['events'] if e['data'].get('attempt') == attempt]
            self.assertTrue(events)
            self.assertEqual({e['data']['call_timeout_seconds'] for e in events}, {round(timeout, 3)})
            self.assertLess(events[-1]['data']['remaining_phase_seconds'],
                            events[0]['data']['remaining_phase_seconds'])

    def test_total_deadline_propagates_without_starting_fallback_model(self):
        runner, clock = self.runner(), Clock()
        def model(*args, **kwargs):
            kwargs["on_attempt"]()
            clock.value = runner.deadline + .1
            raise ModelError("deadline", code="deadline_exceeded")
        with patch("agentguard.multi_agent.time.monotonic", clock.monotonic), \
                patch("agentguard.multi_agent.call_model", side_effect=model) as call:
            with self.assertRaises(RunDeadline):
                runner._invoke("planner", [], response_kind="plan")
        self.assertEqual(call.call_count, 1)
        self.assertEqual(runner.r["collaboration"]["model_health"]["deadline_calls"], 1)
        self.assertEqual(runner.r["events"][-1]["data"]["outcome"], "deadline")

    def test_cancellation_during_retry_wait_stops_before_second_http(self):
        runner = self.runner()
        def cancel_when_waiting(snapshot):
            if snapshot["events"][-1]["kind"] == "retry_wait":
                runner.request_cancel()
        runner.callback = cancel_when_waiting
        def model(*args, **kwargs):
            kwargs["on_attempt"]()
            raise ModelError("timeout", code="timeout", retryable=True)
        with patch("agentguard.multi_agent.call_model", side_effect=model) as call:
            with self.assertRaises(RunCancelled):
                runner._invoke("planner", [], response_kind="plan")
        self.assertEqual(call.call_count, 1)
        self.assertEqual(runner.r["collaboration"]["model_health"]["cancelled_calls"], 1)
        self.assertEqual(runner.r["collaboration"]["model_health"]["active_calls"], 0)
        self.assertFalse(any(e["kind"] == "retry_started" for e in runner.r["events"]))

    def test_exhausted_call_budget_does_not_wait_or_reserve_another_request(self):
        runner = self.runner(max_calls=3)
        runner.r["metrics"]["model_calls"] = 2
        def model(*args, **kwargs):
            kwargs["on_attempt"]()
            raise ModelError("timeout", code="timeout", retryable=True)
        with patch("agentguard.multi_agent.call_model", side_effect=model) as call:
            with self.assertRaises(ModelError):
                runner._invoke("planner", [], response_kind="plan")
        self.assertEqual(call.call_count, 1)
        self.assertEqual(runner.r["events"][-1]["data"]["retry_stop_reason"], "call_budget")
        self.assertFalse(any(e["kind"] == "retry_scheduled" for e in runner.r["events"]))

    def test_pinned_role_retry_keeps_model_and_unknown_usage_reservation(self):
        settings = {"base_url": "https://api.siliconflow.cn/v1", "model": "Qwen/Qwen3.5-35B-A3B",
            "model_pool": ["Qwen/Qwen3.5-35B-A3B", "zai-org/GLM-5.3-Flash"],
            "role_models": {"planner": "Qwen/Qwen3.5-35B-A3B"}, "routing_mode": "dispatcher",
            "api_key": "never-sent-test-secret"}
        with tempfile.TemporaryDirectory() as directory:
            app = Application(directory)
            runner = self.runner(settings)
            meter = RunBudget(app.integrations, "a" * 16, settings)
            runner.settings["_call_observer"] = meter
            calls = []
            class Opener:
                def open(self, request, timeout):
                    calls.append(json.loads(request.data)["model"])
                    if len(calls) == 1:
                        raise TimeoutError("local injected timeout")
                    return ChunkResponse(response_packet('{"tasks":[]}',
                        {"prompt_tokens": 50, "completion_tokens": 20}))
            with patch("agentguard.model.urllib.request.build_opener", return_value=Opener()):
                self.assertEqual(runner._invoke("planner", [], response_kind="plan"), {"tasks": []})
            summary = meter.close()
            self.assertEqual(calls, [settings["model"], settings["model"]])
            self.assertEqual(summary["model_calls"], 2)
            self.assertGreater(summary["reserved_unknown_cny"], 0)
            self.assertFalse(summary["usage_complete"])
            self.assertEqual(app.integrations.ledger["jobs"]["a" * 16]["state"], "unknown_usage")
            self.assertEqual(runner.r["collaboration"]["model_health"]["recovered_calls"], 1)
            self.assertNotIn(settings["api_key"], json.dumps(runner.r))

    def test_fee_budget_rejection_before_http_is_not_retried_or_counted_as_attempt(self):
        settings = {"base_url": "https://api.siliconflow.cn/v1", "model": "Qwen/Qwen3.5-35B-A3B",
                    "api_key": "never-sent-test-secret"}
        with tempfile.TemporaryDirectory() as directory:
            app = Application(directory)
            runner = self.runner(settings)
            meter = RunBudget(app.integrations, "b" * 16, settings, limit=.001)
            runner.settings["_call_observer"] = meter
            with patch("agentguard.model.urllib.request.build_opener") as opener:
                with self.assertRaises(ModelError) as caught:
                    runner._invoke("planner", [], response_kind="plan")
            self.assertEqual(caught.exception.code, "budget_exceeded")
            opener.return_value.open.assert_not_called()
            self.assertEqual(runner.r["metrics"]["model_calls"], 0)
            self.assertEqual(runner.r["collaboration"]["model_health"]["attempt_errors"], 0)
            self.assertEqual(runner.r["events"][-1]["kind"], "model_unavailable")
            self.assertFalse(runner.r["events"][-1]["data"]["http_attempted"])
            self.assertEqual(meter.close()["reserved_unknown_cny"], 0)

    def test_parallel_invocations_keep_separate_recovery_identity(self):
        runner = self.runner()
        barrier = threading.Barrier(2)
        counts = {}
        lock = threading.Lock()
        def model(settings, role, evidence, candidates=None, **kwargs):
            kwargs["on_attempt"]()
            with lock:
                counts[role] = counts.get(role, 0) + 1
                number = counts[role]
            if number == 1:
                barrier.wait(2)
            if role == "log" and number == 1:
                raise ModelError("timeout", code="timeout", retryable=True)
            return result(), usage()
        from concurrent.futures import ThreadPoolExecutor
        with patch("agentguard.multi_agent.call_model", side_effect=model), ThreadPoolExecutor(2) as pool:
            futures = [pool.submit(runner._invoke, role, []) for role in ("log", "config")]
            for future in futures:
                future.result(3)
        recovered = [e for e in runner.r["events"] if e["kind"] == "retry_recovered"]
        self.assertEqual(len(recovered), 1)
        self.assertEqual(recovered[0]["actor"], "log")
        self.assertEqual({e["actor"] for e in runner.r["events"]
            if e["data"].get("invocation_id") == recovered[0]["data"]["invocation_id"]} - {"supervisor"}, {"log"})
        self.assertEqual(runner.r["collaboration"]["model_health"]["logical_calls"], 2)


class LocalFaultInjectionTests(unittest.TestCase):
    def test_real_http_cancel_during_blocked_headers_finishes_inside_socket_budget(self):
        release, started, calls = threading.Event(), threading.Event(), []
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                calls.append(time.monotonic())
                started.set()
                release.wait(1)
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        thread.start()
        runner = MultiAgentRunner("loopback-cancel", {"mode": "api", "orchestration": "multi_agent_v1"},
            {"base_url": f"http://127.0.0.1:{server.server_port}/v1", "model": "local-fixture"})
        runner.MODEL_TIMEOUT = .15
        def cancel():
            if started.wait(1):
                runner.request_cancel()
        canceller = threading.Thread(target=cancel, daemon=True)
        canceller.start()
        start = time.monotonic()
        try:
            with self.assertRaises(RunCancelled):
                runner._invoke("planner", [], response_kind="plan")
            self.assertLess(time.monotonic() - start, .8)
            self.assertEqual(len(calls), 1)
            self.assertEqual(runner.r["collaboration"]["model_health"]["cancelled_calls"], 1)
            self.assertEqual(runner.r["collaboration"]["model_health"]["active_calls"], 0)
            self.assertEqual(runner.r["events"][-1]["data"]["outcome"], "cancelled")
        finally:
            release.set()
            server.shutdown()
            server.server_close()
            thread.join(1)
            canceller.join(1)

    def test_real_http_429_then_success_has_observable_backoff_and_recovery(self):
        calls = []
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                calls.append(time.monotonic())
                if len(calls) == 1:
                    self.send_response(429)
                    self.send_header("Retry-After", "0.2")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = response_packet('{"tasks":[]}', {"prompt_tokens": 5, "completion_tokens": 2})
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        thread.start()
        try:
            runner = MultiAgentRunner("loopback-429", {"mode": "api", "orchestration": "multi_agent_v1"},
                {"base_url": f"http://127.0.0.1:{server.server_port}/v1", "model": "local-fixture"})
            self.assertEqual(runner._invoke("planner", [], response_kind="plan"), {"tasks": []})
            self.assertEqual(len(calls), 2)
            self.assertGreaterEqual(calls[1] - calls[0], .19)
            self.assertEqual(runner.r["metrics"]["model_calls"], 2)
            self.assertEqual(runner.r["events"][-1]["kind"], "retry_recovered")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(1)

    def test_real_http_stall_closes_without_background_retry_after_phase_deadline(self):
        release, calls = threading.Event(), []
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                calls.append(time.monotonic())
                self.send_response(200)
                self.send_header("Content-Length", "100")
                self.end_headers()
                self.wfile.write(b"{")
                self.wfile.flush()
                release.wait(1)
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        thread.start()
        try:
            runner = MultiAgentRunner("loopback-stall", {"mode": "api", "orchestration": "multi_agent_v1"},
                {"base_url": f"http://127.0.0.1:{server.server_port}/v1", "model": "local-fixture"})
            runner.r["execution_limits"]["phase_timeout_seconds"]["planning"] = .1
            start = time.monotonic()
            with self.assertRaises(ModelError) as caught:
                runner._invoke("planner", [], response_kind="plan")
            self.assertEqual(caught.exception.code, "phase_deadline_exceeded")
            self.assertLess(time.monotonic() - start, .8)
            self.assertEqual(len(calls), 1)
            self.assertEqual(runner.r["collaboration"]["model_health"]["active_calls"], 0)
            self.assertFalse(any(e["kind"] == "retry_started" for e in runner.r["events"]))
        finally:
            release.set()
            server.shutdown()
            server.server_close()
            thread.join(1)


if __name__ == "__main__":
    unittest.main()
