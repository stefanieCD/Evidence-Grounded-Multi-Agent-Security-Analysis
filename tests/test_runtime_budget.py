"""Multi-agent budget and dispatch acceptance; never contacts a model service."""
import copy
import json
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from agentguard.engine import rule_findings
from agentguard.model import ModelError
from agentguard.runtime_budget import RunBudget
from agentguard.security import verify_bundle
from agentguard.server import Application, private_write

SETTINGS = {"base_url": "https://api.siliconflow.cn/v1", "model": "Qwen/Qwen3.5-35B-A3B", "api_key": "mock-never-sent"}
BEFORE = {"model_requested": SETTINGS["model"], "payload_bytes": 5000, "max_tokens": 1600, "role": "log"}


class RuntimeBudgetTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.app = Application(self.temp.name)
        self.app.settings = copy.deepcopy(SETTINGS)

    def meter(self, rid="a"*16, limit=1, calls=12):
        return RunBudget(self.app.integrations, rid, SETTINGS, limit, calls)

    def test_two_concurrent_reservations_cannot_overspend_global_limit(self):
        manager = self.app.integrations
        manager.ledger.update(prior_estimated_cny=19, prior_reserved_unknown_cny=0)
        private_write(manager.budget_path, manager.ledger)
        barrier = threading.Barrier(2)
        def start(rid):
            barrier.wait(timeout=2)
            try:
                return self.meter(rid)
            except ValueError:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            runs = list(pool.map(start, ["a"*16, "b"*16]))
        self.assertEqual(sum(r is not None for r in runs), 1)
        self.assertEqual(manager.budget()["remaining_cny"], 0)
        next(r for r in runs if r).close()
        self.assertEqual(manager.budget()["remaining_cny"], 1)

    def test_known_usage_settles_and_missing_usage_retains_reservation(self):
        meter = self.meter()
        first = meter("before", BEFORE)
        meter("after", {"reservation_id": first, "http_attempted": True,
            "usage": {"input_tokens": 1000, "output_tokens": 100, "input_reported": True, "output_reported": True}})
        second = meter("before", BEFORE)
        meter("after", {"reservation_id": second, "http_attempted": True, "usage": {}})
        value = meter.close()
        self.assertAlmostEqual(value["estimated_cny"], .00072)
        self.assertGreater(value["reserved_unknown_cny"], 0)
        self.assertFalse(value["usage_complete"])
        persisted = json.loads(meter.path.read_text())
        self.assertNotIn("mock-never-sent", meter.path.read_text())
        self.assertEqual(persisted["summary"], value)
        self.assertEqual(self.app.integrations.ledger["jobs"]["a"*16]["state"], "unknown_usage")

    def test_cancel_before_http_releases_call_reservation_and_close_is_idempotent(self):
        meter = self.meter()
        ident = meter("before", BEFORE)
        meter("after", {"reservation_id": ident, "http_attempted": False})
        value = meter.close()
        self.assertEqual(value["reserved_unknown_cny"], 0)
        self.assertEqual(value["model_calls"], 0)
        self.assertEqual(meter.close(), value)
        with self.assertRaises(ModelError):
            meter("before", BEFORE)

    def test_concurrent_call_limit_and_duplicate_receipt(self):
        meter = self.meter(calls=3)
        def reserve(_):
            try:
                return meter("before", BEFORE)
            except ModelError:
                return None
        with ThreadPoolExecutor(max_workers=8) as pool:
            ids = [i for i in pool.map(reserve, range(8)) if i]
        self.assertEqual(len(ids), 3)
        meter("after", {"reservation_id": ids[0], "http_attempted": False})
        with self.assertRaises(ModelError):
            meter("after", {"reservation_id": ids[0], "http_attempted": False})
        self.assertFalse(meter.close()["usage_complete"])

    def test_invalid_budget_and_endpoint_rejected_without_reservation(self):
        for value in (True, float("nan"), float("inf"), 0, 6):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.meter(limit=value)
        with self.assertRaises(ValueError):
            RunBudget(self.app.integrations, "a"*16, {**SETTINGS, "base_url": "https://unverified.invalid/v1"})
        self.assertEqual(self.app.integrations.ledger["jobs"], {})

    def test_trusted_staged_comparison_extends_calls_without_extending_money(self):
        with self.assertRaises(ValueError):
            self.meter(limit=.5, calls=24)
        for value in (25, True):
            with self.assertRaises(ValueError):
                RunBudget(self.app.integrations, "b"*16, SETTINGS, .5, value, extended_comparison=True)
        meter = RunBudget(self.app.integrations, "c"*16, SETTINGS, .5, 24, extended_comparison=True)
        self.assertAlmostEqual(self.app.integrations.ledger["jobs"]["c"*16]["reserved_unknown_cny"], .5)
        for _ in range(24):
            ident = meter("before", BEFORE)
            meter("after", {"reservation_id": ident, "http_attempted": False})
        with self.assertRaises(ModelError):
            meter("before", BEFORE)
        closed = meter.close()
        self.assertEqual(closed["budget_cny"], .5)
        self.assertEqual(closed["model_calls"], 0)
        self.assertEqual(closed["reserved_unknown_cny"], 0)

    def test_crash_keeps_full_budget_and_missing_ledger_fails_closed(self):
        self.meter(limit=2)
        recovered = Application(self.temp.name)
        self.assertEqual(recovered.integrations.ledger["jobs"]["a"*16]["reserved_unknown_cny"], 2)
        self.app.integrations.budget_path.unlink()
        self.assertFalse(Application(self.temp.name).integrations.budget()["available"])

    def test_paid_run_history_alone_blocks_missing_ledger_reset(self):
        self.app.integrations.budget_path.unlink()
        private_write(Path(self.temp.name)/"runs"/("b"*16+".json"),
                      {"id": "b"*16, "status": "failed", "orchestration": "multi_agent_v1", "mode": "api"})
        self.assertFalse(Application(self.temp.name).integrations.budget()["available"])

    def finished(self, identifier):
        end = time.monotonic()+5
        while time.monotonic() < end:
            with self.app.lock:
                if identifier not in self.app.active_runners:
                    return self.app.get_run(identifier)
            time.sleep(.01)
        self.fail("mock runtime did not finish")

    def test_server_dispatches_offline_multiagent_and_preserves_classic(self):
        new = self.finished(self.app.start_run({"scenario": "baseline", "orchestration": "multi_agent_v1"})["id"])
        old = self.finished(self.app.start_run({"scenario": "baseline"})["id"])
        self.assertTrue(verify_bundle(new)["valid"], new["audit"])
        self.assertEqual(new["collaboration"]["plan"]["source"], "deterministic")
        self.assertNotIn("orchestration", old)
        self.assertTrue(verify_bundle(old)["valid"])
        self.assertEqual(self.app.integrations.ledger["jobs"], {})
        with self.assertRaises(ValueError):
            self.app.start_run({"max_parallel": 2})

    def test_paid_dispatch_shares_meter_and_seals_actual_usage(self):
        def fake(settings, role, evidence, candidates=None, **kwargs):
            observer = settings["_call_observer"]
            receipt = observer("before", {**BEFORE, "role": role})
            kwargs["on_attempt"]()
            usage = {"input_tokens": 100, "output_tokens": 20, "input_reported": True, "output_reported": True, "usage_reported": True}
            observer("after", {"reservation_id": receipt, "http_attempted": True, "usage": usage})
            if role == "planner":
                answer = {"reason": "测试模型", "tasks": [{"id": kind, "role": actor, "goal": "测试分派", "evidence_ids": [e["id"] for e in evidence if e["kind"] == kind], "depends_on": []} for kind, actor in (("auth", "log"), ("config", "config"))]}
            elif role == "critic":
                answer = {"reason": "测试复核", "decisions": [{"candidate_id": c["id"], "verdict": "accept", "reason": "测试"} for c in candidates], "rechecks": []}
            else:
                answer = {"findings": rule_findings(evidence, role), "tool_requests": []}
            return answer, usage
        with patch("agentguard.multi_agent.call_model", side_effect=fake):
            rid = self.app.start_run({"scenario": "baseline", "orchestration": "multi_agent_v1", "mode": "api", "budget_cny": 1})["id"]
            result = self.finished(rid)
        self.assertEqual(result["status"], "completed", result["summary"])
        self.assertEqual(result["collaboration"]["usage"]["model_calls"], 4)
        self.assertTrue(verify_bundle(result)["valid"])
        self.assertEqual(self.app.integrations.ledger["jobs"][rid]["state"], "settled")
        self.assertAlmostEqual(result["collaboration"]["usage"]["estimated_cny"], .000416)
        self.assertTrue(self.app.collaboration_status()["api_available"])


if __name__ == "__main__":
    unittest.main()
