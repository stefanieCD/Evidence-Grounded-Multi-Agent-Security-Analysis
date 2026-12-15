"""Mock-only accounting regression tests. No settings files or live requests."""
import io
from copy import deepcopy
import json
import math
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.error
from unittest.mock import Mock, patch

from agentguard.engine import Runner
from agentguard.model import ModelError, call_model
from evaluation.budget import BudgetLedger, PRICES
from evaluation.analyze import analyze_records
from evaluation.score import score_case


MODEL = "Qwen/Qwen3.5-35B-A3B"
FAKE_KEY = "mock-only-key-never-a-live-credential"


def before_data():
    return {"model_requested": MODEL, "payload_bytes": 1000, "max_tokens": 1600,
            "payload": {"model": MODEL, "messages": []}}


def usage(input_tokens=1000, output_tokens=200, input_reported=True, output_reported=True):
    return {"input_tokens": input_tokens, "output_tokens": output_tokens,
            "input_reported": input_reported, "output_reported": output_reported,
            "usage_reported": input_reported and output_reported}


def packet(content='{"findings":[],"tool_requests":[]}', token_usage=None):
    result = {"id": "mock-response", "model": MODEL,
              "choices": [{"message": {"content": content}, "finish_reason": "stop"}]}
    if token_usage is not None:
        result["usage"] = token_usage
    return result


class FakeResponse:
    def __init__(self, body):
        self.body = json.dumps(body).encode("utf-8")
        self.status = 200
        self.headers = {"x-siliconcloud-trace-id": "mock-trace-id"}

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, limit):
        return self.body[:limit]


class BudgetRegressionTests(unittest.TestCase):
    def test_invalid_limits_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            for limit in (math.nan, math.inf, -math.inf, 0, -1, True, "20"):
                with self.subTest(limit=limit), self.assertRaises(ValueError):
                    BudgetLedger(folder, limit=limit)

    def test_cost_calculation_and_complete_usage_releases_reservation(self):
        with tempfile.TemporaryDirectory() as folder:
            ledger = BudgetLedger(folder, limit=20)
            reservation = ledger("before", before_data())
            self.assertGreater(ledger.totals()["reserved_unknown_cny"], 0)
            ledger("after", {"reservation_id": reservation, "usage": usage(),
                             "valid_response": True})
            expected = (1000 * PRICES[MODEL]["input"] + 200 * PRICES[MODEL]["output"]) / 1_000_000
            self.assertAlmostEqual(ledger.totals()["estimated_cny"], expected, places=8)
            self.assertEqual(ledger.totals()["reserved_unknown_cny"], 0)
            resumed = BudgetLedger(folder, limit=20)
            self.assertEqual(resumed.totals(), ledger.totals())
            with self.assertRaises(ValueError):
                BudgetLedger(folder, limit=21)

    def test_unknown_and_partial_usage_retain_full_conservative_reservation(self):
        for partial in (usage(0, 0, False, False), usage(1000, 0, True, False)):
            with self.subTest(partial=partial), tempfile.TemporaryDirectory() as folder:
                ledger = BudgetLedger(folder)
                reservation = ledger("before", before_data())
                reserved = ledger.totals()["reserved_unknown_cny"]
                ledger("after", {"reservation_id": reservation, "usage": partial,
                                 "valid_response": False})
                self.assertEqual(ledger.totals()["reserved_unknown_cny"], reserved)
                self.assertLess(ledger.totals()["remaining_cny"], 20)

    def test_budget_denial_and_unknown_model_never_reserve_a_call(self):
        with tempfile.TemporaryDirectory() as folder:
            ledger = BudgetLedger(folder, limit=0.001)
            with self.assertRaises(ModelError):
                ledger("before", before_data())
            bad = before_data()
            bad["model_requested"] = "unpriced-model"
            with self.assertRaises(ModelError):
                ledger("before", bad)
            self.assertEqual(ledger.data["calls"], [])

    def test_concurrent_reservations_cannot_exceed_shared_ledger_limit(self):
        with tempfile.TemporaryDirectory() as folder:
            ledger = BudgetLedger(folder, limit=0.02)
            failures = []
            def reserve():
                try:
                    ledger("before", before_data())
                except ModelError:
                    failures.append(True)
            threads = [threading.Thread(target=reserve) for _ in range(12)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual(len(ledger.data["calls"]), 1)
            self.assertEqual(len(failures), 11)
            self.assertGreaterEqual(ledger.totals()["remaining_cny"], 0)


class ModelAccountingTests(unittest.TestCase):
    def settings(self, ledger=None):
        return {"base_url": "https://api.siliconflow.cn/v1", "model": MODEL,
                "api_key": FAKE_KEY, **({"_call_observer": ledger} if ledger else {})}

    def test_success_transcript_excludes_credentials_and_headers(self):
        with tempfile.TemporaryDirectory() as folder:
            ledger = BudgetLedger(folder)
            opener = Mock()
            opener.open.return_value = FakeResponse(packet(token_usage={"prompt_tokens": 1000, "completion_tokens": 200}))
            with patch("agentguard.model.urllib.request.build_opener", return_value=opener):
                _, measured = call_model(self.settings(ledger), "log", [])
            self.assertTrue(measured["usage_reported"])
            request = opener.open.call_args.args[0]
            self.assertEqual(request.get_header("Authorization"), "Bearer " + FAKE_KEY)
            files = "\n".join(path.read_text() for path in Path(folder).rglob("*.json"))
            self.assertNotIn(FAKE_KEY, files)
            self.assertNotIn('"Authorization"', files)
            self.assertNotIn('"api_key"', files)
            transcript = json.loads(next((Path(folder) / "calls").glob("*.json")).read_text())
            self.assertFalse(transcript["request"]["enable_thinking"])
            self.assertEqual(transcript["response"]["trace_id"], "mock-trace-id")
            self.assertTrue(transcript["response"]["valid_response"])

    def test_invalid_assistant_json_preserves_billable_usage_and_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            ledger = BudgetLedger(folder)
            opener = Mock()
            opener.open.return_value = FakeResponse(packet("not-json", {"prompt_tokens": 1000, "completion_tokens": 200}))
            with patch("agentguard.model.urllib.request.build_opener", return_value=opener):
                with self.assertRaises(ModelError) as caught:
                    call_model(self.settings(ledger), "log", [])
            self.assertEqual(caught.exception.usage["input_tokens"], 1000)
            self.assertEqual(caught.exception.usage["output_tokens"], 200)
            self.assertGreater(ledger.totals()["estimated_cny"], 0)
            self.assertEqual(ledger.totals()["reserved_unknown_cny"], 0)
            self.assertFalse(ledger.data["calls"][0]["valid_response"])

    def test_partial_usage_is_not_mislabelled_complete(self):
        opener = Mock()
        opener.open.return_value = FakeResponse(packet(token_usage={"prompt_tokens": 50}))
        with patch("agentguard.model.urllib.request.build_opener", return_value=opener):
            _, measured = call_model(self.settings(), "critic", [])
        self.assertTrue(measured["input_reported"])
        self.assertFalse(measured["output_reported"])
        self.assertFalse(measured["usage_reported"])

    def test_http_error_omits_provider_body_and_keeps_unknown_reservation(self):
        with tempfile.TemporaryDirectory() as folder:
            ledger = BudgetLedger(folder)
            opener = Mock()
            opener.open.side_effect = urllib.error.HTTPError(
                "https://example.invalid", 503, "unavailable", {},
                io.BytesIO(("provider-private-debug " + FAKE_KEY).encode()))
            with patch("agentguard.model.urllib.request.build_opener", return_value=opener):
                with self.assertRaises(ModelError) as caught:
                    call_model(self.settings(ledger), "log", [])
            self.assertNotIn(FAKE_KEY, str(caught.exception))
            files = "\n".join(path.read_text() for path in Path(folder).rglob("*.json"))
            self.assertNotIn(FAKE_KEY, files)
            self.assertNotIn("provider-private-debug", files)
            self.assertGreater(ledger.totals()["reserved_unknown_cny"], 0)

    def test_preflight_budget_denial_performs_no_http_request(self):
        with tempfile.TemporaryDirectory() as folder:
            ledger = BudgetLedger(folder, limit=0.000001)
            opener = Mock()
            with patch("agentguard.model.urllib.request.build_opener", return_value=opener):
                with self.assertRaises(ModelError):
                    call_model(self.settings(ledger), "log", [])
            opener.open.assert_not_called()

    def test_runner_counts_failed_usage_once_and_does_not_claim_pure_api_success(self):
        case = json.loads((Path(__file__).resolve().parents[1] / "evaluation/heldout.json").read_text())["cases"][1]
        fail = ModelError("mock malformed output", usage(11, 3))
        successful = ({"findings": [], "tool_requests": []}, usage(7, 2))
        outputs = iter([fail, successful, successful])
        def model(*args, **kwargs):
            kwargs["on_attempt"]()
            value = next(outputs)
            if isinstance(value, Exception):
                raise value
            return value
        with patch("agentguard.engine.call_model", side_effect=model):
            run = Runner("a" * 16, {"mode": "api", "policy": "full", "custom_data": case["custom_data"]}, self.settings()).execute()
        metrics = run["metrics"]
        self.assertEqual(metrics["model_calls"], 3)
        self.assertEqual(metrics["model_responses"], 2)
        self.assertEqual(metrics["model_failures"], 1)
        self.assertEqual(metrics["input_tokens"], 25)
        self.assertEqual(metrics["output_tokens"], 7)
        self.assertTrue(metrics["usage_reported"])
        self.assertEqual(run["status"], "degraded")
        score = score_case(case, run)
        self.assertFalse(score["strict_api_completion"])
        self.assertEqual(score["fallback_events"], 1)
        self.assertTrue(run["audit"]["valid"])


class PostprocessingRegressionTests(unittest.TestCase):
    def setUp(self):
        self.dataset = json.loads((Path(__file__).resolve().parents[1] / "evaluation/heldout.json").read_text())
        self.cases = {case["id"]: case for case in self.dataset["cases"] + self.dataset["external_cases"]}

    def record(self, case_id, repeat=1, fallback=False):
        case = self.cases[case_id]
        settings = {"base_url": "https://example.invalid/v1", "model": MODEL, "api_key": FAKE_KEY}
        empty = ({"findings": [], "tool_requests": []}, usage(7, 2))
        responses = [ModelError("HTTP 503", usage(0, 0, False, False)), empty, empty] if fallback else [empty] * 3
        outputs = iter(responses)
        def model(*args, **kwargs):
            kwargs["on_attempt"]()
            value = next(outputs)
            if isinstance(value, Exception):
                raise value
            return value
        with patch("agentguard.engine.call_model", side_effect=model):
            run = Runner("b" * 16, {"mode": "api", "policy": "full", "custom_data": case["custom_data"]}, settings).execute()
        return {"case_id": case_id, "model": MODEL, "policy": "full", "repeat": repeat, "run": run}

    def test_repeat2_is_paired_without_inflating_primary_or_external_sample_size(self):
        first = self.record("H05")
        repeat = deepcopy(first)
        repeat["repeat"] = 2
        report = analyze_records(self.dataset, [first, repeat, self.record("X03")])
        self.assertEqual(report["base_repeat1"]["all"][0]["runs"], 2)
        self.assertEqual(report["base_repeat1"]["synthetic"][0]["runs"], 1)
        self.assertEqual(report["base_repeat1"]["external"][0]["runs"], 1)
        pair = report["repeat2_stability"]["paired_groups"][0]
        self.assertEqual(pair["pairs"], 1)
        self.assertEqual(pair["prediction_agreement_rate"], 1)
        # v0.3 host coverage now restores H05 despite the mocked empty model.
        self.assertEqual(pair["both_exact_business_rate"], 1)
        self.assertEqual(report["quality"]["audit_valid_records"], 3)

    def test_fallback_business_success_is_excluded_from_strict_api_subset(self):
        report = analyze_records(self.dataset, [self.record("H05", fallback=True)])
        self.assertEqual(report["base_repeat1"]["all"][0]["business_tp"], 1)
        self.assertEqual(report["strict_api_completion"]["all"][0]["runs"], 0)
        self.assertEqual(report["fallback_end_to_end"]["all"][0]["business_tp"], 1)
        self.assertEqual(report["quality"]["api_error_types"], {"http_503": 1})

    def test_integrity_is_recomputed_and_changed_inputs_are_not_scored_as_frozen(self):
        record = self.record("H05")
        record["run"]["evidence"][0]["content"]["user"] = "changed-user"
        self.assertTrue(record["run"]["audit"]["valid"])
        report = analyze_records(self.dataset, [record])
        self.assertEqual(report["quality"]["audit_valid_records"], 0)
        self.assertEqual(report["quality"]["input_matched_records"], 0)
        self.assertEqual(report["base_repeat1"]["all"][0]["eligible_runs"], 0)
        self.assertIsNone(report["base_repeat1"]["all"][0]["recall"])


if __name__ == "__main__":
    unittest.main()
