"""Adapter resilience tests using fixtures and local HTTP only; never live keys."""
import io
import json
import math
import socket
import ssl
import threading
import time
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import Mock, patch

from agentguard.model import MAX_RESPONSE, READ_CHUNK, ModelError, call_model


SECRET = "fixture-only-resilience-secret"


def response_packet(content='{"findings":[],"tool_requests":[]}', usage=None):
    result = {"id": "fixture-response", "model": "fixture-model",
              "choices": [{"message": {"content": content}, "finish_reason": "stop"}]}
    if usage is not None:
        result["usage"] = usage
    return json.dumps(result).encode()


class ChunkResponse:
    status = 200

    def __init__(self, body, after_chunk=None, chunk_size=None, headers=None):
        self.body = io.BytesIO(body)
        self.after_chunk = after_chunk
        self.chunk_size = chunk_size
        self.headers = headers or {}
        self.read_sizes = []
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True

    def read1(self, size):
        self.read_sizes.append(size)
        result = self.body.read(min(size, self.chunk_size or size))
        if result and self.after_chunk:
            self.after_chunk()
        return result


class Clock:
    now = 100.0

    def __call__(self):
        return self.now


class ModelResilienceTests(unittest.TestCase):
    def setUp(self):
        self.events = []

        def observer(stage, record):
            self.events.append((stage, record))
            return "fixture-reservation" if stage == "before" else None

        self.settings = {"base_url": "https://example.invalid/v1", "model": "fixture-model",
                         "api_key": SECRET, "_call_observer": observer}

    def error_call(self, opener, **kwargs):
        with patch("agentguard.model.urllib.request.build_opener", return_value=opener):
            with self.assertRaises(ModelError) as caught:
                call_model(self.settings, "log", [], **kwargs)
        return caught.exception

    def test_http_error_classification_is_one_attempt_and_no_secret_body(self):
        for status, retryable in ((429, True), (500, True), (502, True), (503, True),
                                  (504, True), (401, False), (403, False), (404, False)):
            with self.subTest(status=status):
                self.events.clear()
                opener = Mock()
                body = io.BytesIO(("provider private diagnostics " + SECRET).encode())
                opener.open.side_effect = urllib.error.HTTPError(
                    "https://example.invalid/v1", status, SECRET,
                    {"Retry-After": "2", "Authorization": SECRET, "X-Private": SECRET}, body)
                error = self.error_call(opener)
                self.assertEqual(error.code, f"http_{status}")
                self.assertEqual(error.http_status, status)
                self.assertEqual(error.retryable, retryable)
                self.assertTrue(error.http_attempted)
                self.assertEqual(error.retry_after_seconds, 2 if retryable else None)
                self.assertEqual(opener.open.call_count, 1)
                self.assertEqual([x[0] for x in self.events], ["before", "after"])
                self.assertEqual(self.events[-1][1]["error_code"], error.code)
                self.assertTrue(body.closed)
                exported = json.dumps(self.events, ensure_ascii=False) + str(error)
                for text in (SECRET, "provider private diagnostics", "Authorization", "X-Private"):
                    self.assertNotIn(text, exported)
                if status in (429, 500, 502, 503, 504):
                    self.assertNotIn("密钥", str(error))
                elif status == 401:
                    self.assertIn("认证", str(error))

    def test_timeout_and_transport_failures_are_distinguished(self):
        for exception, code, retryable in (
                (TimeoutError(SECRET), "timeout", True),
                (urllib.error.URLError(socket.timeout(SECRET)), "timeout", True),
                (urllib.error.URLError(ConnectionRefusedError(SECRET)), "transport_error", True),
                (urllib.error.URLError(ssl.SSLCertVerificationError(SECRET)), "tls_error", False)):
            with self.subTest(code=code, exception=type(exception).__name__):
                opener = Mock(); opener.open.side_effect = exception
                error = self.error_call(opener)
                self.assertEqual((error.code, error.retryable), (code, retryable))
                self.assertTrue(error.http_attempted)
                self.assertNotIn(SECRET, str(error))
                self.assertFalse(error.usage["usage_reported"])
                self.assertEqual(opener.open.call_count, 1)

    def test_cancel_before_request_has_no_http_or_reservation(self):
        opener = Mock()
        error = self.error_call(opener, cancelled=lambda: True)
        self.assertEqual(error.code, "cancelled")
        self.assertFalse(error.retryable)
        self.assertFalse(error.http_attempted)
        opener.open.assert_not_called()
        self.assertEqual(self.events, [])

    def test_expired_deadline_has_no_http_or_reservation(self):
        opener = Mock()
        error = self.error_call(opener, deadline=time.monotonic() - 1)
        self.assertEqual(error.code, "deadline_exceeded")
        self.assertFalse(error.http_attempted)
        opener.open.assert_not_called()
        self.assertEqual(self.events, [])

    def test_timeout_configuration_is_validated(self):
        for timeout in (0, -1, math.nan, math.inf, True, "25"):
            with self.subTest(timeout=timeout):
                opener = Mock()
                error = self.error_call(opener, timeout=timeout)
                self.assertEqual(error.code, "invalid_settings")
                opener.open.assert_not_called()
        self.assertEqual(self.events, [])

    def test_socket_timeout_uses_smaller_call_or_total_budget(self):
        for timeout, deadline, expected in ((25, 103, 3), (.5, 103, .5)):
            clock = Clock(); opener = Mock()
            opener.open.return_value = ChunkResponse(response_packet())
            with patch("agentguard.model.time.monotonic", clock), patch(
                    "agentguard.model.urllib.request.build_opener", return_value=opener):
                value, usage = call_model(self.settings, "critic", [], timeout=timeout, deadline=deadline)
            self.assertEqual(opener.open.call_args.kwargs["timeout"], expected)
            self.assertEqual(value["findings"], [])
            self.assertFalse(usage["usage_reported"])

    def test_deadline_checked_between_trickled_chunks(self):
        clock = Clock()

        def advance():
            clock.now += 4

        response = ChunkResponse(response_packet(), after_chunk=advance, chunk_size=1)
        opener = Mock(); opener.open.return_value = response
        with patch("agentguard.model.time.monotonic", clock):
            error = self.error_call(opener, deadline=103)
        self.assertEqual(error.code, "deadline_exceeded")
        self.assertFalse(error.retryable)
        self.assertEqual(len(response.read_sizes), 1)
        self.assertTrue(response.closed)
        self.assertTrue(self.events[-1][1]["http_attempted"])

    def test_call_timeout_checked_between_trickled_chunks(self):
        clock = Clock()

        def advance():
            clock.now += 2

        response = ChunkResponse(response_packet(), after_chunk=advance, chunk_size=1)
        opener = Mock(); opener.open.return_value = response
        with patch("agentguard.model.time.monotonic", clock):
            error = self.error_call(opener, timeout=1, deadline=190)
        self.assertEqual((error.code, error.retryable), ("timeout", True))
        self.assertEqual(len(response.read_sizes), 1)
        self.assertEqual([x[0] for x in self.events], ["before", "after"])

    def test_cancel_during_response_stops_next_chunk_and_is_not_retried(self):
        cancel = threading.Event()
        response = ChunkResponse(response_packet(), after_chunk=cancel.set, chunk_size=1)
        opener = Mock(); opener.open.return_value = response
        error = self.error_call(opener, cancelled=cancel.is_set)
        self.assertEqual((error.code, error.retryable), ("cancelled", False))
        self.assertTrue(error.http_attempted)
        self.assertEqual(len(response.read_sizes), 1)
        self.assertEqual(opener.open.call_count, 1)
        self.assertTrue(response.closed)

    def test_cancellation_during_budget_observer_is_reported_without_http(self):
        cancel = threading.Event()

        def observer(stage, record):
            self.events.append((stage, record))
            if stage == "before":
                cancel.set()
                return "fixture-reservation"

        self.settings["_call_observer"] = observer
        opener = Mock()
        error = self.error_call(opener, cancelled=cancel.is_set)
        self.assertEqual(error.code, "cancelled")
        self.assertFalse(error.http_attempted)
        opener.open.assert_not_called()
        self.assertEqual([x[0] for x in self.events], ["before", "after"])
        self.assertFalse(self.events[-1][1]["http_attempted"])

    def test_partial_usage_survives_invalid_model_content(self):
        opener = Mock()
        opener.open.return_value = ChunkResponse(response_packet("not-json", {"prompt_tokens": 37}))
        error = self.error_call(opener)
        self.assertEqual(error.code, "invalid_response")
        self.assertFalse(error.retryable)
        self.assertEqual(error.usage["input_tokens"], 37)
        self.assertTrue(error.usage["input_reported"])
        self.assertFalse(error.usage["output_reported"])
        self.assertFalse(error.usage["usage_reported"])
        self.assertEqual(self.events[-1][1]["usage"], error.usage)

    def test_response_size_budget_is_checked_incrementally(self):
        response = ChunkResponse(b"x" * (MAX_RESPONSE + 100))
        opener = Mock(); opener.open.return_value = response
        error = self.error_call(opener)
        self.assertEqual(error.code, "response_too_large")
        self.assertFalse(error.retryable)
        self.assertLessEqual(max(response.read_sizes), READ_CHUNK)
        self.assertEqual(response.body.tell(), MAX_RESPONSE + 1)
        self.assertTrue(response.closed)

    def test_headers_excluded_and_reflected_key_redacted_before_identifier_limit(self):
        response = ChunkResponse(response_packet(), headers={
            "Authorization": "Bearer " + SECRET, "Set-Cookie": SECRET,
            "x-siliconcloud-trace-id": "x" * 195 + SECRET})
        opener = Mock(); opener.open.return_value = response
        with patch("agentguard.model.urllib.request.build_opener", return_value=opener):
            call_model(self.settings, "config", [])
        export = json.dumps(self.events)
        for text in (SECRET, "Authorization", "Set-Cookie"):
            self.assertNotIn(text, export)
        self.assertNotIn(SECRET[:5], self.events[-1][1]["trace_id"])
        self.assertEqual(opener.open.call_args.args[0].get_header("Authorization"), "Bearer " + SECRET)

    def test_attempt_callback_occurs_after_reservation_and_before_http_once(self):
        order = []

        def observer(stage, record):
            order.append(stage)
            return "reservation"

        def network(*args, **kwargs):
            order.append("http")
            return ChunkResponse(response_packet())

        self.settings["_call_observer"] = observer
        opener = Mock(); opener.open.side_effect = network
        with patch("agentguard.model.urllib.request.build_opener", return_value=opener):
            call_model(self.settings, "log", [], on_attempt=lambda: order.append("attempt"))
        self.assertEqual(order, ["before", "attempt", "http", "after"])
        self.assertEqual(opener.open.call_count, 1)

    def test_attempt_callback_not_called_after_preflight_or_budget_denial(self):
        callback = Mock(); opener = Mock()
        self.error_call(opener, cancelled=lambda: True, on_attempt=callback)
        callback.assert_not_called()

        def reject(stage, record):
            raise ModelError("fixture budget exhausted")

        self.settings["_call_observer"] = reject
        error = self.error_call(opener, on_attempt=callback)
        self.assertFalse(error.http_attempted)
        callback.assert_not_called()
        opener.open.assert_not_called()

    def test_attempt_callback_exception_propagates_without_http(self):
        expected = ValueError("fixture callback failure")
        callback = Mock(side_effect=expected); opener = Mock()
        with patch("agentguard.model.urllib.request.build_opener", return_value=opener):
            with self.assertRaises(ValueError) as caught:
                call_model(self.settings, "log", [], on_attempt=callback)
        self.assertIs(caught.exception, expected)
        opener.open.assert_not_called()
        self.assertEqual([x[0] for x in self.events], ["before", "after"])
        self.assertFalse(self.events[-1][1]["http_attempted"])

    def test_invalid_retry_after_is_not_used(self):
        for value in ("NaN", "inf", "-1", "not-a-date", "x" * 129):
            with self.subTest(value=value):
                opener = Mock()
                opener.open.side_effect = urllib.error.HTTPError(
                    "https://example.invalid", 429, "rate limited", {"Retry-After": value}, io.BytesIO())
                error = self.error_call(opener)
                self.assertIsNone(error.retry_after_seconds)


class LocalReadDeadlineTests(unittest.TestCase):
    def test_real_local_http_stalled_body_obeys_remaining_read_budget(self):
        release = threading.Event()

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(200)
                self.send_header("Content-Length", "100")
                self.end_headers()
                self.wfile.write(b"{")
                self.wfile.flush()
                release.wait(1)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        thread.start()
        settings = {"base_url": f"http://127.0.0.1:{server.server_port}/v1", "model": "fixture-model"}
        start = time.monotonic()
        try:
            with self.assertRaises(ModelError) as caught:
                call_model(settings, "log", [], timeout=1, deadline=start + .1)
            self.assertEqual(caught.exception.code, "deadline_exceeded")
            self.assertTrue(caught.exception.http_attempted)
            self.assertLess(time.monotonic() - start, .8)
        finally:
            release.set()
            server.shutdown()
            server.server_close()
            thread.join(1)


if __name__ == "__main__":
    unittest.main()
