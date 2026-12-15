"""Independent preparation-failure acceptance; local HTTP and controlled workers.

All files live in temporary directories. No actual Hayabusa process, model
service, credentials, or existing .data directory is read or modified.
"""
from copy import deepcopy
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

from agentguard.server import Application, create_server
from tests.test_windows_case import analysis, event


MOCK_SETTINGS = {"base_url": "https://api.siliconflow.cn/v1",
                 "model": "Qwen/Qwen3.5-35B-A3B", "api_key": "fixture-never-sent"}


class ControlledExternalWorker:
    def __init__(self):
        self.entered, self.cancelling = threading.Event(), threading.Event()
        self.release, self.exited = threading.Event(), threading.Event()
        self.thread = None

    def run(self, source, cancelled, callback):
        self.thread = threading.current_thread()
        self.entered.set()
        deadline = time.monotonic() + 5
        try:
            while not cancelled() and time.monotonic() < deadline:
                time.sleep(.005)
            if not cancelled():
                raise AssertionError("The owning pipeline never cancelled its child")
            self.cancelling.set()
            if not self.release.wait(5):
                raise AssertionError("The test did not release the controlled child")
            raise InterruptedError("controlled external worker cancelled")
        finally:
            self.exited.set()


class WindowsRuntimeAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.environment = patch.dict(os.environ, {}, clear=True)
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.app = Application(self.temporary.name)
        self.app.settings = deepcopy(MOCK_SETTINGS)
        self.source = analysis([event(ProcessGuid="{fixture}", Image="normal.exe"),
                                event(22, ProcessGuid="{fixture}", QueryName="example.test")])
        self.app.save_source_analysis(self.source)
        self.request = {"orchestration": "windows_multi_agent_v1", "analysis_id": self.source["id"],
                        "mode": "api", "hayabusa_mode": "run", "budget_cny": 1}
        self.worker = ControlledExternalWorker()
        self.addCleanup(self.worker.release.set)
        self.engine_status = patch("agentguard.hayabusa_adapter.status", return_value={"available": True})
        self.engine_status.start()
        self.addCleanup(self.engine_status.stop)

    def tearDown(self):
        self.worker.release.set()
        self.app.integrations.close()

    def finished(self, identifier):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            with self.app.lock:
                if identifier not in self.app.active_runners:
                    return self.app.get_run(identifier)
            time.sleep(.005)
        self.fail("Windows pipeline did not release its active slot")

    def reserved(self, identifier):
        with self.app.integrations.lock:
            return self.app.integrations.ledger["jobs"][identifier]["reserved_unknown_cny"]

    def assert_preparing_and_reserved(self, identifier):
        with self.app.lock:
            current = self.app.get_run(identifier)
            self.assertEqual(self.app.active, 1)
            self.assertIn(identifier, self.app.active_runners)
        self.assertEqual(current["status"], "preparing")
        self.assertIsNone(current["finished_at"])
        self.assertEqual(self.reserved(identifier), 1)
        self.assertTrue(self.worker.thread.is_alive())
        self.assertFalse(self.worker.exited.is_set())

    def test_checkpoint_failure_joins_child_before_any_terminal_snapshot_or_refund(self):
        failure_seen = threading.Event()
        terminal_observations = []
        update = self.app.update

        def checkpoint(snapshot, force=False):
            stages = snapshot.get("preparation", {}).get("stages", [])
            if (stages and stages[-1].get("stage") == "hayabusa_running"
                    and not failure_seen.is_set()):
                # The external child is real and active when persistence fails.
                if not self.worker.entered.wait(3):
                    raise AssertionError("Child never entered")
                failure_seen.set()
                raise OSError("fixture preparation checkpoint failed")
            if snapshot.get("finished_at"):
                terminal_observations.append({
                    "child_alive": bool(self.worker.thread and self.worker.thread.is_alive()),
                    "child_exited": self.worker.exited.is_set(),
                    "status": snapshot["status"],
                })
            return update(snapshot, force=force)

        with patch.object(self.app, "update", side_effect=checkpoint), \
             patch("agentguard.hayabusa_adapter.run", side_effect=self.worker.run), \
             patch("agentguard.multi_agent.call_model", side_effect=AssertionError("No model may run during failed preparation")) as model:
            identifier = self.app.start_run(self.request)["id"]
            try:
                self.assertTrue(failure_seen.wait(3))
                self.assertTrue(self.worker.cancelling.wait(3))
                self.assert_preparing_and_reserved(identifier)
                self.assertEqual(terminal_observations, [])
                checkpoint_file = Path(self.temporary.name) / "runs" / (identifier + ".json")
                persisted = json.loads(checkpoint_file.read_text())
                self.assertIsNone(persisted["finished_at"])
                self.assertNotIn(persisted["status"], ("failed", "cancelled", "completed"))
            finally:
                self.worker.release.set()
            result = self.finished(identifier)
            model.assert_not_called()
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["audit"]["valid"])
        self.assertTrue(terminal_observations)
        self.assertTrue(all(not row["child_alive"] and row["child_exited"] for row in terminal_observations))
        self.assertFalse(self.worker.thread.is_alive())
        self.assertEqual(self.app.active, 0)
        self.assertFalse(self.app.integrations.active)
        self.assertEqual(self.reserved(identifier), 0)
        self.assertEqual(result["metrics"]["model_calls"], 0)
        self.assertFalse(any(e["kind"] == "run_completed" for e in result["events"]))

    def local_server(self):
        server = create_server(self.temporary.name, 0)
        server.app = self.app
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        thread.start()
        def close():
            server.shutdown()
            server.server_close()
            thread.join(2)
        self.addCleanup(close)
        return server

    def request_http(self, server, path, body=None, csrf=True):
        headers = {"Content-Type": "application/json"}
        if csrf:
            headers["X-CSRF-Token"] = self.app.token
        request = urllib.request.Request("http://127.0.0.1:%d%s" % (server.server_port, path),
            data=json.dumps(body).encode() if body is not None else None, headers=headers)
        try:
            response = urllib.request.urlopen(request, timeout=4)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            return response.status, json.loads(response.read())

    def test_http_preparation_cancel_remains_transient_until_child_shutdown(self):
        server = self.local_server()
        with patch("agentguard.hayabusa_adapter.run", side_effect=self.worker.run), \
             patch("agentguard.multi_agent.call_model", side_effect=AssertionError("Cancelled preparation must never call models")) as model:
            status, started = self.request_http(server, "/api/runs", {**self.request, "deadline_seconds": 180})
            self.assertEqual(status, 202)
            identifier = started["id"]
            try:
                self.assertTrue(self.worker.entered.wait(3))
                self.assertEqual(self.request_http(server, "/api/runs/" + identifier + "/cancel", {}, csrf=False)[0], 403)
                self.assertFalse(self.app.active_runners[identifier].cancel_event.is_set())
                status, cancelled = self.request_http(server, "/api/runs/" + identifier + "/cancel", {})
                self.assertEqual(status, 202)
                self.assertEqual(cancelled["status"], "cancel_requested")
                self.assertTrue(self.worker.cancelling.wait(3))
                self.assert_preparing_and_reserved(identifier)
                status, observed = self.request_http(server, "/api/runs/" + identifier)
                self.assertEqual(status, 200)
                self.assertTrue(observed["cancel_requested"])
                self.assertIsNone(observed["finished_at"])
                self.assertEqual(observed["execution_limits"]["deadline_seconds"], 180)
            finally:
                self.worker.release.set()
            result = self.finished(identifier)
            model.assert_not_called()
        self.assertEqual(result["status"], "cancelled")
        self.assertFalse(result["audit"]["valid"])
        self.assertFalse(self.worker.thread.is_alive())
        self.assertEqual(self.reserved(identifier), 0)
        self.assertEqual(self.request_http(server, "/api/runs/" + identifier + "/cancel", {})[0], 409)

    def test_http_deadline_boundaries_fail_before_reservation_or_engine_start(self):
        server = self.local_server()
        with patch("agentguard.hayabusa_adapter.run") as engine, \
             patch("agentguard.multi_agent.call_model") as model:
            for deadline in (True, 0, 29, 181, 30.5, "120"):
                with self.subTest(deadline=deadline):
                    status, response = self.request_http(server, "/api/runs", {**self.request, "deadline_seconds": deadline})
                    self.assertEqual(status, 400, response)
                    self.assertEqual(self.app.active, 0)
                    self.assertFalse(self.app.active_runners)
                    self.assertFalse(self.app.integrations.ledger["jobs"])
            engine.assert_not_called()
            model.assert_not_called()


if __name__ == "__main__":
    unittest.main()
