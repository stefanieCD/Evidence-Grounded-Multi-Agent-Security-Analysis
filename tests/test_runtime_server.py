"""Local HTTP integration tests; no real provider, credentials or paid calls."""
import copy
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from agentguard import __version__
from agentguard.engine import Runner
from agentguard.model import ModelError
from agentguard.security import verify_bundle
from agentguard.server import Application, create_server, private_write


class RuntimeHTTPTests(unittest.TestCase):
    def setUp(self):
        self.environment = patch.dict(os.environ, {
            "AGENTGUARD_BASE_URL": "", "AGENTGUARD_MODEL": "", "AGENTGUARD_API_KEY": ""})
        self.environment.start()
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        self.start_server()

    def start_server(self):
        self.server = create_server(self.directory, 0)
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": 0.01}, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.token = self.fetch("/api/bootstrap")[1]["csrf_token"]

    def stop_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def tearDown(self):
        self.stop_server()
        self.temp.cleanup()
        self.environment.stop()

    def fetch(self, path, data=None, headers=None, csrf=True):
        headers = {"Content-Type": "application/json", **(headers or {})}
        if data is not None and csrf:
            headers.setdefault("X-CSRF-Token", self.token)
        body = json.dumps(data).encode("utf-8") if data is not None else None
        request = urllib.request.Request(self.base + path, data=body, headers=headers)
        try:
            response = urllib.request.urlopen(request, timeout=3)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, json.loads(response.read())

    def finished(self, rid):
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            status, result = self.fetch("/api/runs/" + rid)
            with self.server.app.lock:
                active = rid in self.server.app.active_runners
            if status == 200 and not active and result.get("status") not in ("queued", "running"):
                return result
            time.sleep(0.01)
        self.fail("mock run did not finish")

    @staticmethod
    def import_payload():
        return {"auth_log": {"filename": "auth.log", "text":
                "Oct 21 12:34:56 host sshd[42]: Accepted publickey for root from 192.0.2.5 port 50000 ssh2\n"},
                "sshd_config": {"filename": "sshd_config", "text": "PasswordAuthentication yes\n"}}

    def test_import_preview_is_reviewable_and_does_not_start_run(self):
        status, preview = self.fetch("/api/import", self.import_payload())
        self.assertEqual(status, 200)
        self.assertTrue(preview["ready"])
        self.assertEqual(preview["custom_data"]["auth_logs"][0]["user"], "root")
        self.assertTrue(preview["custom_data"]["config"]["password_auth"])
        self.assertEqual(preview["summary"]["log_records"], 1)
        self.assertEqual(len(preview["source_files"]), 2)
        self.assertEqual(self.server.app.active, 0)
        self.assertFalse(list(self.directory.glob("runs/*.json")))

    def test_import_keeps_unsupported_material_for_review(self):
        payload = self.import_payload()
        payload["auth_log"]["text"] += "not an OpenSSH authentication result\n"
        payload["sshd_config"]["text"] += "Include /private/not-opened.conf\n"
        status, preview = self.fetch("/api/import", payload)
        self.assertEqual(status, 200)
        self.assertFalse(preview["ready"])
        self.assertGreaterEqual(len(preview["required_actions"]), 2)
        self.assertEqual(len(preview["unsupported_lines"]), 2)
        self.assertEqual(self.server.app.active, 0)
        self.assertEqual(self.fetch("/api/import", {"path": "/not-opened"})[0], 400)

    def test_import_and_cancel_require_csrf_origin_and_local_host(self):
        routes = [("/api/import", self.import_payload()), ("/api/runs/" + "a" * 16 + "/cancel", {})]
        for path, body in routes:
            with self.subTest(path=path):
                self.assertEqual(self.fetch(path, body, csrf=False)[0], 403)
                self.assertEqual(self.fetch(path, body, headers={"Origin": "https://untrusted.invalid"})[0], 403)
                self.assertEqual(self.fetch(path, body, headers={"Host": "untrusted.invalid"})[0], 403)

    def test_cancel_request_is_transient_then_runner_seals_cancelled_result(self):
        entered, release = threading.Event(), threading.Event()

        def waiting_model(settings, role, evidence, candidates=None, **kwargs):
            kwargs["on_attempt"]()
            entered.set()
            if not release.wait(3):
                raise AssertionError("test did not release mock model")
            if kwargs["cancelled"]():
                raise ModelError("测试取消", code="cancelled")
            return {"findings": []}, {}

        self.fetch("/api/settings", {"base_url": "http://127.0.0.1:9/v1", "model": "mock-only"})
        with patch("agentguard.engine.call_model", side_effect=waiting_model) as model:
            try:
                status, started = self.fetch("/api/runs", {"scenario": "baseline", "mode": "api"})
                self.assertEqual(status, 202)
                rid = started["id"]
                self.assertTrue(entered.wait(2))
                self.assertEqual(self.fetch("/api/runs/" + rid + "/cancel", {"extra": True})[0], 400)
                status, response = self.fetch("/api/runs/" + rid + "/cancel", {})
                self.assertEqual(status, 202)
                self.assertEqual(response["status"], "cancel_requested")
                self.assertTrue(response["cancel_requested"])
                active = self.fetch("/api/runs/" + rid)[1]
                self.assertEqual(active["status"], "running")
                self.assertTrue(active["cancel_requested"])
                with self.server.app.lock:
                    self.assertNotIn("cancel_requested", self.server.app.runs[rid])
                    self.assertEqual(self.server.app.active, 1)
                checkpoint = json.loads((self.directory / "runs" / (rid + ".json")).read_text())
                self.assertNotIn("cancel_requested", checkpoint)
                self.assertEqual(checkpoint["events"][0]["kind"], "input_manifest")
            finally:
                release.set()
            result = self.finished(rid)
            self.assertEqual(result["status"], "cancelled")
            self.assertNotIn("cancel_requested", result)
            self.assertTrue(verify_bundle(result)["valid"], result["audit"])
            self.assertEqual(model.call_count, 1)
        self.assertEqual(self.fetch("/api/runs/" + rid + "/cancel", {})[0], 409)
        self.assertEqual(self.server.app.active, 0)
        self.assertFalse(self.server.app.active_runners)
        persisted = json.loads((self.directory / "runs" / (rid + ".json")).read_text())
        self.assertEqual(persisted["status"], "cancelled")
        self.assertTrue(verify_bundle(persisted)["valid"])
        rows = self.fetch("/api/runs")[1]
        listed = next(r for r in rows if r["id"] == rid)
        self.assertEqual(listed["app_version"], __version__)
        self.assertEqual(listed["finished_at"], result["finished_at"])

    def test_cancel_rejects_unknown_and_invalid_ids(self):
        for rid in ("a" * 16, "A" * 16, "../settings", "a" * 15):
            self.assertEqual(self.fetch("/api/runs/" + rid + "/cancel", {})[0], 404)

    def test_startup_marks_unfinished_runs_interrupted_without_completed_event(self):
        originals = {}
        for index, state in enumerate(("queued", "running", "cancel_requested", "degraded")):
            rid = f"{index + 1:016x}"
            run = Runner(rid, {"scenario": "clean"}).r
            run["status"] = state
            # A cached validation flag is not trusted during recovery.
            run["audit"] = {"valid": True, "sealed": True}
            originals[rid] = copy.deepcopy(run["events"])
            private_write(self.directory / "runs" / (rid + ".json"), run)
        self.stop_server()
        self.start_server()
        recovered_at = {}
        for rid, events in originals.items():
            status, run = self.fetch("/api/runs/" + rid)
            self.assertEqual(status, 200)
            self.assertEqual(run["status"], "interrupted")
            self.assertEqual(run["events"], events)
            self.assertFalse(run["audit"]["valid"])
            self.assertFalse(run["audit"]["sealed"])
            self.assertIsNone(run["finished_at"])
            self.assertIn("中断", run["summary"])
            recovered_at[rid] = run["recovered_at"]
            persisted = json.loads((self.directory / "runs" / (rid + ".json")).read_text())
            self.assertEqual(persisted["status"], "interrupted")
        self.assertEqual(self.server.app.active, 0)
        self.assertFalse(self.server.app.active_runners)
        self.stop_server()
        self.start_server()
        for rid, stamp in recovered_at.items():
            run = self.fetch("/api/runs/" + rid)[1]
            self.assertEqual(run["recovered_at"], stamp)
            self.assertFalse(run["audit"]["sealed"])

    def test_startup_preserves_finished_bundle_bytes(self):
        run = Runner("c" * 16, {"scenario": "clean"}).execute()
        path = self.directory / "runs" / (run["id"] + ".json")
        private_write(path, run)
        before = path.read_bytes()
        self.stop_server()
        self.start_server()
        exported = self.fetch("/api/runs/" + run["id"] + "/export")[1]
        self.assertEqual(exported["status"], "completed")
        self.assertTrue(verify_bundle(exported)["valid"])
        self.assertEqual(path.read_bytes(), before)

    def test_unexpected_exception_is_failed_unsealed_and_releases_slot(self):
        with patch("agentguard.server.Runner.execute", side_effect=RuntimeError("private diagnostic must not leak")):
            status, started = self.fetch("/api/runs", {"scenario": "clean"})
            self.assertEqual(status, 202)
            run = self.finished(started["id"])
        self.assertEqual(run["status"], "failed")
        self.assertFalse(run["audit"]["valid"])
        self.assertFalse(run["audit"]["sealed"])
        self.assertFalse(any(e.get("kind") == "run_completed" for e in run["events"]))
        self.assertNotIn("private diagnostic", json.dumps(run))
        self.assertEqual(self.server.app.active, 0)
        self.assertFalse(self.server.app.active_runners)
        persisted = json.loads((self.directory / "runs" / (run["id"] + ".json")).read_text())
        self.assertEqual(persisted["status"], "failed")
        self.assertFalse(persisted["audit"]["sealed"])


class CheckpointTests(unittest.TestCase):
    def test_checkpoints_throttle_updates_but_keep_manifest_and_terminal(self):
        with tempfile.TemporaryDirectory() as directory:
            app = Application(directory)
            run = copy.deepcopy(Runner("d" * 16, {"scenario": "clean"}).r)
            clock = [10.0]
            with patch("agentguard.server.time.monotonic", side_effect=lambda: clock[0]), patch("agentguard.server.private_write") as write:
                app.update(run)
                self.assertEqual(write.call_count, 1)
                run["status"] = "running"
                run["events"] = [{"kind": "input_manifest"}]
                app.update(run)
                self.assertEqual(write.call_count, 2)
                run["summary"] = "new snapshot"
                app.update(run)
                self.assertEqual(write.call_count, 2)
                clock[0] += 0.21
                app.update(run)
                self.assertEqual(write.call_count, 3)
                run["status"], run["finished_at"] = "cancelled", "2026-10-21T00:00:00.000Z"
                app.update(run)
                self.assertEqual(write.call_count, 4)
                run["summary"] = "caller-mutated"
                self.assertEqual(app.runs[run["id"]]["summary"], "new snapshot")

    def test_private_write_serializes_same_path_writers(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot.json"
            values = [{"writer": i, "body": str(i) * 5000} for i in range(32)]
            with ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(lambda value: private_write(path, value), values))
            result = json.loads(path.read_text())
            self.assertIn(result, values)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertFalse(path.with_suffix(".tmp").exists())


if __name__ == "__main__":
    unittest.main()
