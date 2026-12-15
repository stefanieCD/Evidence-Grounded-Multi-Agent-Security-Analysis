"""Batch API wiring over real loopback HTTP; mock batch runner, no model API."""
import copy
import http.client
import json
import os
from pathlib import Path
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
import urllib.error
import urllib.request
from unittest.mock import Mock, patch

from agentguard import __version__
from agentguard.engine import Runner, now
from agentguard.server import MAX_ANALYSIS_BODY, MAX_ANALYSIS_FILE, MAX_VERIFY_BODY, create_server, private_write


class AnalysisHTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        self.entered, self.release = threading.Event(), threading.Event()
        self.behavior = "completed"
        owner = self

        class FakeRunner:
            def __init__(self, analysis_id, request, callback=None, cancel_event=None):
                self.cancel_event = cancel_event or threading.Event()
                self.callback = callback or (lambda value: None)
                self.r = owner.record(analysis_id, "queued")
                self.r.update(name=request.get("name", "本地测试"), filename=request.get("filename", "auth.log"))

            def request_cancel(self):
                self.cancel_event.set()

            def execute(self):
                self.r.update(status="running", phase="parse")
                self.r["events"] = [{"kind": "analysis_manifest"}]
                self.callback(copy.deepcopy(self.r))
                owner.entered.set()
                if owner.behavior == "paused":
                    if not owner.release.wait(3):
                        raise RuntimeError("mock release missing")
                if owner.behavior == "failed":
                    raise RuntimeError("secret diagnostic must not escape")
                self.r.update(status="cancelled" if self.cancel_event.is_set() else "completed",
                              phase="done", finished_at=now())
                self.r["events"].append({"kind": "analysis_completed"})
                if owner.behavior != "terminal_without_audit":
                    self.r["audit"] = owner.verify(self.r)
                self.callback(copy.deepcopy(self.r))
                return copy.deepcopy(self.r)

        self.module = SimpleNamespace(AnalysisRunner=FakeRunner,
            validate_request=Mock(side_effect=self.validate), verify_analysis=Mock(side_effect=self.verify),
            handoff=Mock(side_effect=lambda bundle, ids: {"custom_data": {"name": "转交预览", "auth_logs": [], "config": {"password_auth": True}},
                                                       "selected_ids": ids, "limitations": ["仅转换，不启动模型"]}))
        self.batch_patch = patch("agentguard.server.analysis_module", return_value=self.module)
        self.batch_patch.start()
        self.env_patch = patch.dict(os.environ, {"AGENTGUARD_BASE_URL": "", "AGENTGUARD_MODEL": "", "AGENTGUARD_API_KEY": ""})
        self.env_patch.start()
        self.start_server()

    @staticmethod
    def record(analysis_id, status="completed"):
        terminal = status in ("completed", "cancelled")
        return {"id": analysis_id, "artifact_type": "batch_analysis", "app_version": __version__,
                "name": "本地批次测试", "filename": "auth.log", "status": status, "phase": "done" if terminal else "queued",
                "created_at": now(), "finished_at": now() if terminal else None,
                "events": [{"kind": "analysis_manifest"}, {"kind": "analysis_completed"}] if terminal else [],
                "records": [{"id": "L000001", "kind": "auth", "user": "root"}],
                "summary": {"records": 1}, "metrics": {"input_lines": 1}, "audit": None}

    @staticmethod
    def validate(payload):
        if set(payload) - {"text", "name", "filename"} or not isinstance(payload.get("text"), str):
            raise ValueError("批次参数无效")
        if len(payload["text"].encode("utf-8")) > 1024 * 1024:
            raise ValueError("原始文本超过 1 MiB")
        return dict(payload)

    @staticmethod
    def verify(bundle):
        valid = (isinstance(bundle, dict) and bundle.get("artifact_type") == "batch_analysis"
                 and bool(bundle.get("finished_at")) and bundle.get("status") in ("completed", "cancelled")
                 and bool(bundle.get("events")) and bundle["events"][-1].get("kind") == "analysis_completed")
        return {"valid": valid, "errors": [] if valid else ["mock audit incomplete"],
                "event_count": len(bundle.get("events", [])) if isinstance(bundle, dict) else 0, "note": "本地 mock 校验器"}

    def start_server(self):
        self.server = create_server(self.directory, 0)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.token = self.fetch("/api/bootstrap")[1]["csrf_token"]

    def stop_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def tearDown(self):
        self.release.set()
        deadline = time.monotonic() + 3
        while self.server.app.active_analyses and time.monotonic() < deadline:
            time.sleep(0.01)
        self.stop_server()
        self.env_patch.stop()
        self.batch_patch.stop()
        self.temp.cleanup()

    def fetch(self, path, data=None, headers=None, csrf=True):
        headers = {"Content-Type": "application/json", **(headers or {})}
        if data is not None and csrf:
            headers.setdefault("X-CSRF-Token", self.token)
        req = urllib.request.Request(self.base + path, headers=headers,
              data=json.dumps(data).encode() if data is not None else None)
        try:
            response = urllib.request.urlopen(req, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, json.loads(response.read())

    def start_analysis(self, text="one local line"):
        status, result = self.fetch("/api/analyses", {"text": text, "filename": "auth.log"})
        self.assertEqual(status, 202)
        return result["id"]

    def finished(self, analysis_id):
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            status, result = self.fetch("/api/analyses/" + analysis_id)
            if result.get("finished_at"):
                self.assertIsNotNone(result.get("audit"), "terminal HTTP snapshot must contain its audit")
            with self.server.app.lock:
                active = analysis_id in self.server.app.active_analyses
            if status == 200 and not active and result.get("finished_at"):
                return result
            time.sleep(0.005)
        self.fail("analysis did not finish")

    def test_create_export_verify_handoff_and_separate_history(self):
        analysis_id = self.start_analysis()
        result = self.finished(analysis_id)
        self.assertEqual(result["status"], "completed")
        self.assertTrue(result["audit"]["valid"])
        rows = self.fetch("/api/analyses")[1]
        self.assertEqual(rows[0]["id"], analysis_id)
        self.assertEqual(rows[0]["finished_at"], result["finished_at"])
        self.assertEqual(rows[0]["app_version"], __version__)
        self.assertNotIn("records", rows[0])
        exported = self.fetch("/api/analyses/" + analysis_id + "/export")[1]
        self.assertEqual(exported, result)
        self.assertTrue(self.fetch("/api/verify", {"bundle": exported})[1]["valid"])
        status, converted = self.fetch("/api/analyses/" + analysis_id + "/handoff", {"evidence_ids": ["L000001"]})
        self.assertEqual(status, 200)
        self.assertEqual(converted["selected_ids"], ["L000001"])
        self.assertEqual(self.module.handoff.call_args.args[1], ["L000001"])
        self.assertFalse(self.fetch("/api/runs")[1])
        self.assertEqual(self.server.app.active, 0)
        self.assertFalse(self.server.app.active_analyses)
        self.assertTrue((self.directory / "analyses" / (analysis_id + ".json")).exists())
        self.assertFalse((self.directory / "runs" / (analysis_id + ".json")).exists())

    def test_cancel_is_transient_capacity_is_separate_and_finished_is_atomic(self):
        self.behavior = "paused"
        analysis_id = self.start_analysis()
        self.assertTrue(self.entered.wait(2))
        self.assertEqual(self.fetch("/api/analyses", {"text": "second"})[0], 400)
        self.assertEqual(self.fetch("/api/analyses/" + analysis_id + "/handoff", {"evidence_ids": ["L000001"]})[0], 409)
        self.assertEqual(self.fetch("/api/analyses/" + analysis_id + "/cancel", {"extra": 1})[0], 400)
        status, cancelled = self.fetch("/api/analyses/" + analysis_id + "/cancel", {})
        self.assertEqual(status, 202)
        self.assertEqual(cancelled["status"], "cancel_requested")
        running = self.fetch("/api/analyses/" + analysis_id)[1]
        self.assertEqual(running["status"], "running")
        self.assertTrue(running["cancel_requested"])
        self.assertNotIn("cancel_requested", self.server.app.analyses[analysis_id])
        checkpoint = json.loads((self.directory / "analyses" / (analysis_id + ".json")).read_text())
        self.assertEqual(checkpoint["phase"], "parse")
        self.assertNotIn("cancel_requested", checkpoint)
        self.release.set()
        result = self.finished(analysis_id)
        self.assertEqual(result["status"], "cancelled")
        self.assertNotIn("cancel_requested", result)
        self.assertTrue(result["audit"]["valid"])
        self.assertEqual(self.fetch("/api/analyses/" + analysis_id + "/cancel", {})[0], 409)

    def test_terminal_callback_without_audit_is_completed_before_publication(self):
        self.behavior = "terminal_without_audit"
        analysis_id = self.start_analysis()
        result = self.finished(analysis_id)
        self.assertTrue(result["audit"]["valid"])
        stored = json.loads((self.directory / "analyses" / (analysis_id + ".json")).read_text())
        self.assertTrue(stored["audit"]["valid"])

    def test_background_failure_is_generic_unsealed_and_releases_capacity(self):
        self.behavior = "failed"
        analysis_id = self.start_analysis()
        result = self.finished(analysis_id)
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["audit"]["valid"])
        self.assertFalse(result["audit"]["sealed"])
        self.assertNotIn("secret diagnostic", json.dumps(result))
        self.assertEqual(result["events"], [{"kind": "analysis_manifest"}])
        self.assertFalse(self.server.app.active_analyses)
        self.assertEqual(self.fetch("/api/analyses/" + analysis_id + "/handoff", {"evidence_ids": ["L000001"]})[0], 409)

    def test_restart_recovers_incomplete_without_fabricated_events(self):
        expected = {}
        for index, state in enumerate(("queued", "running", "cancel_requested", "degraded")):
            analysis_id = f"{index + 1:016x}"
            result = self.record(analysis_id, state)
            result["events"] = [{"kind": "analysis_manifest"}]
            result["audit"] = {"valid": True, "sealed": True}
            expected[analysis_id] = copy.deepcopy(result)
            private_write(self.directory / "analyses" / (analysis_id + ".json"), result)
        self.stop_server()
        self.start_server()
        for analysis_id, old in expected.items():
            current = self.fetch("/api/analyses/" + analysis_id)[1]
            self.assertEqual(current["status"], "interrupted")
            self.assertEqual(current["events"], old["events"])
            self.assertEqual(current["summary"], old["summary"])
            self.assertFalse(current["audit"]["valid"])
            self.assertFalse(current["audit"]["sealed"])
            self.assertIn("中断", current["recovery_note"])
            self.assertIsNone(current["finished_at"])
        self.assertFalse(self.server.app.active_analyses)

    def test_restart_keeps_finished_history_and_verifies_saved_flag(self):
        analysis_id = self.start_analysis()
        original = self.finished(analysis_id)
        path = self.directory / "analyses" / (analysis_id + ".json")
        original_bytes = path.read_bytes()
        self.stop_server()
        self.start_server()
        current = self.fetch("/api/analyses/" + analysis_id)[1]
        self.assertEqual(current, original)
        self.assertEqual(path.read_bytes(), original_bytes)
        self.assertTrue(current["audit"]["valid"])

    def test_history_limit_file_size_and_id_validation(self):
        for index in range(22):
            result = self.record(f"{index + 1:016x}")
            path = self.directory / "analyses" / (result["id"] + ".json")
            private_write(path, result)
            os.utime(path, (1000 + index, 1000 + index))
        self.stop_server()
        self.start_server()
        self.assertEqual(len(self.server.app.analyses), 20)
        self.assertEqual(len(self.fetch("/api/analyses")[1]), 20)
        oversized = self.directory / "analyses" / ("f" * 16 + ".json")
        with oversized.open("wb") as stream:
            stream.truncate(MAX_ANALYSIS_FILE + 1)
        for path in ("/api/analyses/" + "f" * 16, "/api/analyses/invalid", "/api/analyses/../settings", "/api/analyses/" + "a" * 16 + "/other"):
            self.assertEqual(self.fetch(path)[0], 404)
        self.assertEqual(self.fetch("/api/analyses/" + "a" * 16 + "/cancel", {})[0], 404)

    def test_csrf_origin_host_and_handoff_fields(self):
        routes = [("/api/analyses", {"text": "log"}), ("/api/analyses/" + "a" * 16 + "/cancel", {}),
                  ("/api/analyses/" + "a" * 16 + "/handoff", {"evidence_ids": []})]
        for path, payload in routes:
            self.assertEqual(self.fetch(path, payload, csrf=False)[0], 403)
            self.assertEqual(self.fetch(path, payload, headers={"Origin": "https://untrusted.invalid"})[0], 403)
            self.assertEqual(self.fetch(path, payload, headers={"Host": "untrusted.invalid"})[0], 403)
        self.assertEqual(self.fetch("/api/analyses/" + "a" * 16 + "/handoff", {"evidence_ids": [], "mode": "api"})[0], 400)

    def test_request_size_limits_and_raw_text_limit_are_separate(self):
        # 200 KiB is above the old 128 KiB JSON limit but below batch raw limit.
        analysis_id = self.start_analysis("x" * (200 * 1024))
        self.finished(analysis_id)
        self.assertEqual(self.fetch("/api/analyses", {"text": "x" * (1024 * 1024 + 1)})[0], 400)
        status, audit = self.fetch("/api/verify", {"bundle": {"artifact_type": "batch_analysis", "padding": "x" * (2 * 1024 * 1024 + 1)}})
        self.assertEqual(status, 200)
        self.assertFalse(audit["valid"])
        for route, limit in (("/api/analyses", MAX_ANALYSIS_BODY), ("/api/verify", MAX_VERIFY_BODY), ("/api/import", 128 * 1024)):
            connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
            connection.request("POST", route, body=b"{}", headers={"Content-Length": str(limit + 1), "Content-Type": "application/json", "X-CSRF-Token": self.token})
            response = connection.getresponse()
            self.assertEqual(response.status, 400)
            response.read()
            connection.close()

    def test_old_audit_dispatch_and_components_stay_available(self):
        run = Runner("e" * 16, {"scenario": "clean"}).execute()
        self.module.verify_analysis.reset_mock()
        status, audit = self.fetch("/api/verify", {"bundle": run})
        self.assertEqual(status, 200)
        self.assertTrue(audit["valid"])
        self.module.verify_analysis.assert_not_called()
        expected = {"components": [{"id": "fixture", "license": "Apache-2.0"}], "own_contributions": [], "limitations": []}
        with patch("agentguard.components.get_components", return_value=expected):
            self.assertEqual(self.fetch("/api/components"), (200, expected))


class RealAnalysisHTTPTests(unittest.TestCase):
    """Real batch/Drain/Sigma/capability integration on three synthetic lines."""
    start_server = AnalysisHTTPTests.start_server
    stop_server = AnalysisHTTPTests.stop_server
    fetch = AnalysisHTTPTests.fetch
    finished = AnalysisHTTPTests.finished

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        self.env_patch = patch.dict(os.environ, {"AGENTGUARD_BASE_URL": "", "AGENTGUARD_MODEL": "", "AGENTGUARD_API_KEY": ""})
        self.env_patch.start()
        self.start_server()

    def tearDown(self):
        deadline = time.monotonic() + 3
        while (self.server.app.active_analyses or self.server.app.active) and time.monotonic() < deadline:
            time.sleep(0.01)
        self.stop_server()
        self.env_patch.stop()
        self.temp.cleanup()

    @staticmethod
    def payload():
        lines = [
            "2026-10-21T09:00:00+08:00 host sshd[12]: Failed password for root from 192.0.2.1 port 2222 ssh2",
            "2026-10-21T09:01:00+08:00 host sshd[13]: Failed password for root from 192.0.2.1 port 2223 ssh2",
            "2026-10-21T09:02:00+08:00 host sshd[14]: Accepted publickey for root from 192.0.2.1 port 2224 ssh2",
        ]
        return {"filename": "synthetic-http.log", "text": "\n".join(lines), "format": "syslog", "window_seconds": 300, "threshold": 2}

    def test_real_batch_handoff_demo_export_and_restart(self):
        with patch("agentguard.engine.call_model", side_effect=AssertionError("paid model must not be called")) as model:
            status, started = self.fetch("/api/analyses", self.payload())
            self.assertEqual(status, 202, started)
            result = self.finished(started["id"])
            self.assertEqual(result["status"], "completed", result)
            self.assertEqual(result["overview"]["parsed_records"], 3)
            self.assertEqual({c["rule_id"] for c in result["correlations"]}, {"ag_failed_burst", "ag_success_after_failures"})
            self.assertTrue(result["audit"]["valid"], result["audit"])
            self.assertTrue(result["templates"])
            self.assertTrue(result["provenance"]["components"])
            ids = [r["id"] for r in result["records"]]
            for finding in result["detections"] + result["correlations"]:
                self.assertEqual({s["evidence_id"] for s in finding["capabilities"]["sources"]}, set(finding["evidence_ids"]))
            exported = self.fetch("/api/analyses/" + result["id"] + "/export")[1]
            self.assertTrue(self.fetch("/api/verify", {"bundle": exported})[1]["valid"])
            tampered = copy.deepcopy(exported)
            tampered["overview"]["parsed_records"] = 99
            self.assertFalse(self.fetch("/api/verify", {"bundle": tampered})[1]["valid"])
            status, converted = self.fetch("/api/analyses/" + result["id"] + "/handoff", {"evidence_ids": ids})
            self.assertEqual(status, 200, converted)
            self.assertEqual(converted["selected_ids"], ids)
            self.assertEqual(len(converted["custom_data"]["auth_logs"]), 3)
            self.assertFalse(self.fetch("/api/runs")[1], "handoff must not start a run")
            status, started_run = self.fetch("/api/runs", {"mode": "demo", "scenario": "baseline", "custom_data": converted["custom_data"]})
            self.assertEqual(status, 202, started_run)
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                run = self.fetch("/api/runs/" + started_run["id"])[1]
                if run.get("finished_at"):
                    self.assertIsNotNone(run.get("audit"))
                    break
                time.sleep(0.01)
            self.assertEqual(run["status"], "completed")
            self.assertTrue(run["audit"]["valid"])
            self.assertIn("root_login", {f["rule"] for f in run["findings"]})
            model.assert_not_called()
        rows = self.fetch("/api/analyses")[1]
        self.assertEqual(rows[0]["request"]["filename"], self.payload()["filename"])
        self.assertEqual(rows[0]["overview"]["parsed_records"], 3)
        self.assertNotIn("text", rows[0]["request"])
        self.stop_server()
        self.start_server()
        restored = self.fetch("/api/analyses/" + result["id"] + "/export")[1]
        self.assertEqual(restored, exported)
        self.assertTrue(restored["audit"]["valid"])
        components = self.fetch("/api/components")[1]
        self.assertEqual({c["id"] for c in components["components"]}, {"drain3", "sigma", "camel", "hayabusa", "agentdojo", "langgraph"})

    def test_sealed_failed_batch_keeps_integrity_after_restart(self):
        with patch("agentguard.batch.mine_logs", side_effect=RuntimeError("internal details must stay private")):
            status, started = self.fetch("/api/analyses", self.payload())
            self.assertEqual(status, 202)
            result = self.finished(started["id"])
        self.assertEqual(result["status"], "failed")
        self.assertTrue(result["audit"]["valid"], result["audit"])
        self.assertNotIn("internal details must stay private", json.dumps(result))
        self.stop_server()
        self.start_server()
        restored = self.fetch("/api/analyses/" + result["id"])[1]
        self.assertEqual(restored["status"], "failed")
        self.assertTrue(restored["audit"]["valid"], restored["audit"])
        self.assertEqual(self.fetch("/api/analyses/" + result["id"] + "/handoff", {"evidence_ids": ["L000001"]})[0], 409)


if __name__ == "__main__":
    unittest.main()
