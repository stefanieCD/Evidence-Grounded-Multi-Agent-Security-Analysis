"""Independent live HTTP acceptance; real collector/scheduler, zero paid calls."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

from agentguard.server import create_server
from agentguard.security import verify_bundle
from tests.test_windows_context_runtime import source
from tests.test_windows_case import event


class LiveCaseHTTPTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {"AGENTGUARD_BASE_URL": "", "AGENTGUARD_MODEL": "", "AGENTGUARD_API_KEY": ""})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.models = patch("agentguard.multi_agent.call_model", side_effect=AssertionError("HTTP acceptance must not call a provider"))
        self.model = self.models.start()
        self.addCleanup(self.models.stop)
        self.server = create_server(self.tmp.name, 0)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        self.thread.start()
        self.base = "http://127.0.0.1:" + str(self.server.server_port)
        self.csrf = self.fetch("/api/bootstrap")[1]["csrf_token"]
        self.child = source("a", [event(second=10, ProcessGuid="{child}", ParentProcessGuid="{parent}",
                                               Image="C:\\Windows\\net.exe", CommandLine="net user review /add")])
        self.server.app.save_source_analysis(self.child)
        code, started = self.fetch("/api/runs", {"orchestration": "windows_multi_agent_v1", "analysis_id": self.child["id"],
            "mode": "demo", "adaptive": True, "context_scope": "incident", "hayabusa_mode": "skip"})
        self.assertEqual(code, 202, started)
        self.seed = self.wait_run(started["id"])
        self.assertTrue(self.seed["audit"]["valid"], self.seed["audit"])
        code, created = self.fetch("/api/sources", {"name": "HTTP test Windows source", "kind": "http", "format": "windows_event"})
        self.assertEqual(code, 201)
        self.sid, self.bearer = created["source"]["id"], created["ingest_token"]

    def tearDown(self):
        self.server.shutdown()
        deadline = time.monotonic()+8
        while self.server.app.active and time.monotonic() < deadline:
            time.sleep(.02)
        self.server.server_close()
        self.thread.join(timeout=2)
        self.model.assert_not_called()

    def fetch(self, path, body=None, *, csrf=True, bearer=None):
        headers = {"Content-Type": "application/json"}
        if body is not None and csrf:
            headers["X-CSRF-Token"] = self.csrf
        if bearer:
            headers["Authorization"] = "Bearer " + bearer
        request = urllib.request.Request(self.base+path, data=None if body is None else json.dumps(body).encode(), headers=headers)
        try:
            response = urllib.request.urlopen(request, timeout=20)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, json.load(response)

    def wait_run(self, rid):
        end = time.monotonic()+15
        while time.monotonic() < end:
            code, run = self.fetch("/api/runs/"+rid)
            if code == 200 and run.get("finished_at") and rid not in self.server.app.active_runners:
                return run
            time.sleep(.03)
        self.fail("HTTP run did not finish")

    def new_watch(self):
        code, value = self.fetch("/api/live-cases", {"run_id": self.seed["id"], "source_ids": [self.sid], "max_auto_runs": 3})
        self.assertEqual(code, 201, value)
        return value["watch"]

    def test_source_bearer_cannot_enable_paid_work_and_control_is_csrf_bound(self):
        payload = {"run_id": self.seed["id"], "source_ids": [self.sid]}
        self.assertEqual(self.fetch("/api/live-cases", payload, csrf=False, bearer=self.bearer)[0], 403)
        self.assertEqual(self.fetch("/api/live-cases", {**payload, "model": "untrusted-model"})[0], 400)
        self.assertEqual(self.fetch("/api/live-cases")[1]["watches"], [])
        watch = self.new_watch()
        again = self.fetch("/api/live-cases", payload)[1]
        self.assertTrue(again["duplicate"])
        self.assertEqual(again["watch"]["id"], watch["id"])
        path = "/api/live-cases/"+watch["id"]
        self.assertEqual(self.fetch(path+"/pause", {}, csrf=False, bearer=self.bearer)[0], 403)
        self.assertEqual(self.fetch(path+"/pause", {})[1]["watch"]["status"], "paused")
        self.assertEqual(self.fetch(path+"/resume", {})[1]["watch"]["status"], "active")
        public = json.dumps(self.fetch("/api/live-cases")[1])
        self.assertNotIn(self.bearer, public)
        self.assertNotIn("api_key", public)

    def test_concurrent_delivery_retries_create_one_analysis_and_one_incremental_run(self):
        watch = self.new_watch()
        parent = event(second=9, ProcessGuid="{parent}", Image="C:\\Windows\\cmd.exe")
        body = {"batch_id": "same-real-http-delivery", "events": [parent]}
        path = "/api/sources/"+self.sid+"/ingest"
        with ThreadPoolExecutor(max_workers=4) as pool:
            responses = list(pool.map(lambda _: self.fetch(path, body, csrf=False, bearer=self.bearer), range(4)))
        self.assertTrue(all(code == 200 for code, _ in responses), responses)
        self.assertEqual(sum(not r["duplicate"] for _, r in responses), 1)
        self.assertEqual(len({r["analysis_id"] for _, r in responses}), 1)
        second = self.fetch(path, {"batch_id": "renamed-delivery", "events": [dict(reversed(list(parent.items())))]}, csrf=False, bearer=self.bearer)[1]
        self.assertIsNone(second.get("analysis_id"))
        deadline = time.monotonic()+20
        last = None
        while time.monotonic() < deadline:
            last = next(w for w in self.fetch("/api/live-cases")[1]["watches"] if w["id"] == watch["id"])
            if last["latest_run_id"] != self.seed["id"] and last["status"] == "active":
                break
            if last["status"] == "attention":
                self.fail(json.dumps(last, ensure_ascii=False))
            time.sleep(.1)
        self.assertNotEqual(last["latest_run_id"], self.seed["id"], last)
        update = self.wait_run(last["latest_run_id"])
        self.assertTrue(verify_bundle(update)["valid"], update.get("audit"))
        self.assertEqual(update["metrics"]["model_calls"], 0)
        self.assertEqual(last["stats"]["auto_runs"], 1)
        self.assertEqual(len(self.server.app.analyses), 2)
        delta = update["collaboration"]["investigation"]["live_delta"]
        self.assertEqual(len(delta["new_evidence_ids"]), 1)
        self.assertEqual(delta["source_run_id"], self.seed["id"])
        self.assertTrue(any(q["kind"] == "parent_process" and q["status"] == "resolved"
                            for q in update["collaboration"]["investigation"]["issues"]))


if __name__ == "__main__":
    unittest.main()
