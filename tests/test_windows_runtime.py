"""Windows pipeline lifecycle tests with a controlled external engine, no API."""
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

from agentguard.server import Application, create_server, private_write
from agentguard.security import verify_bundle
from agentguard.windows_runtime import preview
from tests.test_windows_case import analysis, event, hay_job, reseal_job


class WindowsRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {"AGENTGUARD_BASE_URL": "", "AGENTGUARD_MODEL": "", "AGENTGUARD_API_KEY": ""})
        self.env.start()
        self.temp = tempfile.TemporaryDirectory()
        self.app = Application(self.temp.name)
        self.source = analysis([event(Image="C:\\Windows\\net.exe", CommandLine="net user review /add", ProcessGuid="{a}"),
                                event(22, ProcessGuid="{a}", QueryName="example.test")])
        self.app.save_source_analysis(self.source)
        self.request = {"orchestration": "windows_multi_agent_v1", "analysis_id": self.source["id"],
                        "hayabusa_mode": "skip", "mode": "demo"}
        self.engine = patch("agentguard.hayabusa_adapter.status", return_value={"available": True})
        self.engine.start()

    def tearDown(self):
        self.app.integrations.close()
        self.engine.stop()
        self.temp.cleanup()
        self.env.stop()

    def finished(self, rid):
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            with self.app.lock:
                if rid not in self.app.active_runners:
                    return self.app.get_run(rid)
            time.sleep(.01)
        self.fail("Windows test pipeline did not stop")

    def test_preview_read_only_and_offline_full_flow_export_reload(self):
        view = preview(self.app, self.source["id"], {})
        self.assertTrue(view["eligible"])
        self.assertEqual(view["selection"]["total_records"], 2)
        self.assertEqual(self.app.active, 0)
        self.assertFalse(list(Path(self.temp.name).glob("runs/*.json")))
        rid = self.app.start_run(self.request)["id"]
        run = self.finished(rid)
        self.assertEqual(run["status"], "completed")
        self.assertTrue(verify_bundle(run)["valid"], run["audit"])
        self.assertEqual(run["orchestration"], "windows_multi_agent_v1")
        self.assertIsNone(run["windows_case"]["source"]["hayabusa_job_id"])
        self.assertIn("hayabusa_skipped", [s["stage"] for s in run["preparation"]["stages"]])
        self.assertEqual(run["metrics"]["model_calls"], 0)
        self.assertFalse(self.app.active_runners)
        again = Application(self.temp.name).get_run(rid)
        self.assertTrue(again["audit"]["valid"])
        self.assertEqual(again["findings"], run["findings"])

    def test_run_scans_then_auto_reuses_same_valid_job(self):
        def engine(source, cancelled, callback):
            callback({"stage": "scanning", "message": "controlled scan"})
            return hay_job(source)["result"]
        with patch("agentguard.hayabusa_adapter.run", side_effect=engine) as worker:
            first = self.finished(self.app.start_run({**self.request, "hayabusa_mode": "run"})["id"])
            second = self.finished(self.app.start_run({**self.request, "hayabusa_mode": "auto"})["id"])
        for run in (first, second):
            self.assertEqual(run["status"], "completed", run["summary"])
            self.assertTrue(run["audit"]["valid"], run["audit"])
            self.assertIsNotNone(run["windows_case"]["source"]["hayabusa_job_id"])
        self.assertEqual(worker.call_count, 1)
        self.assertEqual(first["preparation"]["hayabusa_job_id"], second["preparation"]["hayabusa_job_id"])
        self.assertIn("hayabusa_reused", [s["stage"] for s in second["preparation"]["stages"]])
        self.assertEqual(len(preview(self.app, self.source["id"], {})["hayabusa"]["jobs"]), 1)

    def test_reuse_cannot_bind_a_different_source(self):
        job = hay_job(self.source)
        job["created_at"] = "2032-06-03T08:00:00Z"
        reseal_job(job)
        self.app.integrations.jobs[job["id"]] = job
        source2 = analysis([event(22, QueryName="different.test")])
        # Same batch ID with different sealed bytes is also a mismatch.
        self.app.save_source_analysis(source2)
        with self.assertRaisesRegex(ValueError, "不一致"):
            self.app.start_run({**self.request, "hayabusa_mode": "reuse", "hayabusa_job_id": job["id"]})
        self.assertEqual(self.app.active, 0)

    def test_parallel_cases_queue_engine_slot_without_duplicate_model_preparation(self):
        entered, release = threading.Event(), threading.Event()
        def engine(source, cancelled, callback):
            entered.set()
            self.assertTrue(release.wait(3))
            return hay_job(source)["result"]
        with patch("agentguard.hayabusa_adapter.run", side_effect=engine) as worker:
            first = self.app.start_run({**self.request, "hayabusa_mode": "run"})["id"]
            self.assertTrue(entered.wait(2))
            second = self.app.start_run({**self.request, "hayabusa_mode": "run"})["id"]
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline and not any(s["stage"] == "hayabusa_queued" for s in self.app.get_run(second)["preparation"]["stages"]):
                time.sleep(.01)
            self.assertEqual(self.app.get_run(second)["status"], "preparing")
            self.assertIn("hayabusa_queued", [s["stage"] for s in self.app.get_run(second)["preparation"]["stages"]])
            release.set()
            results = [self.finished(first), self.finished(second)]
        self.assertEqual(worker.call_count, 2)
        self.assertTrue(all(r["status"] == "completed" and r["audit"]["valid"] for r in results))
        self.assertTrue(all(r["metrics"]["model_calls"] == 0 for r in results))

    def test_queued_engine_can_be_cancelled_without_starting_its_own_scan(self):
        entered, release = threading.Event(), threading.Event()
        def engine(source, cancelled, callback):
            entered.set()
            self.assertTrue(release.wait(3))
            return hay_job(source)["result"]
        with patch("agentguard.hayabusa_adapter.run", side_effect=engine) as worker:
            first = self.app.start_run({**self.request, "hayabusa_mode": "run"})["id"]
            self.assertTrue(entered.wait(2))
            second = self.app.start_run({**self.request, "hayabusa_mode": "run"})["id"]
            self.app.cancel_run(second)
            result = self.finished(second)
            release.set()
            self.finished(first)
        self.assertEqual(result["status"], "cancelled")
        self.assertEqual(result["metrics"]["model_calls"], 0)
        self.assertEqual(worker.call_count, 1)

    def test_unknown_inputs_and_invalid_limits_do_not_reserve_or_start(self):
        for changes in ({"windows_case": {}}, {"max_parallel": 4}, {"evidence_ids": ["E001"]},
                        {"hayabusa_mode": "reuse"}, {"hayabusa_job_id": "b"*16}, {"policy": "none"},
                        {"adaptive": "true"}, {"adaptive": True, "evidence_ids": ["L000001"]},
                        {"adaptive": False, "incident_id": "INC-" + "a"*16},
                        {"adaptive": True, "incident_id": "../../settings.json"},
                        {"adaptive": True, "incident_id": "INC-" + "a"*16}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.app.start_run({**self.request, **changes})
        self.assertFalse(self.app.integrations.ledger["jobs"])
        self.assertEqual(self.app.active, 0)

    def test_incident_preview_selects_one_source_bound_case_without_starting_jobs(self):
        before = len(self.app.integrations.list()["jobs"])
        view = preview(self.app, self.source["id"], {})
        self.assertTrue(view["adaptive"])
        selected = view["selected_incident"]
        self.assertIn(selected["id"], [row["id"] for row in view["incidents"]["incidents"]])
        self.assertEqual(selected["total_record_count"], 2)
        self.assertGreaterEqual(selected["pool_record_count"], len(selected["initial_evidence_ids"]))
        again = preview(self.app, self.source["id"], {"adaptive": True, "incident_id": selected["id"]})
        self.assertEqual(again["selected_incident"], selected)
        self.assertEqual(len(self.app.integrations.list()["jobs"]), before)
        self.assertEqual(self.app.active, 0)
        self.assertFalse(list(Path(self.temp.name).glob("runs/*.json")))

    def test_adaptive_pipeline_persists_investigation_and_stable_evidence_mapping(self):
        view = preview(self.app, self.source["id"], {})
        chosen = view["selected_incident"]
        run = self.finished(self.app.start_run({**self.request, "adaptive": True,
                                                "incident_id": chosen["id"]})["id"])
        self.assertEqual(run["status"], "completed", run["summary"])
        investigation = run["collaboration"]["investigation"]
        self.assertEqual(investigation["incident"]["id"], chosen["id"])
        self.assertEqual(investigation["initial_evidence_ids"], chosen["initial_evidence_ids"])
        self.assertTrue(verify_bundle(run)["valid"], run["audit"])
        self.assertEqual(run["metrics"]["model_calls"], 0)
        self.assertIn("incident_aggregated", [s["stage"] for s in run["preparation"]["stages"]])
        self.assertEqual(self.app.get_run(run["id"])["collaboration"]["investigation"], investigation)

    def test_manual_selection_keeps_legacy_workflow_and_invalid_preview_is_rejected(self):
        view = preview(self.app, self.source["id"], {"evidence_ids": ["L000001"]})
        self.assertFalse(view["adaptive"])
        self.assertIsNone(view["selected_incident"])
        self.assertEqual(view["selection"]["selected_record_ids"], ["L000001"])
        for request in ({"adaptive": 1}, {"adaptive": True, "evidence_ids": ["L000001"]},
                        {"adaptive": False, "incident_id": "INC-"+"a"*16}):
            with self.subTest(request=request), self.assertRaises(ValueError):
                preview(self.app, self.source["id"], request)

    def test_default_incident_skips_an_entirely_oversized_case_without_hiding_it(self):
        source = analysis([event(Image="C:\\Windows\\net.exe", CommandLine="net user review /add " + "x"*8193,
                                 ProcessGuid="{oversized}"),
                           event(Image="C:\\Windows\\normal.exe", ProcessGuid="{small}")])
        self.app.save_source_analysis(source)
        view = preview(self.app, source["id"], {"adaptive": True})
        self.assertTrue(view["eligible"], view.get("reasons"))
        self.assertEqual(view["selection"]["selected_record_ids"], ["L000002"])
        skipped = view["selected_incident"]["skipped_higher_ranked_incidents"]
        self.assertEqual(len(skipped), 1)
        self.assertEqual(len(view["incidents"]["incidents"]), 2)
        explicit = preview(self.app, source["id"], {"adaptive": True, "incident_id": skipped[0]["id"]})
        self.assertFalse(explicit["eligible"])
        self.assertEqual(len(explicit["incidents"]["incidents"]), 2)

    def test_engine_failure_does_not_silently_skip_or_call_model(self):
        with patch("agentguard.hayabusa_adapter.run", side_effect=ValueError("controlled failure")), \
             patch("agentguard.multi_agent.call_model") as model:
            run = self.finished(self.app.start_run({**self.request, "hayabusa_mode": "run"})["id"])
        self.assertEqual(run["status"], "failed")
        self.assertFalse(run["audit"]["valid"])
        self.assertFalse(run["events"])
        self.assertFalse(model.called)
        self.assertEqual(self.app.active, 0)
        self.assertTrue(run["preparation"]["hayabusa_job_id"])

    def test_preparation_cancel_waits_for_child_before_release_and_refunds_unused_budget(self):
        entered, cancelling, release = threading.Event(), threading.Event(), threading.Event()
        self.app.settings = {"base_url": "https://api.siliconflow.cn/v1", "model": "Qwen/Qwen3.5-35B-A3B", "api_key": "test-not-a-secret"}
        def engine(source, cancelled, callback):
            entered.set()
            limit = time.monotonic() + 4
            while not cancelled() and time.monotonic() < limit:
                time.sleep(.01)
            cancelling.set()
            if not release.wait(3):
                raise AssertionError("test did not release external worker")
            raise InterruptedError("controlled cancellation")
        with patch("agentguard.hayabusa_adapter.run", side_effect=engine), \
             patch("agentguard.multi_agent.call_model") as model:
            try:
                rid = self.app.start_run({**self.request, "hayabusa_mode": "run", "mode": "api", "budget_cny": 1})["id"]
                self.assertTrue(entered.wait(3))
                self.app.cancel_run(rid)
                self.assertTrue(cancelling.wait(2))
                self.assertEqual(self.app.active, 1)
                self.assertEqual(self.app.integrations.ledger["jobs"][rid]["reserved_unknown_cny"], 1)
            finally:
                release.set()
            run = self.finished(rid)
        self.assertEqual(run["status"], "cancelled")
        self.assertFalse(run["audit"]["valid"])
        self.assertFalse(model.called)
        self.assertFalse(self.app.integrations.active)
        self.assertEqual(self.app.active, 0)
        self.assertEqual(self.app.integrations.ledger["jobs"][rid]["reserved_unknown_cny"], 0)

    def test_recovery_marks_preparation_interrupted(self):
        from agentguard.multi_agent import MultiAgentRunner
        run = MultiAgentRunner("c"*16, {}).r
        run.update(status="preparing", orchestration="windows_multi_agent_v1", preparation={"stages": []})
        private_write(Path(self.temp.name)/"runs"/(run["id"]+".json"), run)
        recovered = Application(self.temp.name).get_run(run["id"])
        self.assertEqual(recovered["status"], "interrupted")
        self.assertFalse(recovered["audit"]["valid"])
        self.assertFalse(recovered["events"])

    def test_preview_http_route_enforces_csrf_and_returns_real_contract(self):
        server = create_server(self.temp.name, 0)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        thread.start()
        url = "http://127.0.0.1:%d/api/analyses/%s/windows-preview" % (server.server_port, self.source["id"])
        try:
            for csrf, expected in ((False, 403), (True, 200)):
                headers = {"Content-Type": "application/json"}
                if csrf:
                    headers["X-CSRF-Token"] = server.app.token
                req = urllib.request.Request(url, data=b"{}", headers=headers)
                try:
                    response = urllib.request.urlopen(req, timeout=4)
                except urllib.error.HTTPError as exc:
                    response = exc
                with response:
                    self.assertEqual(response.status, expected)
                    result = json.loads(response.read())
                if csrf:
                    self.assertTrue(result["eligible"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(2)
