"""Public capture ingestion exercises real case/delta workers without paid APIs."""
from copy import deepcopy
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

from agentguard.public_streams import PublicStreamManager, _seconds
from agentguard import windows_runtime, windows_delta
from agentguard.security import digest
from agentguard.server import Application, private_write
from agentguard.sources import SourceError
from tests.test_windows_case import event


class PublicStreamTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {"AGENTGUARD_BASE_URL": "", "AGENTGUARD_MODEL": "", "AGENTGUARD_API_KEY": ""})
        self.env.start()
        values = [event(second=10, ProcessGuid="{child}", ParentProcessGuid="{parent}", Image="C:\\Windows\\net.exe", CommandLine="net user review /add"),
            event(second=9, ProcessGuid="{parent}", Image="C:\\Windows\\cmd.exe", CommandLine="cmd /c net user review /add"),
            event(eid=3, second=11, ProcessGuid="{child}", Image="C:\\Windows\\net.exe", DestinationIp="203.0.113.7", DestinationPort="443"),
            event(eid=22, second=12, ProcessGuid="{child}", Image="C:\\Windows\\net.exe", QueryName="review.example")]
        self.metadata = {"id": "fixture-windows", "title": "Public fixture", "provider": "fixture", "event_count": 4,
            "manifest_sha256": "a" * 64, "seed_indices": [1], "replay_order": [1, 3, 2, 4],
            "recommended_seed_count": 1, "recommended_batch_size": 1}
        self.records = [{"event": row, "origin": {"dataset_id": self.metadata["id"], "provider": "fixture", "source_file": "fixture.jsonl",
            "source_sha256": "a" * 64, "source_record": i + 1, "original_record_sha256": digest(row), "normalized_sha256": digest(row)}} for i, row in enumerate(values)]
        module = types.ModuleType("agentguard.public_data")
        module.catalog = lambda: {"datasets": [deepcopy(self.metadata)]}
        def load(ident):
            if ident != self.metadata["id"]:
                raise SourceError("unknown fixture")
            return {"metadata": deepcopy(self.metadata), "records": deepcopy(self.records)}
        module.load_dataset = load
        self.catalog_patch = patch.dict(sys.modules, {"agentguard.public_data": module})
        self.catalog_patch.start()
        self.tmp = tempfile.TemporaryDirectory()
        self.app = Application(self.tmp.name)
        self.manager = self.app.public_streams
        self.clock = 1900000000.
        self.clock_patch = patch("agentguard.public_streams.time", types.SimpleNamespace(time=lambda: self.clock))
        self.clock_patch.start()

    def tearDown(self):
        deadline = time.monotonic() + 10
        while self.app.active and time.monotonic() < deadline:
            time.sleep(.01)
        self.manager.close()
        self.app.live_cases.close()
        self.app.sources.close()
        self.app.integrations.close()
        self.tmp.cleanup()
        self.catalog_patch.stop()
        self.clock_patch.stop()
        self.env.stop()

    def create(self, **extra):
        return self.manager.create({"dataset_id": "fixture-windows", "interval_seconds": 1, "hayabusa_mode": "skip", **extra})["session"]

    def step(self, count=1):
        for _ in range(count):
            self.clock += 3
            self.manager.tick()
            self.app.live_cases.tick()
            time.sleep(.005)

    def until(self, ident, predicate, timeout=15):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            current = self.manager.get(ident)
            if predicate(current):
                return current
            self.step()
        self.fail("stream did not reach expected state: " + json.dumps(self.manager.get(ident), ensure_ascii=False))

    def restart_manager(self):
        self.manager.close()
        self.manager = PublicStreamManager(self.app, private_write)
        self.app.public_streams = self.manager

    def test_defaults_idempotent_creation_and_secrets_never_public(self):
        first = self.create()
        result = self.manager.create({"dataset_id": "fixture-windows"})
        self.assertTrue(result["duplicate"])
        self.assertEqual(first["id"], result["session"]["id"])
        self.assertEqual(first["mode"], "demo")
        private = self.manager.state["sessions"][first["id"]]
        public = json.dumps(self.manager.list())
        self.assertNotIn(private["source_token"], public)
        self.assertNotIn("source_token", public)
        self.assertEqual((self.manager.path.stat().st_mode & 0o777), 0o600)
        self.assertEqual(self.app.sources.list()["sources"], [])

    def test_windows_nanosecond_original_timestamp_orders_without_event_mutation(self):
        original = "2023-10-13T05:30:40.111495200Z"
        self.assertEqual(_seconds(original), _seconds("2023-10-13T05:30:40.111495Z"))
        self.assertLess(_seconds(original), _seconds("2023-10-13T05:30:40.211495200Z"))
        self.assertIsNone(_seconds(None))

    def test_full_flow_real_workers_duplicate_late_ack_loss_and_outage(self):
        session = self.create()
        ident = session["id"]
        self.until(ident, lambda s: s["stage"] == "disconnected")
        before = self.manager.get(ident)
        watch_id, source_id = before["watch_id"], before["source_id"]
        self.restart_manager()
        final = self.until(ident, lambda s: s["status"] in ("completed", "attention"))
        self.assertEqual(final["status"], "completed", final["last_error"])
        self.assertEqual(final["watch_id"], watch_id)
        self.assertEqual(final["source_id"], source_id)
        self.assertEqual(final["progress"]["delivered_events"], 4)
        self.assertEqual(final["stats"]["duplicate_batches"], 2)
        self.assertEqual(final["stats"]["duplicate_records"], 1)
        self.assertEqual(final["stats"]["ack_loss_retries"], 1)
        self.assertEqual(final["stats"]["simulated_disconnects"], 1)
        self.assertEqual(final["stats"]["late_batches"], 1)
        self.assertEqual(final["stats"]["model_calls"], 0)
        self.assertEqual(final["stats"]["auto_runs"], 3)
        self.assertEqual(len(self.app.runs), 4)
        self.assertTrue(all(run["audit"]["valid"] for run in self.app.runs.values()))
        self.assertEqual(len(self.app.sources.list()["sources"]), 1)
        self.assertEqual(len(self.app.analyses), 4)
        initial = self.app.get_run(final["seed_run_id"])
        self.assertEqual(initial["windows_case"]["source"]["analysis_id"], next(iter(self.app.analyses)))
        self.assertEqual(len(initial["windows_case"]["evidence"]), 1)
        self.assertEqual(initial["windows_case"].get("context", {}).get("batches", []), [])
        latest = self.app.get_run(final["latest_run_id"])
        self.assertNotEqual(final["latest_run_id"], final["seed_run_id"])
        self.assertTrue(latest["audit"]["valid"])
        origins = self.app.get_analysis(final["last_analysis_id"])["provenance"]["collection"]["origins"]
        self.assertEqual({row["public_dataset"]["source_record"] for row in origins}, {1, 2, 3, 4})
        self.assertEqual({row["public_dataset"]["source_sha256"] for row in origins}, {"a" * 64})

    def test_ordered_flow_no_injected_faults_and_complete_original_timestamps(self):
        s = self.create(fault_profile="ordered")
        final = self.until(s["id"], lambda row: row["status"] in ("completed", "attention"))
        self.assertEqual(final["status"], "completed")
        self.assertEqual(final["stats"]["delivery_attempts"], 4)
        self.assertEqual(final["stats"]["duplicate_batches"], 0)
        self.assertEqual(final["stats"]["simulated_disconnects"], 0)
        self.assertEqual(final["original_event_time"], self.records[-1]["event"]["TimeCreated"])
        self.assertNotEqual(final["original_event_time"], final["latest_delivery_time"])

    def test_source_creation_commit_then_failed_stream_save_reuses_reserved_source(self):
        s = self.create()
        def fail_after_source(path, data):
            if data["sessions"][s["id"]]["source_ready"]:
                raise OSError("fixture disk failure")
            private_write(path, data)
        self.manager.writer = fail_after_source
        with self.assertRaises(OSError):
            self.manager.tick()
        self.assertEqual(len(self.app.sources.list()["sources"]), 1)
        self.restart_manager()
        self.step()
        self.assertEqual(len(self.app.sources.list()["sources"]), 1)
        self.assertTrue(self.manager.state["sessions"][s["id"]]["source_ready"])

    def test_initial_call_reservation_precedes_start_and_never_retries_after_uncertainty(self):
        s = self.create(mode="api")
        self.step(2)
        def failure(app, request, *, run_id):
            saved = json.loads(self.manager.path.read_text())
            self.assertEqual(saved["sessions"][s["id"]]["seed_run_id"], run_id)
            self.assertEqual(request["context_scope"], "incident")
            self.assertEqual(len(self.app.analyses), 1)
            raise OSError("unknown request outcome")
        with patch("agentguard.windows_runtime.start", side_effect=failure) as start:
            self.step()
            self.assertEqual(start.call_count, 1)
        self.restart_manager()
        with patch("agentguard.windows_runtime.start") as start:
            self.step(3)
            start.assert_not_called()
        self.assertEqual(self.manager.get(s["id"])["status"], "attention")
        with self.assertRaises(SourceError):
            self.manager.control(s["id"], "resume")

    def test_engine_busy_queues_before_reserving_any_seed_or_budget(self):
        s = self.create(hayabusa_mode="auto")
        self.step(2)
        with patch.object(self.app.integrations, "active", {"fixture-job": {}}), patch("agentguard.windows_runtime.start") as start:
            self.step(3)
            start.assert_not_called()
        current = self.manager.get(s["id"])
        self.assertIsNone(current["seed_run_id"])
        self.assertEqual(current["waiting_for"], "hayabusa")
        self.assertEqual(sum(row["kind"] == "hayabusa_queued" for row in current["timeline"]), 1)
        self.assertEqual(self.app.integrations.ledger["jobs"], {})

    def test_another_preparing_windows_run_queues_even_before_engine_job_exists(self):
        s = self.create(hayabusa_mode="auto")
        self.step(2)
        fake = {"id": "f" * 16, "orchestration": "windows_multi_agent_v1", "preparation": {"status": "preparing"}}
        with patch.object(self.app, "active_runners", {fake["id"]: None}), patch.object(self.app, "get_run", return_value=fake), patch("agentguard.windows_runtime.start") as start:
            self.step()
            start.assert_not_called()
        self.assertIsNone(self.manager.get(s["id"])["seed_run_id"])

    def _failed_api_preparation(self):
        s = self.create(mode="api")
        self.step(2)
        rid = "d" * 16
        failed = {"id": rid, "status": "failed", "mode": "api", "finished_at": "2032-01-01T00:00:00Z",
                  "events": [], "metrics": {"model_calls": 0}, "preparation": {"status": "failed"}}
        self.app.runs[rid] = failed
        self.manager._change(s["id"], lambda row: row.update(status="attention", stage="attention", seed_run_id=rid,
            seed_reservation={"run_id": rid, "started": True}, last_error="fixture engine contention"))
        budget = {"schema_version": 2, "run_id": rid, "calls": [], "summary": {"model_calls": 0, "reservations": 0,
            "estimated_cny": 0, "reserved_unknown_cny": 0, "usage_complete": True}}
        path = self.app.integrations.budget_path.parent / "runtime-budgets" / (rid + ".json")
        private_write(path, budget)
        self.app.integrations.ledger["jobs"][rid] = {"kind": "multi_agent", "state": "settled", "estimated_cny": 0, "reserved_unknown_cny": 0}
        return s, rid, budget, path

    def test_explicit_resume_failed_seed_requires_zero_http_and_settled_zero_fee_proof(self):
        s, rid, _, _ = self._failed_api_preparation()
        current = self.manager.get(s["id"])
        self.assertTrue(current["can_resume"])
        self.assertEqual(current["latest_run_id"], rid)
        # A safely retryable failure still never resumes without this action.
        with patch("agentguard.windows_runtime.start") as start:
            self.step(3)
            start.assert_not_called()
        resumed = self.manager.control(s["id"], "resume")["session"]
        self.assertEqual(resumed["status"], "active")
        self.assertIsNone(resumed["seed_run_id"])
        self.assertEqual(resumed["retired_seed_runs"][0]["run_id"], rid)
        self.assertEqual(resumed["retired_seed_runs"][0]["budget_verification"], "settled_zero_reservations_zero_http")
        self.assertEqual(self.app.get_run(rid)["status"], "failed")
        self.assertEqual(resumed["progress"]["sent_batches"], 1)

    def test_missing_or_unknown_budget_and_any_reservation_forbid_seed_retry(self):
        s, rid, budget, path = self._failed_api_preparation()
        original_ledger = deepcopy(self.app.integrations.ledger["jobs"][rid])
        variants = [None, {**budget, "calls": [{"http_attempted": False}]},
                    {**budget, "summary": {**budget["summary"], "reserved_unknown_cny": .1}}]
        for variant in variants:
            if variant is None:
                path.unlink()
            else:
                private_write(path, variant)
            self.assertFalse(self.manager.get(s["id"])["can_resume"])
            with self.assertRaises(SourceError):
                self.manager.control(s["id"], "resume")
        private_write(path, budget)
        for key, value in (("state", "reserved"), ("reserved_unknown_cny", .1), ("estimated_cny", .01)):
            self.app.integrations.ledger["jobs"][rid] = {**original_ledger, key: value}
            self.assertFalse(self.manager.get(s["id"])["can_resume"])
        self.app.integrations.ledger["jobs"][rid] = original_ledger
        self.app.runs[rid]["events"] = [{"kind": "model_started"}]
        self.assertFalse(self.manager.get(s["id"])["can_resume"])

    def test_delivery_ack_commit_then_stream_save_failure_retries_same_batch(self):
        s = self.create()
        self.step()
        original = self.manager.writer
        def failed_cursor(path, state):
            if state["sessions"][s["id"]]["cursor"] == 1:
                raise OSError("disk failure after source committed")
            original(path, state)
        self.manager.writer = failed_cursor
        with self.assertRaises(OSError):
            self.manager.tick()
        self.assertEqual(len(self.app.analyses), 1)
        self.restart_manager()
        self.step()
        self.assertEqual(len(self.app.analyses), 1)
        self.assertEqual(self.manager.get(s["id"])["progress"]["sent_batches"], 1)
        self.assertEqual(self.manager.get(s["id"])["stats"]["duplicate_batches"], 1)

    def test_transport_failure_preserves_pending_payload_across_restart(self):
        s = self.create()
        self.step()
        with patch.object(self.app.sources, "ingest_public", side_effect=OSError("fixture disconnected")):
            self.step()
        before = deepcopy(self.manager.state["sessions"][s["id"]]["pending"])
        self.restart_manager()
        self.step()
        source = self.app.sources.states[s["source_id"]]
        self.assertIn(before["batch_id"], source["receipts"])
        self.assertEqual(len(self.app.analyses), 1)

    def test_pause_restart_resume_preserves_cursor(self):
        s = self.create()
        self.step()
        self.manager.control(s["id"], "pause")
        self.restart_manager()
        with patch.object(self.app.sources, "ingest_public") as ingest:
            self.step(3)
            ingest.assert_not_called()
        self.assertEqual(self.manager.get(s["id"])["status"], "paused")
        self.manager.control(s["id"], "resume")
        self.step()
        self.assertEqual(self.manager.get(s["id"])["progress"]["sent_batches"], 1)

    def test_future_batch_waits_for_seed_seal_and_watch_receipt(self):
        s = self.create()
        self.step(2)
        with patch("agentguard.windows_runtime.start", return_value={"id": "x"}):
            self.step()
        self.assertEqual(len(self.app.analyses), 1)
        self.step()
        self.assertEqual(self.manager.get(s["id"])["status"], "attention")
        self.assertEqual(len(self.app.analyses), 1)

    def test_changed_catalog_or_record_fails_closed_without_ingestion(self):
        s = self.create()
        self.records[0]["event"]["Computer"] = "modified-host"
        with patch.object(self.app.sources, "ingest_public") as ingest:
            self.step()
            ingest.assert_not_called()
        self.assertEqual(self.manager.get(s["id"])["status"], "attention")

    def test_invalid_private_state_kept_not_overwritten(self):
        self.create()
        self.manager.path.write_text('{"schema_version": 99}')
        original = self.manager.path.read_bytes()
        self.restart_manager()
        self.assertTrue(self.manager.list()["recovery_notices"])
        with self.assertRaises(SourceError):
            self.create()
        self.step()
        self.assertEqual(self.manager.path.read_bytes(), original)

    def test_tampered_plan_or_pending_cannot_silently_redeliver(self):
        s = self.create()
        state = json.loads(self.manager.path.read_text())
        state["sessions"][s["id"]]["plan"][0]["indices"] = [2]
        private_write(self.manager.path, state)
        original = self.manager.path.read_bytes()
        self.restart_manager()
        self.assertTrue(self.manager.recovery_notices)
        self.step()
        self.assertEqual(self.manager.path.read_bytes(), original)
        self.assertEqual(self.app.sources.list()["sources"], [])

    def test_budget_and_batch_validation_and_explicit_bounded_selection(self):
        for kwargs in ({"batch_size": 0}, {"interval_seconds": True}, {"max_auto_runs": 7}, {"mode": "api", "budget_cny": 0},
                       {"budget_cny": float("nan")}, {"mode": "unlimited"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(SourceError):
                self.create(**kwargs)
        s = self.create(max_auto_runs=1)
        self.assertEqual(s["progress"]["total_events"], 2)
        self.assertEqual(s["progress"]["remaining_dataset_events"], 2)
        self.assertTrue(any(row["kind"] == "bounded_selection" for row in s["timeline"]))

    def test_finished_dataset_cannot_create_duplicate_agents_or_resume(self):
        s = self.create(fault_profile="ordered", max_auto_runs=1)
        self.until(s["id"], lambda row: row["status"] == "completed")
        before = len(self.app.runs)
        self.assertEqual(self.create()["id"], s["id"])
        self.step(3)
        self.assertEqual(len(self.app.runs), before)
        with self.assertRaises(SourceError):
            self.manager.control(s["id"], "resume")


class PublicCaptureIntegrationTests(unittest.TestCase):
    def test_every_pinned_capture_runs_through_real_ingestion_and_agent_workers(self):
        from agentguard.public_data import catalog
        self.validation_reports = []
        datasets = catalog()["datasets"]
        self.assertGreaterEqual(len(datasets), 4)
        for metadata in datasets:
            with self.subTest(dataset=metadata["id"]), tempfile.TemporaryDirectory() as directory:
                with patch.dict(os.environ, {"AGENTGUARD_BASE_URL": "", "AGENTGUARD_MODEL": "", "AGENTGUARD_API_KEY": ""}):
                    app = Application(directory)
                manager = app.public_streams
                try:
                    clock = [1900000000.]
                    session = manager.create({"dataset_id": metadata["id"], "hayabusa_mode": "skip", "interval_seconds": 1})["session"]
                    deadline = time.monotonic() + 45
                    with patch("agentguard.public_streams.time", types.SimpleNamespace(time=lambda: clock[0])), patch("socket.create_connection", side_effect=AssertionError("offline validation")) as network:
                        while time.monotonic() < deadline:
                            clock[0] += 3
                            manager.tick()
                            app.live_cases.tick()
                            time.sleep(.005)
                            session = manager.get(session["id"])
                            if session["status"] in ("completed", "attention"):
                                break
                        network.assert_not_called()
                    self.assertEqual(session["status"], "completed", session["last_error"])
                    self.assertEqual(session["progress"]["delivered_events"], metadata["event_count"])
                    self.assertEqual(session["stats"]["duplicate_batches"], 2)
                    self.assertEqual(session["stats"]["simulated_disconnects"], 1)
                    self.assertEqual(session["stats"]["ack_loss_retries"], 1)
                    self.assertEqual(session["stats"]["model_calls"], 0)
                    self.assertGreaterEqual(session["stats"]["auto_runs"], 1, "Each selected scenario must exercise incremental re-review")
                    self.assertTrue(all(run["audit"]["valid"] for run in app.runs.values()))
                    source = app.sources.get(session["source_id"])
                    self.assertEqual(source["input_kind"], "public_replay")
                    self.assertEqual(source["public_dataset"]["id"], metadata["id"])
                    latest = app.get_analysis(session["last_analysis_id"])
                    origins = latest["provenance"]["collection"]["origins"]
                    self.assertTrue(origins)
                    self.assertTrue(all(row["public_dataset"]["dataset_id"] == metadata["id"] for row in origins))
                    self.assertTrue(all(row["public_dataset"]["source_sha256"] for row in origins))
                    self.validation_reports.append({"dataset_id": metadata["id"], "provider": metadata["provider"],
                        "manifest_sha256": metadata["manifest_sha256"], "status": session["status"],
                        "progress": session["progress"], "stats": session["stats"], "seed_run_id": session["seed_run_id"],
                        "latest_run_id": session["latest_run_id"], "runs": [{"id": run["id"], "status": run["status"],
                            "audit_valid": run["audit"]["valid"], "model_calls": run["metrics"]["model_calls"]} for run in app.runs.values()],
                        "mode": "demo", "hayabusa_mode": "skip", "outbound_connections": 0})
                finally:
                    deadline = time.monotonic() + 10
                    while app.active and time.monotonic() < deadline:
                        time.sleep(.01)
                    manager.close()
                    app.live_cases.close()
                    app.sources.close()
                    app.integrations.close()


if __name__ == "__main__":
    unittest.main()
