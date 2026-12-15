"""Durable ingestion -> opt-in follow-up boundaries; no external model calls."""
from copy import deepcopy
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from agentguard.server import Application, private_write
from agentguard.live_cases import LiveCaseManager
from agentguard.sources import SourceManager
from tests.test_windows_case import analysis, event


class SourceDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved = []
        self.manager = SourceManager(self.tmp.name, private_write, self.saved.append)
        source = self.manager.create({"name": "dedupe", "kind": "http", "format": "windows_event"})
        self.source_id, self.token = source["source"]["id"], source["ingest_token"]

    def tearDown(self):
        self.manager.close()
        self.tmp.cleanup()

    def push(self, batch, rows):
        return self.manager.ingest(self.source_id, self.token, {"batch_id": batch, "events": rows})

    def test_json_key_order_redelivery_skips_analysis_and_survives_restart(self):
        row = event(second=10, ProcessGuid="{child}", Image="net.exe")
        self.push("first", [row])
        reordered = dict(reversed(list(row.items())))
        second = self.push("different-id", [reordered])
        self.assertIsNone(second["analysis_id"])
        self.assertEqual(second["duplicate_records"], 1)
        self.assertEqual(len(self.saved), 1)
        restarted = SourceManager(self.tmp.name, private_write, self.saved.append)
        third = restarted.ingest(self.source_id, self.token, {"batch_id": "restart-id", "events": [row]})
        self.assertEqual(third["new_records"], 0)
        self.assertEqual(len(self.saved), 1)
        self.assertEqual(restarted.get(self.source_id)["stats"]["duplicate_records"], 2)

    def test_mixed_batch_keeps_only_new_raw_and_provenance(self):
        old, new = event(second=10, ProcessGuid="{child}"), event(second=11, ProcessGuid="{parent}")
        self.push("first", [old])
        reply = self.push("mixed", [old, new, new])
        self.assertEqual(reply["new_records"], 1)
        self.assertEqual(reply["duplicate_records"], 2)
        self.assertEqual(len(self.saved[-1]["records"]), 2)
        self.assertEqual([x["publisher_batch_id"] for x in self.saved[-1]["provenance"]["collection"]["origins"]], ["first", "mixed"])
        self.assertEqual(len(self.manager.committed_windows_batches()), 2)

    def test_outbox_visible_only_after_receipt_commit_and_ack_is_idempotent(self):
        seen = []
        def sink(value):
            seen.append(self.manager.committed_windows_batches())
            self.saved.append(value)
        self.manager.analysis_sink = sink
        first = self.push("first", [event()])
        self.assertEqual(seen, [[]])
        deliveries = self.manager.committed_windows_batches()
        self.assertEqual(deliveries[0]["analysis_id"], first["analysis_id"])
        disk = json.loads((Path(self.tmp.name) / "sources" / (self.source_id + ".json")).read_text())
        self.assertIn("first", disk["receipts"])
        self.manager.acknowledge_delivery(self.source_id, 1)
        self.manager.acknowledge_delivery(self.source_id, 1)
        self.assertEqual(self.manager.committed_windows_batches(), [])


class LiveCaseSchedulerTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {"AGENTGUARD_BASE_URL": "", "AGENTGUARD_MODEL": "", "AGENTGUARD_API_KEY": ""})
        self.env.start()
        self.tmp = tempfile.TemporaryDirectory()
        self.app = Application(self.tmp.name)
        src = analysis([event(second=10, ProcessGuid="{child}", ParentProcessGuid="{parent}",
            Image="C:\\Windows\\net.exe", CommandLine="net user review /add")])
        self.app.save_source_analysis(src)
        rid = self.app.start_run({"orchestration": "windows_multi_agent_v1", "analysis_id": src["id"],
            "hayabusa_mode": "skip", "adaptive": True, "mode": "demo", "context_scope": "incident"})["id"]
        self.wait_run(rid)
        self.root = self.app.get_run(rid)
        self.assertTrue(self.root["audit"]["valid"], self.root["audit"])
        source = self.app.sources.create({"name": "live test", "kind": "http", "format": "windows_event"})
        self.sid, self.token = source["source"]["id"], source["ingest_token"]
        self.watch = self.app.live_cases.create({"run_id": rid, "source_ids": [self.sid]})["watch"]
        self.manager = self.app.live_cases

    def tearDown(self):
        self.manager.close()
        self.app.sources.close()
        self.app.integrations.close()
        self.tmp.cleanup()
        self.env.stop()

    def wait_run(self, rid):
        deadline = time.monotonic() + 10
        while rid in self.app.active_runners and time.monotonic() < deadline:
            time.sleep(.01)
        self.assertNotIn(rid, self.app.active_runners)

    def push(self, batch="parent", rows=None):
        time.sleep(.002)
        return self.app.sources.ingest(self.sid, self.token, {"batch_id": batch,
            "events": rows or [event(second=9, ProcessGuid="{parent}", Image="C:\\Windows\\cmd.exe")]})

    def current(self):
        return self.manager.list()["watches"][0]

    def test_opt_in_duplicate_creation_and_pause_queue_without_calls(self):
        again = self.manager.create({"run_id": self.root["id"]})
        self.assertTrue(again["duplicate"])
        self.manager.control(self.watch["id"], "pause")
        receipt = self.push()
        with patch("agentguard.windows_delta.prepare") as prepare:
            self.manager.tick()
        prepare.assert_not_called()
        self.assertEqual(self.current()["pending_analysis_ids"], [receipt["analysis_id"]])
        self.assertEqual(self.current()["stats"]["auto_runs"], 0)
        self.assertEqual(self.app.sources.committed_windows_batches(), [])
        restored = LiveCaseManager(self.app, private_write)
        self.assertEqual(restored.list()["watches"][0]["pending_analysis_ids"], [receipt["analysis_id"]])

    def test_irrelevant_batch_skips_model_and_receipt_replay_does_not_enqueue(self):
        self.push(rows=[event(host="other-host", second=9, ProcessGuid="{parent}")])
        delivery = deepcopy(self.app.sources.committed_windows_batches()[0])
        with patch("agentguard.windows_delta.prepare", return_value={"eligible": False, "reason": "no new evidence"}), patch("agentguard.windows_runtime.start") as start:
            self.manager.tick()
            self.assertTrue(self.manager._accept(delivery))
            self.manager.tick()
        start.assert_not_called()
        watch = self.current()
        self.assertEqual(watch["stats"]["received_batches"], 1)
        self.assertEqual(watch["stats"]["auto_runs"], 0)
        self.assertEqual(watch["pending_analysis_ids"], [])

    def test_reservation_exists_before_start_and_crash_never_resubmits(self):
        self.push()
        def crash(app, request, *, run_id):
            persisted = json.loads((Path(self.tmp.name) / "live-cases.json").read_text())
            watch = persisted["watches"][self.watch["id"]]
            self.assertEqual(watch["inflight"]["run_id"], run_id)
            self.assertIsNone(self.current()["active_run_id"])
            self.assertEqual(self.current()["reserved_run_id"], run_id)
            self.assertFalse(watch["inflight"]["started"])
            self.assertEqual(watch["stats"]["auto_runs"], 1)
            self.assertEqual(self.app.sources.committed_windows_batches(), [])
            raise OSError("synthetic transport uncertainty")
        with patch("agentguard.windows_delta.prepare", return_value={"eligible": True, "new_evidence_ids": ["E002"], "new_record_keys": ["key"]}), patch("agentguard.windows_runtime.start", side_effect=crash) as start:
            self.manager.tick()
            self.manager.tick()
            self.assertEqual(start.call_count, 1)
        self.assertEqual(self.current()["status"], "attention")
        restored = LiveCaseManager(self.app, private_write)
        with patch("agentguard.windows_runtime.start") as start:
            restored.tick()
            restored.control(self.watch["id"], "resume")
            restored.tick()
        start.assert_not_called()
        self.assertEqual(restored.list()["watches"][0]["stats"]["auto_runs"], 1)

    def test_queue_write_failure_retains_source_outbox(self):
        self.push()
        original = self.manager.writer
        self.manager.writer = lambda *args: (_ for _ in ()).throw(OSError("disk failure"))
        with self.assertRaises(OSError):
            self.manager.tick()
        self.assertEqual(len(self.app.sources.committed_windows_batches()), 1)
        self.assertEqual(self.current()["stats"]["received_batches"], 0)
        self.manager.writer = original

    def test_same_millisecond_commit_is_enqueued_and_source_duplicates_visible(self):
        with patch("agentguard.sources.now", return_value=self.watch["created_at"]):
            receipt = self.push()
            self.push("redelivery")
        self.manager.control(self.watch["id"], "pause")
        self.manager.tick()
        watch = self.current()
        self.assertEqual(watch["pending_analysis_ids"], [receipt["analysis_id"]])
        self.assertEqual(watch["ingestion_dedup"]["duplicate_records"], 1)
        self.assertEqual(watch["stats"]["duplicate_records"], 1)

    def test_finish_charges_actual_top_level_model_call_metric(self):
        watch = deepcopy(self.manager.state["watches"][self.watch["id"]])
        watch["inflight"] = {"source_run_id": self.root["id"], "analysis_ids": ["b" * 16], "new_records": 1}
        run = {**deepcopy(self.root), "metrics": {"model_calls": 3}}
        self.manager._finish(watch, run)
        self.assertEqual(watch["stats"]["model_calls"], 3)
        self.assertEqual(watch["latest_result"]["model_calls"], 3)

    def test_reservation_write_failure_never_starts_and_retains_committed_queue(self):
        self.push()
        calls = []
        def writer(path, value):
            calls.append(deepcopy(value))
            if len(calls) == 2:
                raise OSError("reservation fsync failure")
            private_write(path, value)
        self.manager.writer = writer
        with patch("agentguard.windows_delta.prepare", return_value={"eligible": True, "new_evidence_ids": ["E002"], "new_record_keys": ["key"]}), patch("agentguard.windows_runtime.start") as start:
            with self.assertRaises(OSError):
                self.manager.tick()
        start.assert_not_called()
        self.assertEqual(self.current()["stats"]["auto_runs"], 0)
        self.assertEqual(len(self.current()["pending_analysis_ids"]), 1)
        self.assertEqual(self.app.sources.committed_windows_batches(), [])
        restored = LiveCaseManager(self.app, private_write)
        self.assertEqual(len(restored.list()["watches"][0]["pending_analysis_ids"]), 1)

    def test_malformed_persisted_watch_is_not_silently_recreated(self):
        state = deepcopy(self.manager.state)
        del state["watches"][self.watch["id"]]["request"]
        private_write(self.manager.path, state)
        original = self.manager.path.read_bytes()
        restored = LiveCaseManager(self.app, private_write)
        self.assertTrue(restored.recovery_notices)
        with self.assertRaises(ValueError):
            restored.create({"run_id": self.root["id"]})
        restored.tick()
        self.assertEqual(self.manager.path.read_bytes(), original)

    def test_active_run_is_exposed_only_after_checkpoint_start_confirms(self):
        self.push()
        def start_after_checkpoint(app, request, *, run_id):
            self.assertIsNone(self.current()["active_run_id"])
            self.assertEqual(self.current()["reserved_run_id"], run_id)
            self.manager.control(self.watch["id"], "pause")
            with self.assertRaises(ValueError):
                self.manager.control(self.watch["id"], "resume")
            self.assertIsNotNone(self.current()["inflight"])
            return {"id": run_id}
        with patch("agentguard.windows_delta.prepare", return_value={"eligible": True, "new_evidence_ids": ["E002"], "new_record_keys": ["key"]}), patch("agentguard.windows_runtime.start", side_effect=start_after_checkpoint):
            self.manager.tick()
        watch = self.current()
        self.assertTrue(watch["active_run_id"])
        self.assertEqual(watch["active_run_id"], watch["reserved_run_id"])
        self.assertTrue(watch["inflight"]["started"])
        self.assertEqual(watch["status"], "paused")

    def test_seven_deliveries_coalesce_single_flight_with_bound_request(self):
        for i in range(3):
            self.push(str(i), [event(second=i, ProcessGuid="{p%d}" % i)])
        with patch("agentguard.windows_delta.prepare", return_value={"eligible": True, "new_evidence_ids": ["E002", "E003"], "new_record_keys": ["1", "2"]}) as prepare, patch("agentguard.windows_runtime.start", return_value={"id": "host-reserved"}) as start:
            self.manager.tick()
            self.manager.tick()
        self.assertEqual(start.call_count, 1)
        self.assertEqual(len(prepare.call_args.args[2]), 3)
        self.assertEqual(start.call_args.args[1]["mode"], "demo")
        self.assertEqual(self.current()["stats"]["auto_runs"], 1)
        self.assertTrue(self.current()["active_run_id"])


if __name__ == "__main__":
    unittest.main()
