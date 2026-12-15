"""Independent paired-delivery fault injection with in-memory catalog fixtures.

The input is explicitly synthetic; no remote dataset, API key or fee is used.
"""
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

from agentguard.paired_replays import PairedReplayManager
from agentguard.joint_cases import JointCaseManager
from agentguard.server import Application, private_write
from tests.test_joint_cases import flow, host


def dataset():
    metadata = {"id": "fixture-paired", "title": "Synthetic paired recovery fixture",
                "provider": "unit-tests", "manifest_sha256": "a" * 64,
                "paired_capture": True, "traffic_format": "suricata_eve"}
    windows = [{"event": host(second=i), "origin": {"dataset_id": metadata["id"], "record_index": i + 1}}
               for i in range(2)]
    traffic = [{"raw": json.dumps(flow(second=0, packets=i + 3)),
                "origin": {"dataset_id": metadata["id"], "record_index": i + 1}}
               for i in range(2)]
    return {"metadata": metadata, "windows": windows, "traffic": traffic,
            "rounds": [{"traffic_indices": [i + 1], "windows_indices": [i + 1]} for i in range(2)]}


class PairedRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.loaded = dataset()
        module = types.ModuleType("agentguard.paired_data")
        module.catalog = lambda: {"datasets": [deepcopy(self.loaded["metadata"])]}
        def load(identifier):
            if identifier != self.loaded["metadata"]["id"]:
                raise ValueError("unknown fixture")
            return deepcopy(self.loaded)
        module.load_dataset = load
        self.modules = patch.dict(sys.modules, {"agentguard.paired_data": module})
        self.modules.start()
        self.addCleanup(self.modules.stop)
        self.environment = patch.dict(os.environ, {"AGENTGUARD_API_KEY": "", "AGENTGUARD_BASE_URL": "", "AGENTGUARD_MODEL": ""})
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.app = Application(self.root / "store")
        self.manager = PairedReplayManager(self.app, private_write)

    def tearDown(self):
        self.manager.close()
        for name in ("paired_replays", "joint_cases", "traffic_capture", "socket_observer", "traffic", "live_cases", "public_streams", "sources", "integrations"):
            manager = getattr(self.app, name, None)
            if manager:
                manager.close()
        until = time.time() + 3
        while self.app.active and time.time() < until:
            time.sleep(.01)
        self.tmp.cleanup()

    def create(self, maximum=3):
        answer = self.manager.create({"dataset_id": self.loaded["metadata"]["id"], "mode": "demo",
            "batch_interval_seconds": 1, "max_auto_runs": maximum})["session"]
        self.assertNotEqual(answer["status"], "attention", answer.get("last_error"))
        return answer["id"]

    def advance(self, ident):
        self.manager.state["sessions"][ident]["next_due"] = 0
        self.manager._advance(ident)
        return self.manager.get(ident)

    def review(self, ident, expected):
        wid = self.manager.get(ident)["watch_id"]
        for _ in range(200):
            self.app.joint_cases.tick()
            watch = next(w for w in self.app.joint_cases.list()["watches"] if w["id"] == wid)
            self.assertNotEqual(watch["status"], "attention", watch.get("last_error"))
            if watch["stats"]["auto_runs"] == expected and not watch["reserved_run_id"]:
                return watch
            time.sleep(.01)
        self.fail("offline review failed to settle")

    def fail_phase_commit(self, phase):
        fired = []
        def writer(path, value):
            if path == self.manager.path and not fired and any(s["phase"] == phase for s in value["sessions"].values()):
                fired.append(True)
                raise OSError("injected lost paired acknowledgement")
            private_write(path, value)
        self.manager.writer = writer
        return fired

    def test_network_append_ack_loss_replays_same_bytes_and_artifact(self):
        ident = self.create()
        fired = self.fail_phase_commit("windows")
        with self.assertRaises(OSError):
            self.advance(ident)
        self.assertTrue(fired)
        original = self.manager.state["sessions"][ident]
        path = Path(original["path"])
        before = path.read_bytes()
        analyses = set((self.app.traffic.root / "analyses").glob("*.json"))
        self.manager = PairedReplayManager(self.app, private_write)
        self.assertFalse(self.manager.recovery_notices)
        self.advance(ident)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(set((self.app.traffic.root / "analyses").glob("*.json")), analyses)
        self.assertEqual(self.manager.get(ident)["phase"], "windows")
        self.assertEqual(self.manager.get(ident)["traffic_delivered"], 1)
        self.assertEqual(self.manager.get(ident)["auto_runs"], 0)

    def test_windows_ack_loss_reuses_durable_receipt_without_new_analysis(self):
        ident = self.create()
        self.advance(ident)
        self.fail_phase_commit("review")
        with self.assertRaises(OSError):
            self.advance(ident)
        source_id = self.manager.get(ident)["source_id"]
        original = self.app.sources.get(source_id)
        analyses = set((self.app.data_dir / "analyses").glob("*.json"))
        self.manager = PairedReplayManager(self.app, private_write)
        self.advance(ident)
        source = self.app.sources.get(source_id)
        self.assertEqual(source["last_analysis_id"], original["last_analysis_id"])
        self.assertEqual(source["stats"]["parsed_records"], 1)
        self.assertEqual(source["stats"]["duplicate_batches"], 1)
        self.assertEqual(set((self.app.data_dir / "analyses").glob("*.json")), analyses)
        self.assertEqual(self.manager.get(ident)["phase"], "review")

    def test_half_written_network_record_resumes_exact_suffix(self):
        ident = self.create()
        original_write = os.write
        calls = []
        def broken_write(fd, raw):
            calls.append(True)
            if len(calls) == 1:
                return original_write(fd, raw[:len(raw)//2])
            raise OSError("injected stream disconnect")
        with patch("agentguard.paired_replays.os.write", side_effect=broken_write):
            with self.assertRaises(OSError):
                self.advance(ident)
        self.manager = PairedReplayManager(self.app, private_write)
        self.advance(ident)
        path = Path(self.manager.state["sessions"][ident]["path"])
        self.assertEqual(path.read_text(), self.loaded["traffic"][0]["raw"] + "\n")
        self.assertEqual(self.manager.get(ident)["traffic_delivered"], 1)

    def test_forged_public_network_line_does_not_advance_feed_cursor(self):
        ident = self.create()
        state = self.manager.state["sessions"][ident]
        path = Path(state["path"])
        path.write_text(json.dumps(flow(packets=987654)) + "\n")
        feed = self.app.traffic.poll(state["feed_id"])
        self.assertEqual(feed["status"], "attention")
        self.assertEqual(feed["accepted_records"], 0)
        self.assertIsNone(feed["last_analysis_id"])
        self.assertEqual(self.app.traffic.feeds[state["feed_id"]]["cursor"]["offset"], 0)

    def test_paused_traffic_feed_does_not_acknowledge_undelivered_network_round(self):
        ident = self.create()
        self.app.traffic.control(self.manager.get(ident)["feed_id"], "pause")
        self.manager.tick()
        session = self.manager.get(ident)
        self.assertEqual(session["cursor"], 0)
        self.assertNotEqual(session["phase"], "windows")
        self.assertNotEqual(session["status"], "completed")

    def test_old_round_review_cannot_acknowledge_newly_delivered_windows_evidence(self):
        ident = self.create(maximum=3)
        self.advance(ident)
        self.advance(ident)
        self.review(ident, 1)
        self.advance(ident)
        self.assertEqual(self.manager.get(ident)["round_index"], 1)
        self.advance(ident)  # same tuple, new network record; previous Sysmon can match
        self.app.joint_cases.tick()
        self.assertEqual(self.manager.get(ident)["auto_runs"], 1)
        self.advance(ident)  # second Windows receipt releases its own queued pair
        self.assertEqual(self.app.sources.get(self.manager.get(ident)["source_id"])["stats"]["parsed_records"], 2)
        self.advance(ident)
        session = self.manager.get(ident)
        self.assertNotEqual(session["status"], "completed")
        self.assertEqual(session["round_index"], 1)
        self.review(ident, 2)
        self.advance(ident)
        self.assertEqual(self.manager.get(ident)["status"], "completed")

    def test_early_network_review_cannot_consume_last_round_before_windows_delivery(self):
        ident = self.create(maximum=2)
        self.advance(ident)
        self.advance(ident)
        self.review(ident, 1)
        self.advance(ident)
        self.advance(ident)
        for _ in range(3):
            self.app.joint_cases.tick()
        self.assertEqual(self.manager.get(ident)["auto_runs"], 1)
        self.advance(ident)
        self.assertEqual(self.app.sources.get(self.manager.get(ident)["source_id"])["stats"]["parsed_records"], 2)
        self.review(ident, 2)
        self.advance(ident)
        self.assertEqual(self.manager.get(ident)["status"], "completed")

    def test_public_resume_cannot_bypass_durable_half_pair_barrier(self):
        ident = self.create()
        self.advance(ident)
        session = self.manager.get(ident)
        self.app.joint_cases.control(session["watch_id"], "pause")
        self.app.joint_cases.control(session["watch_id"], "resume")
        self.app.joint_cases.tick()
        watch = self.app.joint_cases.list()["watches"][0]
        self.assertEqual(watch["delivery_barrier"]["active_round"], 0)
        self.assertEqual(watch["stats"]["auto_runs"], 0)
        self.assertNotIn("token_sha256", json.dumps(watch))
        self.assertNotIn(self.manager.state["sessions"][ident]["source_token"], json.dumps(watch))

    def test_release_requires_correct_capability_and_committed_current_receipt(self):
        ident = self.create()
        self.advance(ident)
        session = self.manager.state["sessions"][ident]
        manager = self.app.joint_cases
        for session_id, token in ((ident, "wrong-token-that-is-long-enough"),
                                  ("b" * 16, session["source_token"]),
                                  (ident, session["source_token"])):
            with self.subTest(session=session_id, correct_token=token==session["source_token"]):
                with self.assertRaises(ValueError):
                    manager.end_delivery(session["watch_id"], session_id, 0, source_token=token)
        watch = manager.list()["watches"][0]
        self.assertEqual(watch["delivery_barrier"]["active_round"], 0)
        self.assertEqual(watch["stats"]["auto_runs"], 0)

    def test_release_commit_loss_preserves_barrier_and_pending_queue_across_restart(self):
        ident = self.create()
        self.advance(ident)
        wid = self.manager.get(ident)["watch_id"]
        joint = self.app.joint_cases
        fired = []
        def fail_release(path, state):
            watch = state.get("watches", {}).get(wid, {})
            if path == joint.path and not fired and watch.get("delivery_barrier", {}).get("active_round") is None:
                fired.append(True)
                raise OSError("injected release commit failure")
            private_write(path, state)
        joint.writer = fail_release
        with self.assertRaises(OSError):
            self.advance(ident)
        self.assertTrue(fired)
        self.app.joint_cases = JointCaseManager(self.app, private_write)
        self.assertFalse(self.app.joint_cases.recovery_notices)
        self.app.joint_cases.tick()
        watch = self.app.joint_cases.list()["watches"][0]
        self.assertEqual(watch["delivery_barrier"]["active_round"], 0)
        self.assertTrue(any(c["pending_revisions"] for c in watch["cases"]))
        self.assertEqual(watch["stats"]["auto_runs"], 0)
        self.advance(ident)
        self.review(ident, 1)
        source = self.app.sources.get(self.manager.get(ident)["source_id"])
        self.assertEqual(source["stats"]["parsed_records"], 1)
        self.assertEqual(source["stats"]["duplicate_batches"], 1)
        self.assertEqual(self.manager.get(ident)["auto_runs"], 1)

    def test_paired_feed_cannot_create_alternate_scope_or_source_watch(self):
        ident = self.create()
        session = self.manager.get(ident)
        config = {'traffic_feed_id':session['feed_id'], 'windows_source_ids':[session['source_id']],
                  'network_scope':'public-paired:'+session['dataset_id'], 'mode':'demo'}
        self.assertTrue(self.app.joint_cases.create(config)['duplicate'])
        with self.assertRaises(ValueError):
            self.app.joint_cases.create({**config, 'network_scope':'another-scope'})
        second = self.app.sources.create_public({'name':'alternate fixture source','kind':'http','format':'windows_event'},
            self.loaded['metadata'])['source']['id']
        with self.assertRaises(ValueError):
            self.app.joint_cases.create({**config, 'windows_source_ids':[second]})
        native = self.app.sources.create({'name':'native fixture source','kind':'http','format':'windows_event'})['source']['id']
        with self.assertRaises(ValueError):
            self.app.joint_cases.create({**config, 'windows_source_ids':[native]})
        self.assertEqual(len(self.app.joint_cases.list()['watches']),1)

    def test_last_paired_ack_loss_can_resume_after_watch_is_exhausted(self):
        ident = self.create(maximum=2)
        self.advance(ident)
        self.advance(ident)
        self.review(ident,1)
        self.advance(ident)
        self.advance(ident)
        self.fail_phase_commit('review')
        self.manager.state['sessions'][ident]['next_due']=0
        self.manager.tick()  # end_delivery succeeds, paired acknowledgement fails
        self.assertEqual(self.manager.get(ident)['status'],'attention')
        self.review(ident,2)
        self.assertEqual(self.app.joint_cases.list()['watches'][0]['status'],'exhausted')
        self.manager.writer=private_write
        self.manager.control(ident,'resume')
        self.advance(ident)
        self.advance(ident)
        session=self.manager.get(ident)
        self.assertEqual(session['status'],'completed')
        self.assertEqual(session['auto_runs'],2)
        self.assertEqual(self.app.sources.get(session['source_id'])['stats']['parsed_records'],2)


if __name__ == "__main__":
    unittest.main()
