"""Independent source-state and real loopback HTTP tests, without model calls.

All files are temporary; all Windows events are synthetic JSON fixtures. These
tests do not read installed Windows channels or imply a Windows deployment.
"""
import copy
import json
import os
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

from agentguard.batch import verify_analysis
from agentguard.server import create_server, private_write
from agentguard.sources import SourceError, SourceManager


SYSLOG = "2026-10-21T09:00:00Z host sshd[12]: Failed password for alice from 192.0.2.1 port 2222 ssh2"


def windows_event(event_id=4625, record_id=1, second=0, **fields):
    return {"EventID": event_id, "Provider_Name": "Microsoft-Windows-Security-Auditing",
            "Channel": "Security", "Computer": "host.example",
            "TimeCreated": f"2026-10-21T09:00:{second:02d}.1234567Z", "EventRecordID": record_id,
            "EventData": {"TargetUserName": "alice", "TargetDomainName": "LAB",
                          "IpAddress": "192.0.2.1", "LogonType": "3", **fields}}


class LiveSourceStateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        self.store = self.root / "state"
        self.log = self.root / "auth.log"
        self.saved_analyses = []
        self.fail_write = False
        self.fail_sink = False
        self.manager = SourceManager(self.store, self.write, self.sink)

    def tearDown(self):
        self.manager.close()
        self.temp.cleanup()

    def write(self, path, value):
        if self.fail_write:
            raise OSError("synthetic state write failure")
        private_write(path, value)

    def sink(self, result):
        if self.fail_sink:
            raise OSError("synthetic analysis sink failure")
        self.saved_analyses.append(copy.deepcopy(result))

    def http_source(self, name="Synthetic Windows source"):
        result = self.manager.create({"kind": "http", "name": name, "format": "windows_event", "threshold": 2})
        return result["source"]["id"], result["ingest_token"]

    def file_source(self, text=SYSLOG + "\n", start="beginning", format="syslog"):
        self.log.write_text(text, encoding="utf-8")
        result = self.manager.create({"kind": "file", "name": "Temporary file source", "path": str(self.log),
                                      "format": format, "start_position": start, "threshold": 2})
        return result["source"]["id"]

    def ingest(self, identifier, token, batch="test-batch", events=None, **extra):
        return self.manager.ingest(identifier, token, {"batch_id": batch,
            "events": events if events is not None else [windows_event()], **extra})

    def assert_source_error(self, status, function, *args, **kwargs):
        with self.assertRaises(SourceError) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.status, status)
        return caught.exception

    def test_tokens_are_source_scoped_one_time_and_hashed_at_rest(self):
        first, first_token = self.http_source("first")
        second, second_token = self.http_source("second")
        self.assertTrue(self.manager.authenticate(first, first_token))
        self.assertFalse(self.manager.authenticate(second, first_token))
        self.assertFalse(self.manager.authenticate(first, second_token))
        self.assert_source_error(401, self.ingest, second, first_token)
        public = json.dumps([self.manager.list(), self.manager.get(first)])
        persisted = (self.store / "sources" / (first + ".json")).read_text()
        self.assertNotIn(first_token, public + persisted)
        self.assertNotIn("token_hash", public)
        self.assertIn("token_hash", persisted)

    def test_token_rotation_revokes_old_token_and_survives_restart(self):
        identifier, old = self.http_source()
        rotated = self.manager.control(identifier, "rotate-token")["ingest_token"]
        self.assertNotEqual(old, rotated)
        self.assertFalse(self.manager.authenticate(identifier, old))
        restarted = SourceManager(self.store, self.write, self.sink)
        self.assertFalse(restarted.authenticate(identifier, old))
        self.assertTrue(restarted.authenticate(identifier, rotated))
        self.assert_source_error(401, restarted.ingest, identifier, old, {"batch_id": "old", "events": [windows_event()]})

    def test_failed_rotation_does_not_revoke_existing_token(self):
        identifier, token = self.http_source()
        self.fail_write = True
        with self.assertRaises(OSError):
            self.manager.control(identifier, "rotate-token")
        self.assertTrue(self.manager.authenticate(identifier, token))

    def test_duplicate_batch_does_not_reanalyze_and_conflict_is_rejected(self):
        identifier, token = self.http_source()
        first = self.ingest(identifier, token)
        duplicate = self.ingest(identifier, token)
        self.assertTrue(first["accepted"])
        self.assertFalse(first["duplicate"])
        self.assertTrue(duplicate["duplicate"])
        self.assertEqual(first["analysis_id"], duplicate["analysis_id"])
        self.assertEqual(len(self.saved_analyses), 1)
        self.assert_source_error(409, self.ingest, identifier, token, events=[windows_event(4624)])
        state = self.manager.get(identifier)
        self.assertEqual(state["stats"]["received_lines"], 1)
        self.assertEqual(state["stats"]["duplicate_batches"], 1)
        self.assertEqual(state["buffer"]["records"], 1)

    def test_restart_retains_receipt_buffer_and_same_batch_ack(self):
        identifier, token = self.http_source()
        first = self.ingest(identifier, token)
        restarted = SourceManager(self.store, self.write, self.sink)
        second = restarted.ingest(identifier, token, {"batch_id": "test-batch", "events": [windows_event()]})
        self.assertTrue(second["duplicate"])
        self.assertEqual(first["analysis_id"], second["analysis_id"])
        self.assertEqual(len(self.saved_analyses), 1)
        self.assertEqual(restarted.get(identifier)["buffer"]["records"], 1)

    def test_pause_rejects_pending_http_batch_and_resume_accepts_it(self):
        identifier, token = self.http_source()
        self.manager.control(identifier, "pause")
        self.assert_source_error(409, self.ingest, identifier, token)
        self.assertEqual(self.manager.get(identifier)["stats"]["received_lines"], 0)
        self.manager.control(identifier, "resume")
        self.assertTrue(self.ingest(identifier, token)["accepted"])

    def test_sink_failure_does_not_create_receipt_or_advance_input(self):
        identifier, token = self.http_source()
        self.fail_sink = True
        with self.assertRaises(OSError):
            self.ingest(identifier, token)
        self.assertEqual(self.manager.get(identifier)["buffer"]["records"], 0)
        self.assertNotIn("test-batch", self.manager.states[identifier]["receipts"])
        self.fail_sink = False
        result = self.ingest(identifier, token)
        self.assertFalse(result["duplicate"])
        self.assertEqual(self.manager.get(identifier)["stats"]["received_lines"], 1)

    def test_writer_failure_does_not_ack_or_register_receipt(self):
        identifier, token = self.http_source()
        before = copy.deepcopy(self.manager.states[identifier])
        self.fail_write = True
        with self.assertRaises(OSError):
            self.ingest(identifier, token)
        self.assertEqual(self.manager.states[identifier], before)
        self.fail_write = False
        result = self.ingest(identifier, token)
        self.assertFalse(result["duplicate"])
        self.assertEqual(self.manager.get(identifier)["stats"]["received_lines"], 1)
        # At-least-once analysis is explicit: a sink write can precede a failed
        # source commit. Retrying must not pretend the first source was acked.
        self.assertEqual(len(self.saved_analyses), 2)

    def test_file_sink_failure_keeps_old_cursor_and_can_retry(self):
        identifier = self.file_source()
        before = copy.deepcopy(self.manager.get(identifier)["cursor"])
        self.fail_sink = True
        self.assert_source_error(400, self.manager.poll, identifier)
        self.assertEqual(self.manager.get(identifier)["cursor"], before)
        self.assertEqual(self.manager.get(identifier)["status"], "error")
        self.fail_sink = False
        result = self.manager.poll(identifier)
        self.assertEqual(result["source"]["stats"]["received_lines"], 1)
        self.assertEqual(result["source"]["status"], "active")

    def test_file_writer_failure_keeps_cursor_and_retry_does_not_duplicate_ring(self):
        identifier = self.file_source()
        before = copy.deepcopy(self.manager.get(identifier)["cursor"])
        self.fail_write = True
        with self.assertRaises(OSError):
            self.manager.poll(identifier)
        self.assertEqual(self.manager.get(identifier)["cursor"], before)
        self.fail_write = False
        self.manager.poll(identifier)
        self.assertEqual(self.manager.get(identifier)["buffer"]["records"], 1)

    def test_file_pause_partial_blank_append_and_restart(self):
        identifier = self.file_source("\n" + SYSLOG)
        first = self.manager.poll(identifier)
        self.assertIsNone(first["analysis_id"])
        self.assertEqual(first["source"]["stats"]["blank_lines"], 1)
        self.assertEqual(first["source"]["cursor"]["offset"], 1)
        self.assertEqual(len(self.saved_analyses), 0)
        self.manager.control(identifier, "pause")
        with self.log.open("a", encoding="utf-8") as stream:
            stream.write("\n")
        self.assert_source_error(409, self.manager.poll, identifier)
        self.manager.control(identifier, "resume")
        restarted = SourceManager(self.store, self.write, self.sink)
        result = restarted.poll(identifier)
        self.assertEqual(result["source"]["stats"]["received_lines"], 2)
        self.assertEqual(result["source"]["stats"]["parsed_records"], 1)
        self.assertEqual(result["source"]["stats"]["blank_lines"], 1)
        self.assertEqual(result["source"]["buffer"]["records"], 1)

    def test_file_rotation_is_visible_and_origin_ids_remain_unique(self):
        identifier = self.file_source()
        self.manager.poll(identifier)
        self.log.rename(self.root / "auth.old")
        self.log.write_text(SYSLOG.replace("09:00:00", "09:00:01") + "\n", encoding="utf-8")
        result = self.manager.poll(identifier)
        self.assertEqual(result["source"]["stats"]["rotations"], 1)
        self.assertTrue(any(item["code"] == "rotation" for item in result["source"]["notices"]))
        origins = [row["origin_id"] for row in result["source"]["recent_events"]]
        self.assertEqual(len(origins), len(set(origins)))
        self.assertEqual(result["source"]["cursor"]["generation"], 1)

    def test_two_batches_form_windows_failure_to_success_sequence(self):
        identifier, token = self.http_source()
        self.ingest(identifier, token, "failures", [windows_event(4625, 1, 0), windows_event(4625, 2, 1)])
        self.assertFalse([a for a in self.manager.get(identifier)["alerts"] if a["rule_id"] == "win_fail_then_success"])
        self.ingest(identifier, token, "success", [windows_event(4624, 3, 2)])
        state = self.manager.get(identifier)
        matching = [a for a in state["alerts"] if a["rule_id"] == "win_fail_then_success"]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0]["match_count"], 3)
        self.assertEqual(len(set(matching[0]["origin_ids"])), 3)
        result = self.saved_analyses[-1]
        self.assertTrue(verify_analysis(result)["valid"])
        origins = result["provenance"]["collection"]["origins"]
        self.assertEqual([row["publisher_batch_id"] for row in origins], ["failures", "failures", "success"])
        self.ingest(identifier, token, "later", [windows_event(4634, 4, 3)])
        self.assertEqual(len([a for a in self.manager.get(identifier)["alerts"] if a["rule_id"] == "win_fail_then_success"]), 1)

    def test_collector_notice_only_batch_is_acknowledged_without_analysis(self):
        identifier, token = self.http_source()
        result = self.ingest(identifier, token, "collector-status", [], notices=[{"code": "channel_access_denied", "message": "Synthetic read denied"}])
        self.assertTrue(result["accepted"])
        self.assertIsNone(result["analysis_id"])
        self.assertEqual(self.saved_analyses, [])
        self.assertEqual(self.manager.get(identifier)["notices"][-1]["origin"], "collector_reported")

    def test_new_batch_larger_than_retention_window_is_not_partially_acked(self):
        identifier, token = self.http_source()
        events = [windows_event(4625, number + 1, number % 60, Details="x" * 3000) for number in range(180)]
        self.assert_source_error(413, self.ingest, identifier, token, "oversized-window", events)
        self.assertEqual(self.manager.get(identifier)["stats"]["received_lines"], 0)
        self.assertFalse(self.manager.states[identifier]["receipts"])
        self.assertFalse(self.saved_analyses)

    def test_file_inside_private_store_is_rejected_at_creation(self):
        self.store.mkdir()
        private = self.store / "events.log"
        private.write_text(SYSLOG + "\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.manager.create({"kind": "file", "name": "not allowed", "format": "syslog", "path": str(private)})
        self.assertFalse(self.manager.list()["sources"])

    def test_incomplete_persisted_source_is_skipped_without_hiding_valid_source(self):
        identifier, token = self.http_source()
        invalid_id = "a" * 16 if identifier != "a" * 16 else "b" * 16
        invalid = self.store / "sources" / (invalid_id + ".json")
        raw = json.dumps({"id": invalid_id}).encode("utf-8")
        invalid.write_bytes(raw)
        restarted = SourceManager(self.store, self.write, self.sink)
        result = restarted.list()
        self.assertEqual([source["id"] for source in result["sources"]], [identifier])
        self.assertTrue(restarted.authenticate(identifier, token))
        self.assertTrue(any(n["code"] == "invalid_source_state" for n in restarted.recovery_notices))
        self.assertEqual(invalid.read_bytes(), raw)

    def test_unexpected_one_source_failure_does_not_stop_other_source_polling(self):
        failed_id = self.file_source()
        healthy_log = self.root / "healthy.log"
        healthy_log.write_text(SYSLOG + "\n", encoding="utf-8")
        healthy = self.manager.create({"kind": "file", "name": "healthy source", "format": "syslog",
                                       "path": str(healthy_log), "start_position": "beginning"})["source"]["id"]
        processed = threading.Event()

        def isolated_sink(result):
            if result["provenance"]["collection"]["source_id"] == failed_id:
                raise RuntimeError("synthetic-sensitive-diagnostic")
            self.saved_analyses.append(copy.deepcopy(result))
            processed.set()

        self.manager.analysis_sink = isolated_sink
        with patch("agentguard.sources.POLL_SECONDS", 0.01):
            try:
                self.manager.start()
                self.assertTrue(processed.wait(2), "unrelated source was stranded by the first failure")
                self.assertTrue(self.manager.worker.is_alive())
            finally:
                self.manager.close()
        failed = self.manager.get(failed_id)
        self.assertEqual(failed["status"], "error")
        self.assertEqual(failed["cursor"]["offset"], 0)
        self.assertNotIn("synthetic-sensitive-diagnostic", json.dumps(failed))
        self.assertGreater(self.manager.get(healthy)["cursor"]["offset"], 0)


class LiveSourceHTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.env_patch = patch.dict(os.environ, {"AGENTGUARD_BASE_URL": "", "AGENTGUARD_MODEL": "", "AGENTGUARD_API_KEY": ""})
        self.env_patch.start()
        self.server = create_server(Path(self.temp.name).resolve(), 0)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.csrf = self.request("/api/bootstrap")[1]["csrf_token"]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)
        self.env_patch.stop()
        self.temp.cleanup()

    def request(self, path, payload=None, *, csrf=False, bearer=None, headers=None):
        merged = {"Content-Type": "application/json", **(headers or {})}
        if csrf:
            merged["X-CSRF-Token"] = self.csrf
        if bearer is not None:
            merged["Authorization"] = "Bearer " + bearer
        request = urllib.request.Request(self.base + path, headers=merged,
                    data=None if payload is None else json.dumps(payload).encode("utf-8"))
        try:
            response = urllib.request.urlopen(request, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, json.loads(response.read())

    def source(self):
        status, result = self.request("/api/sources", {"name": "HTTP fixture", "kind": "http", "threshold": 2}, csrf=True)
        self.assertEqual(status, 201)
        return result["source"]["id"], result["ingest_token"]

    def test_management_csrf_and_ingest_source_token_are_separate(self):
        self.assertEqual(self.request("/api/sources", {"name": "bad", "kind": "http"})[0], 403)
        identifier, token = self.source()
        path = "/api/sources/" + identifier + "/ingest"
        payload = {"batch_id": "first", "events": [windows_event()]}
        self.assertEqual(self.request(path, payload, csrf=True)[0], 401)
        self.assertEqual(self.request(path, payload, bearer=token, headers={"Origin": "https://example.invalid"})[0], 403)
        status, result = self.request(path, payload, bearer=token)
        self.assertEqual(status, 200)
        self.assertTrue(result["accepted"])
        self.assertEqual(self.request("/api/sources/" + identifier + "/pause", {}, bearer=token)[0], 403)
        self.assertEqual(self.request("/api/sources/" + identifier + "/pause", {}, csrf=True)[0], 200)
        self.assertEqual(self.request(path, {**payload, "batch_id": "paused"}, bearer=token)[0], 409)

    def test_http_duplicate_conflict_rotation_and_no_public_token_leak(self):
        identifier, token = self.source()
        path = "/api/sources/" + identifier + "/ingest"
        payload = {"batch_id": "stable", "events": [windows_event()]}
        first = self.request(path, payload, bearer=token)
        self.assertEqual(first[0], 200)
        duplicate = self.request(path, payload, bearer=token)
        self.assertTrue(duplicate[1]["duplicate"])
        self.assertEqual(self.request(path, {**payload, "events": [windows_event(4624)]}, bearer=token)[0], 409)
        rotated = self.request("/api/sources/" + identifier + "/rotate-token", {}, csrf=True)[1]["ingest_token"]
        self.assertEqual(self.request(path, payload, bearer=token)[0], 401)
        self.assertEqual(self.request(path, payload, bearer=rotated)[0], 200)
        public = json.dumps(self.request("/api/sources/" + identifier)[1])
        self.assertNotIn(token, public)
        self.assertNotIn(rotated, public)
        self.assertNotIn("token_hash", public)

    def test_http_sink_and_writer_failures_never_ack(self):
        identifier, token = self.source()
        path = "/api/sources/" + identifier + "/ingest"
        payload = {"batch_id": "retry", "events": [windows_event()]}
        with patch.object(self.server.app.sources, "analysis_sink", side_effect=OSError("synthetic disk error")):
            status, response = self.request(path, payload, bearer=token)
            self.assertEqual(status, 500)
            self.assertNotIn("accepted", response)
        with patch.object(self.server.app.sources, "writer", side_effect=OSError("synthetic state error")):
            status, response = self.request(path, payload, bearer=token)
            self.assertEqual(status, 500)
            self.assertNotIn("accepted", response)
        state = self.request("/api/sources/" + identifier)[1]
        self.assertEqual(state["stats"]["received_lines"], 0)
        status, response = self.request(path, payload, bearer=token)
        self.assertEqual(status, 200)
        self.assertFalse(response["duplicate"])

    def test_storage_quota_returns_507_preserves_existing_evidence_and_no_receipt(self):
        identifier, token = self.source()
        path = "/api/sources/" + identifier + "/ingest"
        first = self.request(path, {"batch_id": "before-quota", "events": [windows_event()]}, bearer=token)
        self.assertEqual(first[0], 200)
        existing = self.server.app.data_dir / "analyses" / (first[1]["analysis_id"] + ".json")
        original = existing.read_bytes()
        payload = {"batch_id": "after-quota", "events": [windows_event(4624, 2, 1)]}
        with patch("agentguard.server.MAX_INGEST_STORE_BYTES", 0):
            status, result = self.request(path, payload, bearer=token)
        self.assertEqual(status, 507)
        self.assertNotIn("accepted", result)
        self.assertEqual(existing.read_bytes(), original)
        source = self.server.app.sources.states[identifier]
        self.assertNotIn("after-quota", source["receipts"])
        self.assertEqual(source["stats"]["received_lines"], 1)
        self.assertEqual(source["status"], "error")
        self.assertIsNotNone(source["last_error"])
        self.assertEqual(self.request(path, payload, bearer=token)[0], 200)

    def test_free_space_reserve_returns_507_without_ack_or_analysis_file(self):
        identifier, token = self.source()
        path = "/api/sources/" + identifier + "/ingest"
        payload = {"batch_id": "low-space", "events": [windows_event()]}
        with patch("agentguard.server.shutil.disk_usage", return_value=SimpleNamespace(free=63 * 1024 * 1024)):
            status, result = self.request(path, payload, bearer=token)
        self.assertEqual(status, 507)
        self.assertNotIn("accepted", result)
        self.assertFalse(self.server.app.sources.states[identifier]["receipts"])
        self.assertFalse(list((self.server.app.data_dir / "analyses").glob("*.json")))

    def test_unexpected_processing_failure_returns_redacted_503_without_ack(self):
        identifier, token = self.source()
        path = "/api/sources/" + identifier + "/ingest"
        payload = {"batch_id": "unexpected-error", "events": [windows_event()]}
        with patch.object(self.server.app.sources, "analysis_sink", side_effect=RuntimeError("synthetic-sensitive-diagnostic")):
            status, result = self.request(path, payload, bearer=token)
        self.assertEqual(status, 503)
        self.assertNotIn("accepted", result)
        self.assertNotIn("synthetic-sensitive-diagnostic", json.dumps(result))
        state = self.request("/api/sources/" + identifier)[1]
        self.assertEqual(state["status"], "error")
        self.assertEqual(state["stats"]["received_lines"], 0)
        self.assertNotIn("synthetic-sensitive-diagnostic", json.dumps(state))
        self.assertEqual(self.request(path, payload, bearer=token)[0], 200)


if __name__ == "__main__":
    unittest.main()
