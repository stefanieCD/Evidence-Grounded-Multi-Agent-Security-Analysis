"""Source enrollment/telemetry fixtures; never claim a native Windows deployment."""
import copy
import io
import json
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch
import zipfile

from agentguard.server import create_server, private_write
from agentguard.sources import SourceManager, SourceError
from agentguard.windows_deployment import DeploymentManager, CHANNELS, validate_heartbeat
from tests.test_live_sources import windows_event


def heartbeat(sequence=1, **overrides):
    return {"collector_id": "a" * 32, "sequence": sequence, "collector_version": "0.13.0", "host": "fixture.example",
            "os": "Windows fixture", "status": "ok", "channels": {name: {"status": "ok", "accepted_events": 999,
            "last_read_utc": None, "last_accepted_utc": None, "last_record_id": 0, "last_error": None} for name in CHANNELS},
            "last_delivery_utc": None, "pending_events": 0, "pending_batch_id": None, "error_code": None, **overrides}


class WindowsEnrollmentStateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root, self.analyses = Path(self.temp.name), []
        self.sources = SourceManager(self.root, private_write, lambda result: self.analyses.append(copy.deepcopy(result)))
        created = self.sources.create({"name": "Native host fixture", "kind": "http"})
        self.identifier, self.token = created["source"]["id"], created["ingest_token"]
        self.app = SimpleNamespace(data_dir=self.root, sources=self.sources)
        self.deployment = DeploymentManager(self.app, private_write)

    def tearDown(self):
        self.sources.close()
        self.temp.cleanup()

    def test_health_source_scoped_separate_from_actual_event_evidence(self):
        with self.assertRaises(SourceError) as error:
            self.sources.heartbeat(self.identifier, "wrong", heartbeat())
        self.assertEqual(error.exception.status, 401)
        self.assertTrue(self.sources.heartbeat(self.identifier, self.token, heartbeat())["accepted"])
        public = self.sources.get(self.identifier)
        self.assertEqual(public["collector"]["connection"], "online")
        self.assertEqual(public["collector"]["reported"]["channels"]["Security"]["accepted_events"], 999)
        self.assertEqual(public["collector"]["observed_channels"], {})
        self.assertIsNone(public["collector"]["last_new_event_at"])
        self.assertEqual(public["stats"]["batches"], 0)
        self.assertEqual(self.analyses, [])
        self.assertEqual(self.sources.committed_windows_batches(), [])
        self.assertNotIn(self.token, json.dumps(public))

    def test_heartbeat_replay_does_not_refresh_server_time_or_first_seen(self):
        with patch("agentguard.sources.now", return_value="2026-10-01T00:00:00Z"):
            first = self.sources.heartbeat(self.identifier, self.token, heartbeat())
        with patch("agentguard.sources.now", return_value="2026-10-22T10:00:00Z"):
            duplicate = self.sources.heartbeat(self.identifier, self.token, heartbeat())
        self.assertTrue(duplicate["duplicate"])
        self.assertEqual(first["server_received_at"], duplicate["server_received_at"])
        health = self.sources.get(self.identifier)["collector"]
        self.assertEqual(health["connection"], "stale")
        self.assertEqual((health["heartbeat_count"], health["duplicate_heartbeats"]), (1, 1))
        self.assertEqual(health["first_seen_at"], first["server_received_at"])
        for altered in (heartbeat(status="degraded"), heartbeat(0)):
            with self.assertRaises(SourceError):
                self.sources.heartbeat(self.identifier, self.token, altered)
        self.sources.heartbeat(self.identifier, self.token, heartbeat(2))
        self.assertEqual(self.sources.get(self.identifier)["collector"]["first_seen_at"], first["server_received_at"])
        with self.assertRaises(SourceError):
            self.sources.heartbeat(self.identifier, self.token, heartbeat(1))

    def test_actual_channel_receipts_count_only_new_parsed_events_and_persist(self):
        self.sources.heartbeat(self.identifier, self.token, heartbeat())
        sysmon = {**windows_event(event_id=1, record_id=2), "Channel": CHANNELS[1], "Provider_Name": "Microsoft-Windows-Sysmon"}
        payload = {"batch_id": "native-fixture", "events": [windows_event(), sysmon]}
        self.sources.ingest(self.identifier, self.token, payload)
        before = self.sources.get(self.identifier)["collector"]
        self.assertEqual({c: h["accepted_events"] for c, h in before["observed_channels"].items()}, dict.fromkeys(CHANNELS, 1))
        self.assertEqual(before["observed_channels"]["Security"]["last_host"], "host.example")
        self.sources.ingest(self.identifier, self.token, payload)
        self.sources.ingest(self.identifier, self.token, {**payload, "batch_id": "redelivery"})
        self.assertEqual(self.sources.get(self.identifier)["collector"], before)
        self.assertEqual(len(self.analyses), 1)
        restored = SourceManager(self.root, private_write, lambda _: None)
        self.assertEqual(restored.recovery_notices, [])
        self.assertEqual(restored.get(self.identifier)["collector"], before)
        self.assertEqual(len(restored.committed_windows_batches()), 1)

    def test_unparsed_or_failed_events_do_not_claim_channel_success(self):
        self.sources.ingest(self.identifier, self.token, {"batch_id": "unparsed", "events": [{"EventID": 1}]})
        self.assertEqual(self.sources.get(self.identifier)["collector"]["observed_channels"], {})
        self.sources.analysis_sink = lambda _: (_ for _ in ()).throw(OSError("synthetic persistence failure"))
        with self.assertRaises(OSError):
            self.sources.ingest(self.identifier, self.token, {"batch_id": "failed", "events": [windows_event()]})
        self.assertIsNone(self.sources.get(self.identifier)["collector"]["last_new_event_at"])

    def test_naive_event_time_does_not_break_health_state_restart(self):
        event = {**windows_event(), "TimeCreated": "2026-10-21T09:00:00"}
        self.sources.ingest(self.identifier, self.token, {"batch_id": "naive-time", "events": [event]})
        restored = SourceManager(self.root, private_write, lambda _: None)
        self.assertEqual(restored.recovery_notices, [])
        self.assertIsNone(restored.get(self.identifier)["collector"]["observed_channels"]["Security"]["last_event_time"])

    def test_paused_source_can_report_health_without_accepting_events(self):
        self.sources.control(self.identifier, "pause")
        self.assertFalse(self.sources.heartbeat(self.identifier, self.token, heartbeat())["source_enabled"])
        with self.assertRaises(SourceError):
            self.sources.ingest(self.identifier, self.token, {"batch_id": "paused", "events": [windows_event()]})
        self.assertEqual(self.sources.get(self.identifier)["status"], "paused")

    def test_heartbeat_bounds_unknown_fields_and_nullable_times(self):
        bad = [heartbeat(api_key="forbidden"), heartbeat(sequence=True), heartbeat(pending_events=1000001),
               heartbeat(host="injected\nvalue"), heartbeat(status="healthy"), heartbeat(channels={"System": {"status": "ok"}})]
        invalid = heartbeat()
        invalid["channels"]["Security"]["last_read_utc"] = "2026-10-21T10:00:00"
        bad.append(invalid)
        for report in bad:
            with self.subTest(report=report), self.assertRaises(SourceError):
                validate_heartbeat(report)
        self.assertIsNone(validate_heartbeat(heartbeat())["last_delivery_utc"])

    def test_corrupt_saved_health_is_not_silently_loaded(self):
        self.sources.heartbeat(self.identifier, self.token, heartbeat())
        state = copy.deepcopy(self.sources.states[self.identifier])
        state["collector"]["reported"]["sequence"] = "1"
        private_write(self.root / "sources" / (self.identifier + ".json"), state)
        restored = SourceManager(self.root, private_write, lambda _: None)
        self.assertEqual(restored.list()["sources"], [])
        self.assertEqual(len(restored.recovery_notices), 1)

    def test_config_rejects_remote_http_secret_fields_and_unbounded_values(self):
        bad = [{"server_url": "http://192.0.2.1:8766"}, {"server_url": "https://server", "ingest_token": self.token},
               {"server_url": "http://localhost:8765"}, {"server_url": "https://u:p@server"}, {"server_url": "https://server/api"},
               {"server_url": "https://server", "channels": ["System"]}, {"server_url": "https://server", "poll_seconds": 1},
               {"server_url": "https://server", "server_certificate_sha256": "invalid"}]
        for data in bad:
            with self.subTest(data=data), self.assertRaises(SourceError):
                self.deployment.configure(self.identifier, data)
        self.assertFalse(self.deployment.get(self.identifier)["configured"])

    def test_public_bundle_contains_scripts_public_config_without_credentials(self):
        self.deployment.configure(self.identifier, {"server_url": "https://win-ingest.example:8766"})
        with zipfile.ZipFile(io.BytesIO(self.deployment.bundle(self.identifier))) as archive:
            self.assertEqual(json.loads(archive.read("config.json"))["endpoint"], "https://win-ingest.example:8766/api/sources/" + self.identifier + "/ingest")
            self.assertFalse(json.loads(archive.read("manifest.json"))["contains_credentials"])
            for name in archive.namelist():
                self.assertNotIn(self.token.encode(), archive.read(name))
            self.assertTrue({"windows-install.ps1", "windows-check.ps1"}.issubset(archive.namelist()))
        self.assertEqual(DeploymentManager(self.app, private_write).get(self.identifier)["config"], self.deployment.get(self.identifier)["config"])

    def test_missing_or_invalid_gateway_certificate_blocks_bundle(self):
        self.deployment.configure(self.identifier, {"server_url": "https://server.example", "server_certificate_sha256": "a" * 64})
        with self.assertRaises(SourceError) as error:
            self.deployment.bundle(self.identifier)
        self.assertEqual(error.exception.status, 409)
        self.app.ingest_gateway_public = {"certificate_pem": "invalid"}
        with self.assertRaises(SourceError):
            self.deployment.bundle(self.identifier)

    def test_corrupt_config_cannot_change_source_bound_heartbeat(self):
        self.deployment.configure(self.identifier, {"server_url": "http://127.0.0.1:8765"})
        path = self.root / "windows-deployments" / (self.identifier + ".json")
        saved = json.loads(path.read_text())
        saved["config"]["heartbeat_endpoint"] = "https://foreign.example/collect"
        private_write(path, saved)
        with self.assertRaises(SourceError):
            self.deployment.get(self.identifier)


class WindowsEnrollmentHttpTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.server = create_server(Path(self.temp.name), 0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = "http://127.0.0.1:" + str(self.server.server_port)
        self.csrf = self.request("/api/bootstrap")[1]["csrf_token"]
        _, created = self.request("/api/sources", {"name": "Windows host fixture", "kind": "http"}, csrf=True)
        self.identifier, self.token = created["source"]["id"], created["ingest_token"]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self.temp.cleanup()

    def request(self, path, data=None, csrf=False, token=None):
        headers = {"Content-Type": "application/json"}
        if csrf:
            headers["X-CSRF-Token"] = self.csrf
        if token:
            headers["Authorization"] = "Bearer " + token
        request = urllib.request.Request(self.base + path, data=json.dumps(data).encode() if data is not None else None, headers=headers)
        try:
            response = urllib.request.urlopen(request, timeout=10)
        except urllib.error.HTTPError as error:
            response = error
        raw = response.read()
        return response.status, json.loads(raw) if response.headers.get_content_type() == "application/json" else raw

    def test_admin_csrf_is_separate_from_source_heartbeat_token(self):
        path = "/api/sources/" + self.identifier
        self.assertEqual(self.request(path + "/heartbeat", heartbeat(), csrf=True)[0], 401)
        self.assertEqual(self.request(path + "/heartbeat", heartbeat(), token=self.token)[0], 200)
        config = {"server_url": "https://win-ingest.example:8766"}
        self.assertEqual(self.request(path + "/deployment", config, token=self.token)[0], 403)
        self.assertEqual(self.request(path + "/deployment", config, csrf=True)[0], 200)
        self.assertEqual(self.request(path + "/deployment.zip")[0], 200)
        self.assertEqual(self.request(path + "/deployment")[1]["config"]["channels"], list(CHANNELS))
        self.assertEqual(self.request("/api/sources")[1]["sources"][0]["collector"]["connection"], "online")

    def test_heartbeat_body_limit_and_ingest_observation(self):
        path = "/api/sources/" + self.identifier
        self.assertEqual(self.request(path + "/heartbeat", heartbeat(host="x" * 17000), token=self.token)[0], 400)
        self.assertEqual(self.request(path + "/ingest", {"batch_id": "http-event", "events": [windows_event()]}, token=self.token)[0], 200)
        health = self.request(path)[1]["collector"]
        self.assertEqual(health["observed_channels"]["Security"]["accepted_events"], 1)
        self.assertEqual(health["connection"], "never_seen")


if __name__ == "__main__":
    unittest.main()
