"""Pinned upstream captures: provenance binding plus real loopback failures.

The socket test uses original public events through the native collector wire
protocol. It does not assert a Windows host was deployed. Public replay source
attribution is separately verified through its internal validated entry point.
"""
from copy import deepcopy
import http.client
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
import urllib.request
from unittest.mock import patch

from agentguard.batch import verify_analysis
from agentguard.public_data import load_dataset
from agentguard.server import Handler, create_server, private_write
from agentguard.sources import SourceError, SourceManager
from agentguard.windows_deployment import DeploymentManager


class PublicSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dataset = load_dataset("otrf-netsh-firewall")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.saved = []
        self.manager = SourceManager(Path(self.tmp.name), private_write, self.saved.append)
        self.addCleanup(self.manager.close)
        self.metadata = deepcopy(self.dataset["metadata"])
        self.rows = deepcopy(self.dataset["records"][:3])
        self.sid, self.token = "a" * 16, "reserved-public-token-with-40-characters-123"
        self.config = {"kind": "http", "format": "windows_event", "name": "Pinned OTRF provenance test"}
        self.manager.create_public(self.config, self.metadata, source_id=self.sid, token=self.token)

    def deliver(self, batch="first", rows=None):
        rows = self.rows if rows is None else rows
        return self.manager.ingest_public(self.sid, self.token,
            {"batch_id": batch, "events": [r["event"] for r in rows]},
            [r["origin"] for r in rows], self.metadata)

    def test_reserved_identity_is_idempotent_and_rejects_foreign_binding(self):
        again = self.manager.create_public(self.config, self.metadata, source_id=self.sid, token=self.token)
        self.assertEqual(again["source"]["id"], self.sid)
        self.assertEqual(len(self.manager.states), 1)
        with self.assertRaises(SourceError):
            self.manager.create_public(self.config, self.metadata, source_id=self.sid, token="x" * 40)
        altered = {**self.metadata, "title": "forged"}
        with self.assertRaises(SourceError):
            self.manager.create_public(self.config, altered)

    def test_each_sealed_record_keeps_verified_original_and_arrival_times(self):
        receipt = self.deliver()
        self.assertEqual(receipt["new_records"], 3)
        sealed = self.saved[0]
        self.assertTrue(verify_analysis(sealed)["valid"])
        collection = sealed["provenance"]["collection"]
        self.assertEqual(collection["input_kind"], "public_replay")
        for origin, row in zip(collection["origins"], self.rows):
            self.assertEqual(origin["public_dataset"], row["origin"])
            self.assertNotEqual(origin["received_at"], row["event"]["TimeCreated"])
        self.assertEqual([json.loads(x)["TimeCreated"] for x in sealed["input_text"].splitlines()],
                         [r["event"]["TimeCreated"] for r in self.rows])
        altered = deepcopy(sealed)
        altered["provenance"]["collection"]["origins"][0]["public_dataset"]["source_record"] += 1
        self.assertFalse(verify_analysis(altered)["valid"])

    def test_modified_event_or_origin_is_not_accepted(self):
        for field in ("event", "origin"):
            with self.subTest(field=field):
                rows = deepcopy(self.rows)
                if field == "event":
                    rows[0][field]["Computer"] = "modified.invalid"
                else:
                    rows[0][field]["original_record_sha256"] = "0" * 64
                with self.assertRaises(SourceError):
                    self.deliver(rows=rows)
        self.assertEqual(self.saved, [])
        self.assertEqual(self.manager.states[self.sid]["receipts"], {})

    def test_receipt_and_record_deduplication_survive_restart(self):
        first = self.deliver()
        restarted = SourceManager(Path(self.tmp.name), private_write, self.saved.append)
        self.addCleanup(restarted.close)
        self.manager = restarted
        self.assertEqual(restarted.get(self.sid)["input_kind"], "public_replay")
        self.assertTrue(self.deliver()["duplicate"])
        self.assertEqual(self.deliver()["analysis_id"], first["analysis_id"])
        renamed = self.deliver("renamed")
        self.assertEqual(renamed["duplicate_records"], 3)
        self.assertIsNone(renamed["analysis_id"])
        self.assertEqual(len(self.saved), 1)
        public = json.dumps(restarted.list())
        self.assertNotIn(self.token, public)

    def test_replay_cannot_impersonate_native_collector_or_accept_unverified_wire_data(self):
        with self.assertRaises(SourceError) as caught:
            self.manager.ingest(self.sid, self.token, {"batch_id": "wire", "events": [self.rows[0]["event"]]})
        self.assertEqual(caught.exception.status, 403)
        from types import SimpleNamespace
        app = SimpleNamespace(sources=self.manager, data_dir=Path(self.tmp.name))
        deployment = DeploymentManager(app, private_write)
        with self.assertRaises(SourceError):
            deployment._source(self.sid)
        heartbeat = {"collector_id": "a" * 32, "sequence": 1, "collector_version": "test", "host": "fake",
                     "status": "ok", "channels": {"Security": {"status": "ok"}}}
        with self.assertRaises(SourceError) as caught:
            self.manager.heartbeat(self.sid, self.token, heartbeat)
        self.assertEqual(caught.exception.status, 403)


class PublicCaptureSocketRecoveryTests(unittest.TestCase):
    def test_real_socket_ack_loss_then_server_restart_reuses_receipt(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ,
                {"AGENTGUARD_BASE_URL": "", "AGENTGUARD_MODEL": "", "AGENTGUARD_API_KEY": ""}), \
                patch("agentguard.multi_agent.call_model", side_effect=AssertionError("no paid calls")) as model:
            server = create_server(directory, 0)
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
            thread.start()
            def stop():
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)
            created = server.app.sources.create({"name": "Original capture socket transport test", "kind": "http", "format": "windows_event"})
            sid, token = created["source"]["id"], created["ingest_token"]
            event = load_dataset("splunk-sysmon-account")["records"][0]["event"]
            body = {"batch_id": "socket-ack-loss", "events": [event]}
            def post():
                request = urllib.request.Request("http://127.0.0.1:%s/api/sources/%s/ingest" % (server.server_port, sid),
                    data=json.dumps(body).encode(), headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
                with urllib.request.urlopen(request, timeout=8) as response:
                    return json.load(response)
            original_send = Handler.send
            def lose_ack(handler, status, data, *args, **kwargs):
                if handler.path.endswith("/ingest") and isinstance(data, dict) and data.get("accepted"):
                    handler.close_connection = True
                    handler.connection.shutdown(socket.SHUT_RDWR)
                    handler.connection.close()
                    return
                return original_send(handler, status, data, *args, **kwargs)
            try:
                with patch.object(Handler, "send", lose_ack):
                    with self.assertRaises((http.client.RemoteDisconnected, ConnectionResetError)):
                        post()
                first_id = server.app.sources.states[sid]["receipts"][body["batch_id"]]["analysis_id"]
                self.assertEqual(len(server.app.analyses), 1)
            finally:
                stop()
            server = create_server(directory, 0)
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
            thread.start()
            try:
                receipt = post()
                self.assertTrue(receipt["duplicate"])
                self.assertEqual(receipt["analysis_id"], first_id)
                body["batch_id"] = "same-record-new-envelope"
                self.assertEqual(post()["duplicate_records"], 1)
                self.assertEqual(len(server.app.analyses), 1)
                self.assertEqual(server.app.sources.get(sid)["buffer"]["records"], 1)
                self.assertEqual(server.app.list_runs(), [])
                model.assert_not_called()
            finally:
                stop()


if __name__ == "__main__":
    unittest.main()
