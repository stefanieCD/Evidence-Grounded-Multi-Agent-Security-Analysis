"""Real TLS requests through the collector-only listener; no external models."""
import json
from pathlib import Path
import ssl
import tempfile
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

from agentguard.ingest_gateway import IngestGateway, literal_ip, prepare_certificate, validate_certificate
from tests import test_live_case_http


class WindowsTLSFlowTests(test_live_case_http.LiveCaseHTTPTests):
    @classmethod
    def setUpClass(cls):
        cls.cert_dir = tempfile.TemporaryDirectory()
        cls.cert, cls.key = prepare_certificate(cls.cert_dir.name, "127.0.0.1")
        cls.context = ssl.create_default_context(cafile=str(cls.cert))

    @classmethod
    def tearDownClass(cls):
        cls.cert_dir.cleanup()

    def setUp(self):
        super().setUp()
        self.gateway = IngestGateway(self.server.app, "127.0.0.1", 0, ["127.0.0.1"], self.cert, self.key)
        self.gateway.start()
        self.gateway_url = self.server.app.ingest_gateway_public["server_url"]

    def tearDown(self):
        self.gateway.close()
        super().tearDown()

    def gateway_fetch(self, path, body=None, token=None, headers=None):
        values = {"Content-Type": "application/json", **(headers or {})}
        if token:
            values["Authorization"] = "Bearer " + token
        request = urllib.request.Request(self.gateway_url + path, data=None if body is None else json.dumps(body).encode(), headers=values)
        try:
            response = urllib.request.urlopen(request, context=self.context, timeout=10)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, json.load(response)

    def fetch(self, path, body=None, *, csrf=True, bearer=None):
        if hasattr(self, "gateway_url") and path.endswith(("/ingest", "/heartbeat")):
            return self.gateway_fetch(path, body, bearer)
        return super().fetch(path, body, csrf=csrf, bearer=bearer)

    def test_gateway_cannot_reach_administration_or_use_workbench_token(self):
        self.assertEqual(self.gateway_fetch("/health")[0], 200)
        for path in ("/api/bootstrap", "/api/settings", "/api/sources", "/api/runs", "/api/live-cases"):
            self.assertEqual(self.gateway_fetch(path)[0], 404)
            self.assertEqual(self.gateway_fetch(path, {}, self.bearer)[0], 404)
        path = "/api/sources/" + self.sid + "/ingest"
        self.assertEqual(self.gateway_fetch(path, {}, self.csrf)[0], 403)
        self.assertEqual(self.gateway_fetch(path + "?x=1", {}, self.bearer)[0], 404)
        self.assertEqual(self.gateway_fetch("/health", headers={"Host": "example.com"})[0], 403)
        self.assertEqual(self.gateway_fetch("/health", headers={"Origin": "https://example.com"})[0], 403)
        self.assertEqual(self.gateway_fetch(path, {}, self.bearer, {"Transfer-Encoding": "chunked"})[0], 400)
        self.assertEqual(self.gateway_fetch(path, {}, self.bearer, {"Content-Type": "text/plain"})[0], 415)

    def test_heartbeat_transport_and_deployment_bundle_have_no_credentials(self):
        path = "/api/sources/" + self.sid + "/heartbeat"
        payload = {"collector_id": "a"*32, "sequence": 1, "collector_version": "test-native-transport",
                   "host": "WINDOWS-TEST", "status": "ok", "channels": {"Security": {"status": "ok"}}}
        self.assertEqual(self.gateway_fetch(path, payload, self.bearer)[0], 200)
        first = self.server.app.sources.get(self.sid)["collector"]
        self.assertEqual(first["connection"], "online")
        self.assertIsNone(first["last_new_event_at"])
        self.assertEqual(self.gateway_fetch(path, payload, self.bearer)[0], 200)
        repeated = self.server.app.sources.get(self.sid)["collector"]
        self.assertEqual(first["server_received_at"], repeated["server_received_at"])
        public = self.server.app.ingest_gateway_public
        manager = self.server.app.windows_deployment
        manager.configure(self.sid, {"server_url": self.gateway_url, "server_certificate_sha256": public["certificate_sha256"]})
        archive = manager.bundle(self.sid)
        import io
        import zipfile
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            content = b"\n".join(bundle.read(name) for name in bundle.namelist())
            self.assertTrue(any("certificate" in name for name in bundle.namelist()))
            self.assertNotIn(self.bearer.encode(), content)
            self.assertNotIn(self.key.read_bytes(), content)
            self.assertNotIn(b"BEGIN PRIVATE KEY", content)

    def test_unknown_ca_and_unlisted_peer_are_rejected(self):
        with self.assertRaises(urllib.error.URLError):
            urllib.request.urlopen(self.gateway_url + "/health", timeout=3)
        other = IngestGateway(self.server.app, "127.0.0.1", 0, ["127.0.0.2"], self.cert, self.key)
        other.start()
        try:
            with self.assertRaises((urllib.error.URLError, OSError)):
                urllib.request.urlopen("https://127.0.0.1:" + str(other.server_port) + "/health", context=self.context, timeout=3)
        finally:
            other.close()


class GatewayConfigTests(unittest.TestCase):
    def test_expired_or_wrong_host_certificate_is_rejected_before_listening(self):
        with tempfile.TemporaryDirectory() as folder:
            cert, key = prepare_certificate(folder, "127.0.0.1")
            validate_certificate(cert, "127.0.0.1")
            with self.assertRaises(ValueError):
                validate_certificate(cert, "127.0.0.2")
            with patch("agentguard.ingest_gateway.time.time", return_value=0), self.assertRaises(ValueError):
                validate_certificate(cert, "127.0.0.1")
            with patch("agentguard.ingest_gateway.time.time", return_value=9999999999), self.assertRaises(ValueError):
                validate_certificate(cert, "127.0.0.1")

    def test_no_wildcard_address_or_subnet_allowlist(self):
        for address in ("0.0.0.0", "::", "example.com", "10.2.0.0/16", "224.0.0.1", "127.0.0.1\n"):
            with self.assertRaises(ValueError):
                literal_ip(address)

    def test_certificate_identity_survives_restart_and_partial_loss_is_explicit(self):
        with tempfile.TemporaryDirectory() as folder:
            cert, key = prepare_certificate(folder, "127.0.0.1")
            original = cert.read_bytes()
            again, _ = prepare_certificate(folder, "127.0.0.1")
            self.assertEqual(again.read_bytes(), original)
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)
            key.unlink()
            with self.assertRaises(ValueError):
                prepare_certificate(folder, "127.0.0.1")


if __name__ == "__main__":
    unittest.main()
