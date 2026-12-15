"""Loopback API tests for external alerts; no model or external network."""
import json
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from agentguard.server import create_server


class AlertWorkbenchHTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.server = create_server(Path(self.temp.name), 0)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.csrf = self.fetch("/api/bootstrap")[1]["csrf_token"]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temp.cleanup()

    def fetch(self, path, data=None, headers=None, csrf=True):
        request_headers = {"Accept": "application/json", **(headers or {})}
        body = None
        if data is not None:
            request_headers["Content-Type"] = "application/json"
            if csrf:
                request_headers["X-CSRF-Token"] = self.csrf
            body = json.dumps(data).encode()
        request = urllib.request.Request(self.base + path, headers=request_headers, data=body)
        try:
            response = urllib.request.urlopen(request, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, json.loads(response.read())

    @staticmethod
    def alert():
        return {
            "external_id": "sensor-1",
            "producer": "mature-sensor",
            "title": "Modbus write assertion",
            "severity": "high",
            "observed_at": "2026-11-04T01:00:00Z",
            "src_ip": "192.0.2.10",
            "dst_ip": "192.0.2.20",
            "protocol": "modbus_tcp",
            "modbus": {"function_code": 16, "unit_id": 1, "address": 10, "quantity": 2},
        }

    def test_authenticated_external_alert_then_csrf_review(self):
        self.assertEqual(self.fetch("/api/alerts/ingest", self.alert(), csrf=False)[0], 401)
        status, rotated = self.fetch("/api/alerts/rotate-token", {})
        self.assertEqual(status, 200)
        token = rotated["ingest_token"]

        status, created = self.fetch(
            "/api/alerts/ingest", self.alert(),
            headers={"Authorization": "Bearer " + token}, csrf=False,
        )
        self.assertEqual(status, 201)
        self.assertFalse(created["duplicate"])
        identifier = created["alert"]["id"]

        status, reviewed = self.fetch("/api/alerts/" + identifier + "/investigate", {})
        self.assertEqual(status, 200)
        self.assertEqual(reviewed["status"], "advised")
        self.assertFalse(reviewed["review"]["roles"]["critic_agent"]["checks"]["model_used"])
        self.assertEqual(self.fetch("/api/alerts/" + identifier)[1]["input_sha256"], created["alert"]["input_sha256"])

    def test_asset_graph_and_bounded_sample_routes(self):
        status, asset = self.fetch("/api/assets", {
            "name": "PLC", "kind": "controller", "addresses": ["192.0.2.30"],
            "zone": "test", "criticality": "high", "protocols": ["modbus_tcp"],
        })
        self.assertEqual(status, 201)
        graph = self.fetch("/api/assets/graph")[1]
        self.assertEqual(graph["nodes"][0]["asset_id"], asset["id"])
        catalog = self.fetch("/api/alert-workbench/samples")[1]
        self.assertEqual(len(catalog["scenarios"]), 3)
        status, sample = self.fetch("/api/alert-workbench/samples/authorized_read", {})
        self.assertEqual(status, 201)
        self.assertEqual(sample["alert"]["status"], "advised")

    def test_soc_demo_triage_intel_and_graph_routes(self):
        status, triage = self.fetch("/api/alert-workbench/soc-demo", {})
        self.assertEqual(status, 201)
        self.assertTrue(triage["attack_chains"])
        self.assertEqual(self.fetch("/api/alert-workbench/triage")[1]["summary"], triage["summary"])
        status, report = self.fetch("/api/intel", {"title": "t", "text": "C2 198.51.100.7 T1071"})
        self.assertEqual(status, 201)
        self.assertEqual(self.fetch("/api/intel/" + report["id"])[1]["text_sha256"], report["text_sha256"])
        self.assertEqual(len(self.fetch("/api/intel")[1]["reports"]), 2)
        self.assertIn("incident", self.fetch("/api/threat-graph")[1]["counts"]["by_kind"])
        incident = triage["incidents"][0]["id"]
        status, labeled = self.fetch("/api/incidents/" + incident + "/label", {"label": "false_positive"})
        self.assertEqual(status, 200)
        self.assertEqual(next(r for r in labeled["incidents"] if r["id"] == incident)["feedback"], 0)
        self.assertEqual(self.fetch("/api/incidents/" + incident + "/label", {"label": "x"})[0], 400)

    def test_peer_registration_is_directional_and_rejects_stale_updates(self):
        source, target = [self.fetch("/api/assets", {"name": name, "kind":"device", "zone":"lab",
                               "note":"keep", "addresses":[ip]})[1]
                          for name,ip in (("left","192.0.2.100"),("right","192.0.2.101"))]
        url = "/api/assets/" + source["id"] + "/peers"
        body = {"previous": [], "authorized_peers": [target["id"]]}
        self.assertEqual(self.fetch(url,body,csrf=False)[0],403)
        self.assertEqual(self.fetch(url,{**body, "authorized_peers":[{}]})[0],400)
        self.assertEqual(self.fetch(url,{**body, "authorized_peers":[source["id"]]})[0],400)
        status, updated = self.fetch(url,body)
        self.assertEqual(status,200)
        self.assertEqual(updated["note"],"keep")
        self.assertEqual(self.fetch(url,body)[0],409)
        self.assertEqual(len(self.fetch("/api/assets/graph")[1]["edges"]),1)
        self.assertEqual(self.fetch(url,{"previous":[target["id"]], "authorized_peers":[]})[0],200)
        self.assertEqual(self.fetch("/api/assets/graph")[1]["edges"],[])

    def test_workbench_static_assets_are_served(self):
        for path in ("/static/alert-workbench.js", "/static/alert-workbench.css"):
            with urllib.request.urlopen(self.base + path, timeout=5) as response:
                self.assertEqual(response.status, 200)
                self.assertTrue(response.read())

    def test_gateway_flow_and_analyst_endpoints_require_csrf_and_current_evidence(self):
        demo = "/api/alert-workbench/gateway-demo"
        self.assertEqual(self.fetch(demo, {"stage":"alert"}, csrf=False)[0],403)
        self.assertEqual(self.fetch(demo, {"stage":"bad"})[0],400)
        receipt = self.fetch(demo, {"stage":"alert"})[1]
        base = "/api/alerts/" + receipt["first_alert_id"]
        status, first = self.fetch(base)
        self.assertEqual(status,200)
        self.assertEqual(self.fetch(base+"/flow-review", {})[0],409)
        self.assertEqual(self.fetch(base+"/investigate", {})[0],200)
        decision = {"note":"等候独立会话", "action":"waiting", "evidence_id":receipt["analysis_id"], "revision":0}
        self.assertEqual(self.fetch(base+"/decisions", decision, csrf=False)[0],403)
        self.assertEqual(self.fetch(base+"/decisions", decision)[0],200)
        status, updated = self.fetch(demo, {"stage":"session"})
        self.assertEqual(updated["supplemented"],1)
        self.assertEqual(self.fetch(base+"/decisions",decision)[0],409)
        self.assertEqual(self.fetch(base+"/flow-review", {"mode":"api"})[0],400)
        self.assertEqual(self.fetch(base+"/flow-review", {}, csrf=False)[0],403)
        status, exported = self.fetch(base+"/export")
        self.assertEqual(status,200)
        self.assertEqual(exported["alert"]["input_sha256"],first["input_sha256"])
        self.assertTrue(self.fetch("/api/verify", {"bundle":exported})[1]["valid"])
        exported["alert"]["decisions"][0]["note"] = "different"
        self.assertFalse(self.fetch("/api/verify", {"bundle":exported})[1]["valid"])

    def test_snapshot_and_lightweight_change_feed(self):
        before = self.fetch("/api/alert-workbench/changes")[1]
        self.assertNotIn("alerts", before)
        self.fetch("/api/alert-workbench/gateway-demo", {"stage":"session"})
        after = self.fetch("/api/alert-workbench/changes")[1]
        snap = self.fetch("/api/alert-workbench/snapshot")[1]
        self.assertNotEqual(before["revision"],after["revision"])
        self.assertEqual(snap["status"]["revision"],after["revision"])
        self.assertEqual(snap["triage"]["incidents"][0]["alert_ids"], [snap["status"]["alerts"][0]["id"]])

    def test_one_off_window_sync_and_switching_continuous_sources(self):
        import base64
        from agentguard.gateway import demo_events
        from tempfile import TemporaryDirectory
        raw = b"".join(json.dumps(row).encode()+b"\n" for row in demo_events())
        status, item = self.fetch("/api/traffic/analyze", {
            "format":"suricata_eve", "filename":"eve.json",
            "content_base64":base64.b64encode(raw).decode()})
        self.assertEqual(status,201)
        item = item.get("analysis",item)
        action = "/api/traffic/analyses/" + item["id"] + "/alerts"
        self.assertEqual(self.fetch(action, {"override":True})[0],400)
        self.assertEqual(self.fetch(action, {}, csrf=False)[0],403)
        self.assertEqual(self.fetch(action, {})[1]["created"],1)
        self.assertEqual(self.fetch(action, {})[1]["replayed"],1)
        with TemporaryDirectory() as parent:
            path = Path(parent).resolve() / "eve.json"
            path.write_bytes(raw)
            status, feed = self.fetch("/api/traffic/feeds", {"path":str(path),"format":"suricata_eve"})
            self.assertEqual(status,201)
            base = "/api/traffic/feeds/"+feed["id"]
            self.fetch(base+"/poll", {})
            self.assertEqual(self.fetch(base+"/alert-sync", {"enabled":1})[0],400)
            self.assertEqual(self.fetch(base+"/alert-sync", {"enabled":True},csrf=False)[0],403)
            self.assertTrue(self.fetch(base+"/alert-sync", {"enabled":True})[1]["sync_alerts"])
            self.assertEqual(self.fetch("/api/alert-workbench/changes")[1]["count"],2)
            self.assertFalse(self.fetch(base+"/alert-sync", {"enabled":False})[1]["sync_alerts"])
            self.fetch(base+"/pause", {})
