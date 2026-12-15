"""Synthetic loopback/window tests for the v0.21 analyst workflow."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from agentguard import alert_audit, gateway, soc_triage
from agentguard.security import digest
from agentguard.server import Application, private_write, verify_artifact
from agentguard.sources import SourceError


def lines(*events):
    return b"".join(json.dumps(event, ensure_ascii=False).encode() + b"\n" for event in events)


def decision(alert, action="waiting", note="等待材料"):
    evidence = gateway.current_evidence(alert)
    return {"action": action, "note": note, "revision": len(alert.get("decisions", [])),
            "evidence_id": evidence["analysis_id"] if evidence else alert["input_sha256"]}


def external(identifier="external", **fields):
    row = {"external_id": identifier, "producer": "lab", "severity": "medium", "title": "external event",
           "src_ip": "192.0.2.10", "dst_ip": "192.0.2.20", "observed_at": "2026-11-04T10:00:00Z"}
    row.update(fields)
    return row


def seal(data, key="sha256"):
    data[key] = digest({k: v for k, v in data.items() if k != key})


class WorkbenchTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.data = self.root / "db"
        self.path = self.root / "eve.json"
        self.app = Application(self.data)
        self.app.settings = {}
        self.work = self.app.alert_workbench
        self.traffic = self.app.traffic
        self.event, self.flow = gateway.demo_events()

    def wait(self):
        for _ in range(300):
            if self.app.active == 0:
                return
            time.sleep(.02)
        self.fail("Local role tasks did not stop")

    def artifact(self, *events, raw=None):
        return self.traffic.ingest(raw or lines(*events), "suricata_eve", "eve.json")

    def feed(self, enabled=True, path=None):
        return self.traffic.create_feed({"path": str(path or self.path), "format": "suricata_eve",
                                         "poll_seconds": 60, "sync_alerts": enabled})["id"]

    def test_external_event_without_flow_is_not_session_evidence(self):
        first = self.work.gateway_demo("alert")
        self.assertEqual(first["pending_sessions"], 1)
        alert_id = first["first_alert_id"]
        alert = self.work.investigate(alert_id)
        self.assertEqual(alert["references"]["flow_ids"], [])
        view = alert["review"]["roles"]["traffic_agent"]
        self.assertEqual((view["status"], view["flows"]), ("partial", []))
        with self.assertRaises(SourceError):
            self.work.start_flow_review(alert_id)
        self.assertFalse(self.app.runs)

    def test_record_identity_requires_source_endpoints_time_ports_protocol_and_flow(self):
        for change in ({"dest_ip": "192.0.2.44"}, {"dest_port": 504}, {"proto": "UDP"},
                       {"flow_id": 42}, {"flow_id": None}, {"flow_id": True},
                       {"flow_id": str(self.event["flow_id"])},
                       {"flow": {**self.flow["flow"], "start": "2026-11-03T08:30:02+0800"}}):
            with self.subTest(change=change):
                artifact = self.artifact(self.event, {**self.flow, **change})
                receipt = self.work.import_gateway(artifact["id"])
                self.assertEqual(receipt["pending_sessions"], 1)
        first = self.artifact(self.event)
        second = self.artifact(self.event, self.flow)
        first_id = self.work.import_gateway(first["id"])["first_alert_id"]
        second_id = self.work.import_gateway(second["id"])["first_alert_id"]
        self.assertNotEqual(first_id, second_id)  # Distinct standalone files are independent.
        self.assertNotIn("supplement", self.work.get_alert(first_id))

    def test_different_continuous_sources_never_supplement_each_other(self):
        self.path.write_bytes(lines(self.event))
        other = self.root / "other.json"
        other.write_bytes(lines(self.event, self.flow))
        a = self.traffic.poll(self.feed())["alert_sync"]["first_alert_id"]
        b = self.traffic.poll(self.feed(path=other))["alert_sync"]["first_alert_id"]
        self.assertNotEqual(a, b)
        self.assertIsNone(self.work.get_alert(a)["gateway"]["flow_id"])
        self.assertTrue(self.work.get_alert(b)["gateway"]["flow_id"])

    def test_reversed_endpoints_and_unknown_counts(self):
        rev = {**self.flow, "src_ip": self.flow["dest_ip"], "dest_ip": self.flow["src_ip"],
               "src_port": self.flow["dest_port"], "dest_port": self.flow["src_port"],
               "flow": {**self.flow["flow"], "bytes_toserver": None, "bytes_toclient": 0}}
        record = self.artifact(rev, self.event)
        receipt = self.work.import_gateway(record["id"])
        self.assertEqual(receipt["pending_sessions"], 0)
        alert = self.work.investigate(receipt["first_alert_id"])
        view = alert["review"]["roles"]["traffic_agent"]
        self.assertEqual(view["status"], "complete")
        self.assertEqual(view["flows"][0]["source_line"], 1)
        self.assertIsNone(view["flows"][0]["bytes_to_server"])
        self.assertEqual(view["flows"][0]["bytes_to_client"], 0)

    def test_only_independent_flow_row_contributes_counters(self):
        other = deepcopy(self.flow)
        other["flow"].update(start="2026-11-04T00:00:00Z", end="2026-11-04T01:00:00Z", bytes_toserver=99999)
        artifact = self.artifact(self.event, other, self.flow)
        alert = self.work.investigate(self.work.import_gateway(artifact["id"])["first_alert_id"])
        view = alert["review"]["roles"]["traffic_agent"]["flows"][0]
        self.assertEqual((view["source_line"], view["bytes_to_server"]), (3, 192))

    def test_skips_malformed_missing_signature_and_duplicate_records(self):
        invalid = {**self.event, "alert": {}}
        raw = b"\n# Synthetic lines\n{bad}\n" + lines(invalid, self.event, self.event, self.flow)
        artifact = self.artifact(raw=raw)
        receipt = self.work.import_gateway(artifact["id"])
        self.assertEqual(receipt["coverage"]["unusable_alerts"], 1)
        self.assertEqual(receipt["coverage"]["malformed_records"], 1)
        self.assertEqual(receipt["created"], 1)
        alert = self.work.get_alert(receipt["first_alert_id"])
        self.assertEqual((alert["gateway"]["alert_line"], alert["gateway"]["flow_line"]), (5, 7))

    def test_not_limited_to_first_300_indicator_cards(self):
        events = [{**self.event, "alert": {**self.event["alert"], "signature_id": i+1}} for i in range(305)]
        artifact = self.artifact(*events, self.flow)
        self.assertGreater(artifact["result"]["coverage"]["omitted_indicator_count"], 0)
        receipt = self.work.import_gateway(artifact["id"])
        self.assertEqual(receipt["created"], 305)
        self.assertEqual(receipt["pending_sessions"], 0)
        self.assertEqual(self.work.import_gateway(artifact["id"])["replayed"], 305)
        snapshot = self.work.snapshot()
        self.assertEqual(len(snapshot["triage"]["incidents"][0]["alert_ids"]), 305)

    def test_feed_opt_in_resume_checkpoint_and_partial_line(self):
        self.path.write_bytes(lines(self.event))
        identifier = self.feed(False)
        self.traffic.poll(identifier)
        self.assertEqual(self.work.changes()["count"], 0)
        active = self.traffic.set_alert_sync(identifier, True)
        alert_id = active["alert_sync"]["first_alert_id"]
        self.work.investigate(alert_id)
        self.traffic.set_alert_sync(identifier, False)
        with self.path.open("ab") as f:
            f.write(lines(self.flow).rstrip(b"\n"))
        self.assertGreater(self.traffic.poll(identifier)["pending_bytes"], 0)
        with self.path.open("ab") as f:
            f.write(b"\n" + lines(self.event))
        poll = self.traffic.poll(identifier)
        self.assertEqual(poll["duplicate_records"], 1)
        self.assertNotIn("supplement", self.work.get_alert(alert_id))
        restarted = Application(self.data)
        self.assertFalse(restarted.traffic.recovery_notices)
        result = restarted.traffic.set_alert_sync(identifier, True)
        self.assertEqual(result["alert_sync"]["supplemented"], 1)
        self.assertEqual(restarted.alert_workbench.get_alert(alert_id)["status"], "received")
        next_app = Application(self.data)
        self.assertFalse(next_app.alert_workbench.read_only)
        self.assertFalse(next_app.traffic.recovery_notices)
        self.assertEqual(next_app.traffic.poll(identifier)["accepted_records"], 2)
        self.assertEqual(next_app.alert_workbench.changes()["count"], 1)

    def test_failed_sync_preserves_cursor_and_retry_loads_once(self):
        self.path.write_bytes(lines(self.event))
        identifier = self.feed()
        cursor = deepcopy(self.traffic.feeds[identifier]["cursor"])
        with patch.object(self.work, "write", side_effect=OSError("projected disk failure")):
            result = self.traffic.poll(identifier)
        self.assertTrue(result["error"])
        self.assertEqual(self.traffic.feeds[identifier]["cursor"], cursor)
        self.assertEqual(result["accepted_records"], 0)
        self.assertEqual(self.work.changes()["count"], 0)
        self.assertEqual(self.traffic.poll(identifier)["alert_sync"]["created"], 1)

    def test_crash_after_alert_persistence_before_checkpoint(self):
        self.path.write_bytes(lines(self.event, self.flow))
        identifier = self.feed()

        def checkpoint(path, data):
            if Path(path).name == "feeds.json":
                raise OSError("checkpoint unavailable")
            private_write(path, data)

        with patch.object(self.traffic, "write", side_effect=checkpoint), self.assertRaises(OSError):
            self.traffic.poll(identifier)
        restarted = Application(self.data)
        self.assertEqual(restarted.alert_workbench.changes()["count"], 1)
        result = restarted.traffic.poll(identifier)
        self.assertEqual(result["alert_sync"]["replayed"], 1)
        self.assertEqual(restarted.alert_workbench.changes()["count"], 1)

    def test_batch_capacity_is_atomic_and_state_file_limit_is_enforced(self):
        artifact = self.artifact(self.event, {**self.event, "flow_id": 99})
        with patch("agentguard.alert_workbench.MAX_ALERTS", 1), self.assertRaises(SourceError) as caught:
            self.work.import_gateway(artifact["id"])
        self.assertEqual(caught.exception.status, 507)
        self.assertFalse(self.work.status()["alerts"])
        with patch("agentguard.alert_workbench.MAX_STATE_BYTES", 100), self.assertRaises(SourceError):
            self.work.ingest_alert(external())
        self.assertFalse(self.work.path.exists())

    def test_non_eve_sync_and_non_boolean_flags_refused(self):
        self.path.write_bytes(lines(self.event))
        for fmt, enabled in (("zeek_jsonl", True), ("suricata_eve", "true"), ("suricata_eve", 1)):
            with self.assertRaises(ValueError):
                self.traffic.create_feed({"path":str(self.path), "format":fmt, "sync_alerts":enabled})
        identifier = self.feed()
        with self.assertRaises(SourceError):
            self.traffic.set_alert_sync(identifier, 1)
        artifact = self.traffic.ingest(lines(self.event), "zeek_jsonl", "zeek.json")
        with self.assertRaises(SourceError):
            self.work.import_gateway(artifact["id"])

    def test_removed_or_changed_raw_evidence_is_not_reported_as_a_session(self):
        receipt = self.work.gateway_demo("session")
        alert = self.work.get_alert(receipt["first_alert_id"])
        blob = self.traffic.root / "raw" / (alert["gateway"]["raw_sha256"] + ".bin")
        blob.write_bytes(b"?" * blob.stat().st_size)
        current = self.work.investigate(alert["id"])
        view = current["review"]["roles"]["traffic_agent"]
        self.assertEqual((view["status"], view["flows"]), ("unavailable", []))
        with self.assertRaises(SourceError):
            self.work.start_flow_review(alert["id"])
        self.assertFalse(self.app.runs)

    def test_late_evidence_archives_prior_report_and_keeps_record_chain(self):
        receipt = self.work.gateway_demo("alert")
        aid = receipt["first_alert_id"]
        old = self.work.investigate(aid)
        saved = self.work.record_decision(aid, decision(old, "reviewed"))
        self.assertEqual(self.work.gateway_demo("session")["supplemented"], 1)
        current = self.work.get_alert(aid)
        for key in ("input_sha256", "references", "gateway", "received_at", "decisions"):
            self.assertEqual(current[key], saved[key])
        self.assertEqual(current["previous_review"], old["review"])
        self.assertIsNone(current["review"])
        with self.assertRaises(SourceError):
            self.work.record_decision(aid, decision(saved))
        updated = self.work.investigate(aid)
        self.work.record_decision(aid, decision(updated, "reviewed", "补到独立会话"))
        self.assertEqual(self.work.gateway_demo("session")["replayed"], 1)
        self.assertTrue(verify_artifact(self.work.export_alert(aid))["valid"])
        self.assertEqual(Application(self.data).alert_workbench.get_alert(aid), self.work.get_alert(aid))

    def test_parallel_ingestion_and_note_submission_are_idempotent(self):
        artifact = self.artifact(self.event, self.flow)
        with ThreadPoolExecutor(max_workers=4) as pool:
            receipts = list(pool.map(self.work.import_gateway, [artifact["id"]]*8))
        self.assertEqual(sum(x["created"] for x in receipts), 1)
        aid = receipts[0]["first_alert_id"]
        data = decision(self.work.get_alert(aid))
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda _: self.work.record_decision(aid, data), range(8)))
        self.assertEqual(len(self.work.get_alert(aid)["decisions"]), 1)
        with self.assertRaises(SourceError):
            self.work.record_decision(aid, {**data, "note":"过时的草稿"})

    def test_duplicate_investigation_and_late_model_cannot_overwrite_evidence(self):
        aid = self.work.gateway_demo("alert")["first_alert_id"]
        entered = threading.Event()
        released = threading.Event()

        def slow(payload):
            entered.set()
            released.wait(5)
            return {"findings":[{"claim":"旧窗口建议", "evidence":["alert:title"]}]}

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(self.work.investigate, aid, True, slow)
            try:
                self.assertTrue(entered.wait(4))
                self.assertEqual(self.work.changes()["in_progress"], [aid])
                self.assertEqual(self.work.get_alert(aid)["status"], "advised")
                with self.assertRaises(SourceError):
                    self.work.investigate(aid)
                self.work.gateway_demo("session")
            finally:
                released.set()
            with self.assertRaises(SourceError) as caught:
                future.result(timeout=5)
        self.assertEqual(caught.exception.status, 409)
        self.assertEqual(self.work.changes()["in_progress"], [])
        current = self.work.get_alert(aid)
        self.assertEqual(current["status"], "received")
        self.assertNotIn("model_reporter",current["previous_review"])
        self.assertIsNone(current["review"])

    def test_role_order_and_timeout_keep_advice_and_previous_note_valid(self):
        aid = self.work.ingest_alert(external())["alert"]["id"]
        trace = []
        def reader(name):
            original = getattr(self.work, name)
            def ordered(*args):
                trace.append(name)
                return original(*args)
            return ordered
        for name in ("_log_view","_traffic_view","_assets_for","_protocol_view"):
            setattr(self.work, name, reader(name))
        current = self.work.investigate(aid)
        self.assertEqual(trace, ["_log_view","_traffic_view","_assets_for","_protocol_view"])
        self.work.record_decision(aid, decision(current, "reviewed"))
        def offline(_):
            raise TimeoutError()
        annotated = self.work.investigate(aid, True, offline)
        self.assertEqual(annotated["review"]["model_reporter"]["status"], "failed")
        self.assertTrue(annotated["review"]["reporter_agent"]["suggestions"])
        self.assertTrue(verify_artifact(self.work.export_alert(aid))["valid"])

    def test_invalid_notes_and_stale_revision_do_not_write_state(self):
        alert = self.work.ingest_alert(external())["alert"]
        data = decision(alert)
        for update in ({"action":"reviewed"}, {"action":"blocked"}, {"note":""}, {"note":"a\nb"},
                       {"note":"n"*501}, {"revision":True}, {"evidence_id":"old"}, {"revision":3}, {"unknown":1}):
            with self.subTest(update=update), self.assertRaises(SourceError):
                self.work.record_decision(alert["id"], {**data, **update})
        self.assertEqual(self.work.get_alert(alert["id"]), alert)

    def test_resealed_bad_record_chain_and_review_are_rejected(self):
        aid = self.work.gateway_demo("session")["first_alert_id"]
        alert = self.work.investigate(aid)
        self.work.record_decision(aid, decision(alert, "reviewed"))
        exported = self.work.export_alert(aid)
        for key, value in [("note","different"), ("evidence_id","wrong"), ("seq",2), ("prev_hash","0")]:
            altered = deepcopy(exported)
            altered["alert"]["decisions"][0][key] = value
            seal(altered)
            self.assertFalse(alert_audit.verify(altered)["valid"])
        altered = deepcopy(exported)
        review = altered["alert"]["review"]
        review["roles"]["traffic_agent"]["flows"][0]["source_line"] = 45
        seal(review,"digest")
        seal(altered)
        self.assertFalse(alert_audit.verify(altered)["valid"])

    def test_scoped_multi_agent_run_roundtrip_and_independent_replay(self):
        other = {**self.event, "flow_id": 900, "dest_ip":"198.51.100.1"}
        artifact = self.artifact(other, self.flow, self.event)
        self.work.import_gateway(artifact["id"])
        target = next(a for a in self.work.status()["alerts"] if a["gateway"]["flow_id"])
        first = self.work.start_flow_review(target["id"])
        self.wait()
        second = self.work.start_flow_review(target["id"])
        self.assertTrue(second["duplicate"])
        self.assertEqual(second["id"], first["id"])
        exported = self.work.export_alert(target["id"])
        self.assertTrue(verify_artifact(exported)["valid"])
        run = exported["flow_run"]
        self.assertEqual(run["mode"], "demo")
        self.assertEqual(run["metrics"]["model_calls"], 0)
        self.assertEqual({t["role"] for t in run["collaboration"]["tasks"]}, {"network","process","correlator"})
        self.assertTrue(all(not t["depends_on"] for t in run["collaboration"]["tasks"]))
        analysis = run["traffic_analysis"]
        self.assertEqual(analysis["source"]["source_lines"], [2,3])
        self.assertEqual(analysis["correlations"], [])
        self.assertEqual(self.traffic.raw(analysis), lines(self.flow, self.event))
        with self.assertRaises(SourceError):
            self.work.import_gateway(analysis["id"])
        alias = deepcopy(exported)
        alias["flow_run"]["events"][0]["message"] = "changed"
        seal(alias)
        self.assertFalse(verify_artifact(alias)["valid"])
        restarted = Application(self.data)
        self.assertTrue(verify_artifact(restarted.alert_workbench.export_alert(target["id"]))["valid"])

    def test_invalid_state_is_retained_and_read_only(self):
        aid = self.work.ingest_alert(external())["alert"]["id"]
        row = self.work.get_alert(aid)
        self.work.record_decision(aid, decision(row))
        state = json.loads(self.work.path.read_text())
        state["alerts"][0]["decisions"][0]["note"] = "different"
        private_write(self.work.path, state)
        original = self.work.path.read_bytes()
        restarted = Application(self.data).alert_workbench
        self.assertTrue(restarted.read_only)
        self.assertTrue(restarted.status()["recovery_notices"])
        with self.assertRaises(SourceError):
            restarted.gateway_demo("alert")
        self.assertEqual(self.work.path.read_bytes(), original)

    def test_synthetic_inventory_feedback_and_iocs_do_not_label_external_alerts(self):
        demo = self.work.run_soc_demo()
        example = demo["incidents"][0]
        test = self.work.ingest_alert(external(src_ip=example["src_ip"],dst_ip=example["dst_ip"],
                                     protocol=example["protocol"], observed_at=example["first_seen"]))["alert"]
        other = self.work.ingest_alert(external("second",src_ip="203.0.113.66",dst_ip="192.0.2.140"))["alert"]
        for i, row in enumerate(demo["incidents"][:12]):
            self.work.label_incident(row["id"], {"label":"true_positive" if i%2 else "false_positive"})
        result = self.work.snapshot()["triage"]
        live = [i for i in result["incidents"] if not i["synthetic"]]
        self.assertEqual(len(live),2)
        self.assertEqual({a for row in live for a in row["alert_ids"]}, {test["id"], other["id"]})
        self.assertTrue(all(row["score_method"] == "rule_weights" for row in live))
        self.assertTrue(all(row["relation"] == "unknown" for row in live))
        self.assertFalse(any(f["name"] == "intel_hit" for row in live for f in row["factors"]))
        self.assertTrue(all(row["score_method"] == "learned_from_feedback"
                            for row in result["incidents"] if row["synthetic"]))
        view = self.work.investigate(test["id"])["review"]["roles"]["asset_agent"]
        self.assertIsNone(view["source_asset"])
        self.assertIsNone(view["target_asset"])

    def test_legacy_demo_state_is_read_without_overwriting_the_original(self):
        self.work.run_sample("authorized_read")
        self.work.run_soc_demo()
        state = deepcopy(self.work.state)
        for row in state["assets"] + state["intel_reports"]:
            row.pop("synthetic",None)
        private_write(self.work.path,state)
        old = self.work.path.read_bytes()
        restored = Application(self.data).alert_workbench
        self.assertFalse(restored.read_only)
        self.assertTrue(all(a["synthetic"] for a in restored.state["assets"]))
        self.assertTrue(restored.state["intel_reports"][0]["synthetic"])
        self.assertEqual(self.work.path.read_bytes(),old)

    def test_snapshot_has_every_member_and_consistent_revision(self):
        self.work.run_soc_demo()
        result = self.work.snapshot()
        self.assertEqual(result["status"]["revision"],self.work.changes()["revision"])
        members = [a for row in result["triage"]["incidents"] for a in row["alert_ids"]]
        self.assertEqual(len(members),len(set(members)))
        self.assertEqual(set(members),{a["id"] for a in result["status"]["alerts"]})
        self.assertEqual(result["triage"]["summary"]["incidents"],69)
        self.assertNotIn("alert_token_hash",result["status"])

    def test_analyst_feedback_is_bound_to_group_membership_and_snapshot(self):
        self.work.ingest_alert(external())
        row = self.work.triage()["incidents"][0]
        action = {"label": "true_positive", "revision": self.work.changes()["revision"]}
        self.work.label_incident(row["id"], action)
        self.work.ingest_alert(external("other",dst_ip="192.0.2.88"))
        self.assertEqual(self.work.state["incident_feedback"][row["id"]],1)
        self.work.ingest_alert(external("later",observed_at="2026-11-04T10:00:01Z"))
        updated = next(r for r in self.work.triage()["incidents"] if r["id"] == row["id"])
        self.assertEqual(updated["alert_count"],2)
        self.assertIsNone(updated["feedback"])
        with self.assertRaises(SourceError) as stale:
            self.work.label_incident(row["id"], action)
        self.assertEqual(stale.exception.status,409)
        self.assertEqual(Application(self.data).alert_workbench.state["incident_feedback"],{})

    def test_missing_endpoints_do_not_group_or_create_paths(self):
        for key, changes in (("1",{"src_ip":None}), ("2",{"src_ip":None}),
                             ("3",{"src_ip":"192.0.2.20"}), ("4",{"dst_ip":None})):
            self.work.ingest_alert(external(key, **changes))
        result = self.work.triage()
        self.assertEqual(len(result["incidents"]),4)
        self.assertEqual(result["attack_chains"], [])

    def test_separate_eve_sources_do_not_merge_or_infer_paths(self):
        one = self.artifact(self.event)
        adjacent = {**self.event, "src_ip":self.event["dest_ip"], "dest_ip":"203.0.113.43",
                    "flow_id":47002}
        two = self.artifact({**self.event,"flow_id":47003})
        three = self.artifact(adjacent)
        for window in (one,two,three):
            self.work.import_gateway(window["id"])
        result = self.work.triage()
        self.assertEqual(len(result["incidents"]),3)
        self.assertEqual(result["attack_chains"],[])
        four = self.artifact(self.event,adjacent)
        self.work.import_gateway(four["id"])
        result = self.work.triage()
        self.assertEqual(len(result["attack_chains"]),1)
        self.assertEqual(len(result["attack_chains"][0]["hops"]),2)

    def test_evaluation_uses_explicitly_registered_endpoints(self):
        from scripts.evaluate_soc import evaluate_model_reporter
        result = evaluate_model_reporter()
        self.assertEqual(result["proposed_valid"],4)
        self.assertEqual(result["accepted_valid"],4)
        self.assertEqual(result["proposed_invalid"],8)
        self.assertEqual(result["accepted_invalid"],0)

    def test_invalid_model_rows_do_not_poison_saved_advice(self):
        aid = self.work.ingest_alert(external())["alert"]["id"]
        def response(_):
            return {"findings": [
                {"claim": {"unused": "X"*10000}, "evidence": []},
                {"claim": "inline", "check": "A"*301, "evidence": ["alert:title"]},
                {"claim": "typed", "evidence": [{}]},
                {"claim": "unpaired" + chr(0xD800), "evidence": ["alert:title"]},
                {"claim": "ok", "evidence": ["alert:title"]}]}
        advice = self.work.investigate(aid, True, response)["review"]
        report = advice["model_reporter"]
        self.assertEqual([a["claim"] for a in report["accepted"]], ["ok"])
        self.assertEqual(len(report["rejected"]), 4)
        self.assertLess(len(json.dumps(report["rejected"])), 1200)
        other = self.work.ingest_alert(external("two"))["alert"]["id"]
        report = self.work.investigate(other, True, lambda _: {"findings": "malformed"})["review"]
        self.assertEqual(report["model_reporter"]["status"],"failed")
        self.assertTrue(report["reporter_agent"]["suggestions"])
        self.assertFalse(Application(self.data).alert_workbench.read_only)

    def test_paths_search_is_bounded_in_dense_cyclic_graphs(self):
        when = "2026-11-04T00:00:00Z"
        groups = [((str(a),str(b),"generic"),[{"observed_at":when}])
                  for a in range(10) for b in range(10) if a!=b]
        coverage = {}
        paths = soc_triage.chains(groups,coverage=coverage)
        self.assertTrue(coverage["truncated"])
        self.assertLessEqual(coverage["visited"], coverage["max_visits"])
        self.assertLessEqual(len(paths),coverage["max_paths"])
        self.assertTrue(all(2 <= len(p) <= 6 for p in paths))


if __name__ == "__main__":
    unittest.main()
