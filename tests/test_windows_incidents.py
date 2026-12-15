"""Windows work-group and supplemental evidence boundaries; no network calls."""
from copy import deepcopy
import json
import unittest

from agentguard import batch
from agentguard.windows_case import build_case
from agentguard.windows_incidents import aggregate_incidents, select_related, build_relation_witness


def event(eid=1, host="win-a", second=0, minute=0, security=False, **fields):
    return {"EventID": eid, "Provider_Name": "Microsoft-Windows-Security-Auditing" if security else "Microsoft-Windows-Sysmon",
            "Channel": "Security" if security else "Microsoft-Windows-Sysmon/Operational", "Computer": host,
            "TimeCreated": "2032-06-03T08:%02d:%02dZ" % (minute, second), "EventRecordID": second + 1,
            "EventData": fields}


def analysis(rows, **options):
    source = batch.AnalysisRunner("a" * 16, {"format": "windows_event", "filename": "incident-test.jsonl",
        "text": "\n".join(json.dumps(row) if isinstance(row, dict) else row for row in rows), **options}).execute()
    if source["status"] != "completed" or not batch.verify_analysis(source)["valid"]:
        raise AssertionError("invalid analysis fixture")
    return source


class WindowsIncidentTests(unittest.TestCase):
    def assert_partition(self, value, source):
        ids = [ident for incident in value["incidents"] for ident in incident["record_ids"]]
        self.assertEqual(sorted(ids), sorted(r["id"] for r in source["records"]))
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(value["total_records"], len(ids))
        self.assertEqual(value["coverage"]["assigned_records"], len(ids))

    def test_actual_parent_process_and_network_activity_form_one_case(self):
        source = analysis([event(ProcessGuid="{parent}", Image="cmd.exe"),
            event(second=1, ProcessGuid="{child}", ParentProcessGuid="{parent}", Image="C:\\Windows\\net.exe", CommandLine="net user fixture /add"),
            event(22, second=2, ProcessGuid="{child}", QueryName="example.test"),
            event(11, second=3, ProcessGuid="{child}", TargetFilename="C:\\fixture.txt")])
        grouped = aggregate_incidents(source)
        self.assert_partition(grouped, source)
        self.assertEqual(grouped["incident_count"], 1)
        case = grouped["incidents"][0]
        self.assertEqual(case["record_count"], 4)
        self.assertEqual(case["grouping_keys"], ["parent_process", "process_guid"])
        self.assertEqual(len(case["seed_record_ids"]), 3)
        self.assertIn("L000002", case["seed_record_ids"])
        self.assertTrue(case["signals"])
        self.assertTrue(all(s["complete"] for s in case["signals"]))
        self.assertEqual(aggregate_incidents(source), grouped)

    def test_host_time_and_component_span_prevent_transitive_overmerge(self):
        source = analysis([event(ProcessGuid="{shared}"),
            event(minute=4, ProcessGuid="{shared}"), event(minute=8, ProcessGuid="{shared}"),
            event(host="win-b", ProcessGuid="{shared}"), event(ProcessId="5"), event(ProcessId="5")])
        grouped = aggregate_incidents(source)
        self.assert_partition(grouped, source)
        self.assertEqual(sorted(i["record_count"] for i in grouped["incidents"]), [1, 1, 1, 1, 2])
        self.assertGreater(grouped["coverage"]["bounded_join_rejections"]["time_span"], 0)
        for incident in grouped["incidents"]:
            self.assertLessEqual(incident["record_count"], 80)

    def test_common_system_user_and_unobserved_parent_do_not_join_children(self):
        source = analysis([event(ProcessGuid="{one}", ParentProcessGuid="{unobserved}", User="NT AUTHORITY\\SYSTEM"),
            event(second=1, ProcessGuid="{two}", ParentProcessGuid="{unobserved}", User="NT AUTHORITY\\SYSTEM"),
            event(4624, security=True, TargetUserName="SYSTEM", IpAddress="192.0.2.1"),
            event(4625, security=True, TargetUserName="SYSTEM", IpAddress="192.0.2.1")])
        grouped = aggregate_incidents(source)
        self.assert_partition(grouped, source)
        self.assertEqual(grouped["incident_count"], 4)

    def test_common_access_caller_does_not_bridge_unrelated_targets(self):
        source = analysis([event(ProcessGuid="{first}"), event(ProcessGuid="{second}"),
            event(10, second=1, SourceProcessGUID="{csrss}", TargetProcessGUID="{first}"),
            event(10, second=1, SourceProcessGUID="{csrss}", TargetProcessGUID="{second}"),
            event(3, second=2, ProcessGuid="{first}", DestinationIp="192.0.2.1", DestinationPort="443"),
            event(22, second=2, ProcessGuid="{second}", QueryName="example.test")])
        grouped = aggregate_incidents(source)
        self.assert_partition(grouped, source)
        self.assertEqual(grouped["incident_count"], 2)
        self.assertEqual({tuple(i["record_ids"]) for i in grouped["incidents"]},
                         {("L000001", "L000003", "L000005"), ("L000002", "L000004", "L000006")})

    def test_equal_time_parent_later_in_file_is_still_observed(self):
        source = analysis([event(ProcessGuid="{child}", ParentProcessGuid="{parent}"), event(ProcessGuid="{parent}")])
        grouped = aggregate_incidents(source)
        self.assertEqual(grouped["incident_count"], 1)
        self.assertEqual(grouped["incidents"][0]["grouping_keys"], ["parent_process"])

    def test_pool_order_preserves_seeds_and_direct_parent_before_filler(self):
        source = analysis([event(ProcessGuid="{parent}"),
            event(second=1, ProcessGuid="{child}", ParentProcessGuid="{parent}", Image="C:\\Windows\\net.exe", CommandLine="net user fixture /add"),
            event(22, second=2, ProcessGuid="{child}", QueryName="example.test"),
            event(11, second=3, ProcessGuid="{child}", TargetFilename="C:\\fixture.txt"),
            event(10, second=4, SourceProcessGUID="{other}", TargetProcessGUID="{child}")])
        incident = aggregate_incidents(source)["incidents"][0]
        self.assertEqual(incident["pool_record_ids"][:3], incident["seed_record_ids"])
        self.assertEqual(set(incident["pool_record_ids"]), set(incident["record_ids"]))
        self.assertEqual(len(incident["pool_record_ids"]), len(incident["record_ids"]))
        self.assertEqual(incident["pool_record_ids"][3], "L000001")

    def test_accounts_need_same_remote_address_or_exact_membership_sid(self):
        source = analysis([event(4625, security=True, TargetUserName="alice", TargetDomainName="LAB", IpAddress="192.0.2.1"),
            event(4624, second=1, security=True, TargetUserName="Alice", TargetDomainName="lab", IpAddress="192.0.2.1"),
            event(4624, second=2, security=True, TargetUserName="alice", TargetDomainName="LAB", IpAddress="192.0.2.2"),
            event(4720, second=3, security=True, TargetUserName="alice", TargetSid="S-1-5-21-123-456-1001"),
            event(4732, second=4, security=True, TargetUserName="Administrators", MemberSid="S-1-5-21-123-456-1001")])
        grouped = aggregate_incidents(source)
        self.assert_partition(grouped, source)
        self.assertEqual(sorted(i["record_count"] for i in grouped["incidents"]), [1, 2, 2])
        self.assertEqual({key for i in grouped["incidents"] for key in i["grouping_keys"]}, {"account_login", "account_sid"})

    def test_machine_loopback_and_generic_accounts_remain_separate(self):
        rows = []
        for user, ip in (("host$", "192.0.2.1"), ("alice", "127.0.0.1"), ("alice", "0.0.0.0"), ("-", "192.0.2.1")):
            rows.extend([event(4625, security=True, TargetUserName=user, IpAddress=ip), event(4624, security=True, TargetUserName=user, IpAddress=ip)])
        self.assertEqual(aggregate_incidents(analysis(rows))["incident_count"], 8)

    def test_missing_absolute_time_is_retained_and_unparsed_lines_disclosed(self):
        row = event(ProcessGuid="{same}")
        row["TimeCreated"] = ""
        source = analysis([row, row, "unparsed line", ""])
        grouped = aggregate_incidents(source)
        self.assert_partition(grouped, source)
        self.assertEqual(grouped["incident_count"], 2)
        self.assertEqual(grouped["coverage"]["unparsed_line_ids"], [3])
        self.assertEqual(grouped["coverage"]["missing_absolute_time_records"], 2)
        self.assertTrue(all(i["missing_absolute_time"] for i in grouped["incidents"]))
        self.assertTrue(all(i["start_time"] is None for i in grouped["incidents"]))

    def test_group_limit_partitions_without_dropping_records(self):
        source = analysis([event(ProcessGuid="{same}") for _ in range(164)])
        grouped = aggregate_incidents(source)
        self.assert_partition(grouped, source)
        self.assertEqual(sorted(i["record_count"] for i in grouped["incidents"]), [4, 80, 80])
        self.assertTrue(grouped["coverage"]["bounded_join_rejections"]["record_limit"])

    def test_source_window_is_honored_and_maximum_is_capped(self):
        rows = [event(ProcessGuid="{same}"), event(second=11, ProcessGuid="{same}")]
        self.assertEqual(aggregate_incidents(analysis(rows, window_seconds=10))["incident_count"], 2)
        self.assertEqual(aggregate_incidents(analysis(rows, window_seconds=1000))["window_seconds"], 300)

    def test_aggregation_does_not_trust_mutated_source(self):
        source = analysis([event()])
        source["records"][0]["host"] = "forged"
        with self.assertRaises(ValueError):
            aggregate_incidents(source)

    def test_signal_ranking_does_not_claim_compromise(self):
        source = analysis([event(host="normal-host"), event(host="review-host", Image="C:\\Windows\\net.exe", CommandLine="net user fixture /add")])
        grouped = aggregate_incidents(source)
        self.assertEqual(grouped["incidents"][0]["host"], "review-host")
        self.assertTrue(grouped["incidents"][0]["signals"])
        self.assertIn("不表示攻击成立", grouped["limitations"][0])


class WindowsRelatedTests(unittest.TestCase):
    def setUp(self):
        self.case = build_case(analysis([
            event(ProcessGuid="{parent}", Image="cmd.exe"),
            event(second=1, ProcessGuid="{child}", ParentProcessGuid="{parent}", Image="child.exe"),
            event(22, second=2, ProcessGuid="{child}", QueryName="example.test"),
            event(3, second=3, ProcessGuid="{child}", DestinationIp="192.0.2.9", DestinationPort="443"),
            event(22, second=4, ProcessGuid="{other}", QueryName="example.test"),
            event(host="win-b", ProcessGuid="{parent}"),
            event(minute=6, ProcessGuid="{parent}"),
            event(10, second=5, SourceProcessGUID="{child}", TargetProcessGUID="{other}"),
        ]))

    def lookup(self, kind, anchors=None, existing=None, **extra):
        anchors = ["E002"] if anchors is None else anchors
        existing = anchors if existing is None else existing
        return select_related(self.case, {"kind": kind, "anchor_ids": anchors, "existing_ids": existing, **extra})

    def test_parent_is_actual_creation_matching_parent_guid_not_child_guid(self):
        answer = self.lookup("parent_process")
        self.assertEqual(answer["status"], "found")
        self.assertEqual(answer["evidence_ids"], ["E001"])
        self.assertEqual(answer["record_ids"], ["L000001"])
        self.assertEqual(self.lookup("parent_process", existing=["E001", "E002"])["status"], "not_found")

    def test_process_activity_and_network_use_specific_guid_and_host(self):
        activity = self.lookup("process_activity")
        self.assertEqual(set(activity["evidence_ids"]), {"E003", "E004", "E008"})
        network = self.lookup("network_context")
        self.assertEqual(network["evidence_ids"], ["E003", "E004"])
        self.assertNotIn("E005", network["evidence_ids"])
        self.assertEqual(self.lookup("network_context", limit=1)["omitted_count"], 1)

    def test_lookup_is_stable_and_does_not_mutate_case_or_request(self):
        before = deepcopy(self.case)
        request = {"kind": "process_activity", "anchor_ids": ["E002"], "existing_ids": ["E002"]}
        old_request = deepcopy(request)
        first = select_related(self.case, request)
        self.assertEqual(select_related(self.case, request), first)
        self.assertEqual(self.case, before)
        self.assertEqual(request, old_request)

    def test_malformed_requests_are_denied_without_exceptions(self):
        base = {"kind": "process_activity", "anchor_ids": ["E002"], "existing_ids": ["E002"]}
        bad = [None, [], {}, {**base, "kind": []}, {**base, "kind": "run_command"},
            {**base, "path": "/etc/passwd"}, {**base, "limit": True}, {**base, "limit": 13},
            {**base, "limit": 0}, {**base, "anchor_ids": []}, {**base, "anchor_ids": ["E002", "E002"]},
            {**base, "anchor_ids": ["E003"]}, {**base, "existing_ids": ["E002", "E999"]},
            {**base, "existing_ids": ["E002", {}]}, {**base, "existing_ids": ["E002", "E002"]}]
        for request in bad:
            with self.subTest(request=request):
                self.assertEqual(select_related(self.case, request)["status"], "denied")

    def test_cross_host_and_outside_window_anchors_are_denied(self):
        self.assertEqual(self.lookup("parent_process", anchors=["E002", "E006"])["status"], "denied")
        self.assertEqual(self.lookup("parent_process", anchors=["E002", "E007"])["status"], "denied")

    def test_missing_parent_fields_are_not_invented_from_process_guid(self):
        answer = self.lookup("parent_process", anchors=["E003"])
        self.assertEqual(answer["status"], "not_found")
        self.assertEqual(answer["evidence_ids"], [])

    def test_future_creation_cannot_substitute_for_actual_parent(self):
        self.case = build_case(analysis([event(ProcessGuid="{child}", ParentProcessGuid="{parent}"),
                                      event(second=1, ProcessGuid="{parent}")]))
        self.assertEqual(self.lookup("parent_process", anchors=["E001"])["status"], "not_found")

    def test_case_tampering_is_denied(self):
        self.case["evidence"][0]["content"]["host"] = "forged"
        self.assertEqual(self.lookup("parent_process")["status"], "denied")

    def test_account_lookup_matches_identity_and_source_or_sid(self):
        self.case = build_case(analysis([event(4625, security=True, TargetUserName="alice", IpAddress="192.0.2.8"),
            event(4624, second=1, security=True, TargetUserName="alice", IpAddress="192.0.2.8"),
            event(4624, second=2, security=True, TargetUserName="alice", IpAddress="192.0.2.9"),
            event(4624, second=2, host="win-b", security=True, TargetUserName="alice", IpAddress="192.0.2.8")]))
        self.assertEqual(self.lookup("account_context", anchors=["E001"])["evidence_ids"], ["E002"])

    def test_missing_timestamps_and_invalid_guid_yield_honest_no_match(self):
        row = event(ProcessGuid="{child}", ParentProcessGuid="{parent}")
        row["TimeCreated"] = ""
        self.case = build_case(analysis([row, event(ProcessGuid="{parent}")]))
        self.assertEqual(self.lookup("parent_process", anchors=["E001"])["status"], "not_found")
        self.case = build_case(analysis([event(ProcessGuid="{0000-0000}"), event(22, ProcessGuid="{0000-0000}")]))
        self.assertEqual(self.lookup("process_activity", anchors=["E001"])["status"], "not_found")


class WindowsWitnessTests(unittest.TestCase):
    def setUp(self):
        parent = event(ProcessGuid="{parent}", ParentProcessGuid="{grandparent}")
        child = event(ProcessGuid="{child}", ParentProcessGuid="{PARENT}")
        parent["TimeCreated"] = "2032-06-03T08:00:00.062239Z"
        child["TimeCreated"] = "2032-06-03T08:00:00.108082Z"
        self.case = build_case(analysis([child, parent,
            event(host="different-host", ProcessGuid="{parent}"),
            event(minute=6, ProcessGuid="{parent}"),
            event(22, ProcessGuid="{child}", QueryName="example.test")]))

    def test_parent_witness_uses_parent_processguid_not_grandparent_field(self):
        witness = build_relation_witness(self.case, "parent_process", ["E001"], ["E002"], ["E001", "E002"])
        self.assertEqual(len(witness["matches"]), 1)
        row = witness["matches"][0]
        self.assertEqual(row["elapsed_ms"], 45.843)
        check = row["checks"][0]
        self.assertEqual(check["left"]["field"], "fields.ParentProcessGuid")
        self.assertEqual(check["right"]["field"], "fields.ProcessGuid")
        self.assertEqual(check["right"]["value"], "{parent}")
        self.assertEqual(row["record_ids"], ["L000001", "L000002"])
        self.assertIn("上一代", row["scope"])

    def test_no_witness_for_withheld_or_unknown_evidence(self):
        for evidence, disclosed in ((["E002"], ["E001"]), (["E999"], ["E001", "E999"]), (["E002", "E002"], ["E001", "E002"])):
            with self.assertRaises(ValueError):
                build_relation_witness(self.case, "parent_process", ["E001"], evidence, disclosed)

    def test_wrong_host_future_parent_and_wrong_generation_do_not_match(self):
        witness = build_relation_witness(self.case, "parent_process", ["E001"], ["E003", "E004"], ["E001", "E003", "E004"])
        self.assertEqual(witness["matches"], [])
        witness = build_relation_witness(self.case, "parent_process", ["E002"], ["E001"], ["E001", "E002"])
        self.assertEqual(witness["matches"], [])

    def test_network_and_activity_match_only_disclosed_specific_guid(self):
        for kind in ("network_context", "process_activity"):
            witness = build_relation_witness(self.case, kind, ["E001"], ["E005"], ["E001", "E005"])
            self.assertEqual(len(witness["matches"]), 1)
            self.assertEqual(witness["matches"][0]["checks"][0]["right"]["field"], "fields.ProcessGuid")

    def test_witness_rejects_tampered_original_and_does_not_mutate_inputs(self):
        before = deepcopy(self.case)
        build_relation_witness(self.case, "parent_process", ["E001"], ["E002"], ["E001", "E002"])
        self.assertEqual(before, self.case)
        self.case["evidence"][1]["content"]["fields"]["ProcessGuid"] = "{forged}"
        with self.assertRaises(ValueError):
            build_relation_witness(self.case, "parent_process", ["E001"], ["E002"], ["E001", "E002"])


if __name__ == "__main__":
    unittest.main()
