"""Account lifecycle evidence from original Splunk XML and negative fixtures."""
from copy import deepcopy
import unittest

from agentguard.public_data import load_dataset
from agentguard.windows_case import build_case
from agentguard.windows_incidents import aggregate_incidents, build_relation_witness
from tests.test_windows_incidents import analysis, event


class PublicAccountContextTests(unittest.TestCase):
    def test_original_capture_groups_by_target_not_shared_operator(self):
        rows = [r["event"] for r in load_dataset("splunk-security-account")["records"]]
        source = analysis(rows)
        grouped = aggregate_incidents(source)
        self.assertEqual(grouped["incident_count"], 16)
        self.assertEqual({r["record_count"] for r in grouped["incidents"]}, {5})
        for group in grouped["incidents"]:
            self.assertIn("account_resolved_target", group["grouping_keys"])
        case = build_case(source, None, grouped["incidents"][0]["record_ids"])
        ids = [e["id"] for e in case["evidence"]]
        witness = build_relation_witness(case, "account_context", ids[:1], ids[1:], ids)
        self.assertTrue(witness["matches"])
        self.assertIn("没有数值 SID", str(witness))

    def test_numeric_sid_lifecycle_changes_form_exact_evidence_relation(self):
        rows = [event(eid, second=i, security=True, TargetSid="S-1-5-21-123-456-1001")
                for i, eid in enumerate((4720, 4722, 4724, 4738))]
        source = analysis(rows)
        self.assertEqual(aggregate_incidents(source)["incident_count"], 1)
        case = build_case(source)
        witness = build_relation_witness(case, "account_context", ["E001"], ["E002", "E003", "E004"],
                                         ["E001", "E002", "E003", "E004"])
        self.assertEqual(len(witness["matches"]), 3)

    def test_names_without_corroboration_or_different_domains_never_merge(self):
        base = dict(TargetUserName="alice", TargetDomainName="LAB", TargetSid="LAB\\alice", SubjectUserName="same-operator")
        rows = [event(4720, security=True, **base)]
        for i, updates in enumerate(({"TargetSid": "LAB\\other"}, {"TargetSid": ""},
                                     {"TargetDomainName": "OTHER", "TargetSid": "OTHER\\alice"},
                                     {"TargetUserName": "host$", "TargetSid": "LAB\\host$"}), 1):
            rows.append(event(4738, second=i, security=True, **{**base, **updates}))
        rows.append(event(4624, second=6, security=True, **base))
        self.assertEqual(aggregate_incidents(analysis(rows))["incident_count"], len(rows))


if __name__ == "__main__":
    unittest.main()
