"""Frozen cross-incident/batch context boundaries; no network or model calls."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

from agentguard import batch
from agentguard.security import digest
from agentguard.windows_case import build_case, verify_case, MAX_MODEL_BYTES, _size
from agentguard.windows_context import build_context_case, verify_context_sources
from agentguard.windows_incidents import aggregate_incidents, select_related, build_relation_witness
from tests.test_windows_incidents import event
from tests.test_windows_case import hay_job


def source(rows, ident="a" * 16):
    value = batch.AnalysisRunner(ident, {"format": "windows_event", "filename": ident+".jsonl",
        "text": "\n".join(json.dumps(row) for row in rows)}).execute()
    if not batch.verify_analysis(value)["valid"]:
        raise AssertionError("invalid fixture")
    return value


def reseal(case):
    case["case_digest"] = digest({k: v for k, v in case.items() if k != "case_digest"})
    return case


class WindowsContextTests(unittest.TestCase):
    def assert_valid(self, case, sources=None):
        checked = verify_case(case)
        self.assertTrue(checked["valid"], checked["errors"])
        if sources is not None:
            checked = verify_context_sources(case, sources)
            self.assertTrue(checked["valid"], checked["errors"])

    def make_cross(self, **kwargs):
        child = source([event(second=2, ProcessGuid="{child}", ParentProcessGuid="{parent}",
            Image="C:\\Windows\\net.exe", CommandLine="net user fixture /add")])
        parent = source([event(ProcessGuid="{parent}", Image="cmd.exe"),
            event(22, second=1, ProcessGuid="{parent}", QueryName="example.test")], "b"*16)
        sources = [{"analysis": child}, {"analysis": parent}]
        primary = build_case(child)
        case = build_context_case(primary, sources, **kwargs)
        return case, primary, sources

    def test_same_batch_other_incident_access_activity_is_added_and_queryable(self):
        # Event10 belongs to its target's work group, but is a direct observation
        # of the source process. Discovery may expose it without merging groups.
        original = source([event(ProcessGuid="{child}", Image="cmd.exe"),
            event(10, second=1, SourceProcessGUID="{child}", TargetProcessGUID="{other}")])
        self.assertEqual(aggregate_incidents(original)["incident_count"], 2)
        primary = build_case(original, None, ["L000001"])
        sources = [{"analysis": original}]
        case = build_context_case(primary, sources)
        self.assert_valid(case, sources)
        self.assertEqual(case["selection"]["requested_ids"], ["L000001"])
        self.assertEqual(case["evidence"][:1], primary["evidence"])
        self.assertEqual(case["indicators"][:len(primary["indicators"])], primary["indicators"])
        self.assertEqual(case["context"]["coverage"]["same_batch_added_records"], 1)
        self.assertEqual(case["context"]["evidence_origins"]["E002"]["record_id"], "L000002")
        self.assertEqual(case["evidence"][1]["content"]["record_id"], "L000002")
        self.assertEqual(select_related(case, {"kind": "process_activity", "anchor_ids": ["E001"],
            "existing_ids": ["E001"], "limit": 12})["evidence_ids"], ["E002"])

    def test_cross_batch_original_ids_remain_distinct_and_primary_bytes_unchanged(self):
        case, primary, sources = self.make_cross()
        self.assert_valid(case, sources)
        self.assertEqual(case["primary_case"], primary)
        self.assertEqual(case["evidence"][:1], primary["evidence"])
        self.assertEqual(case["model_views"][:1], primary["model_views"])
        self.assertEqual(case["indicators"][:len(primary["indicators"])], primary["indicators"])
        self.assertEqual(case["evidence"][1]["content"]["record_id"], "b"*16+":L000001")
        self.assertEqual(case["context"]["evidence_origins"]["E002"]["scope"], "cross_batch")
        self.assertEqual(case["context"]["coverage"]["cross_batch_added_records"], 2)
        self.assertEqual(case["context"]["coverage"]["source_reference_records"], 3)
        self.assertEqual(len({r["record_id"] for r in case["record_manifest"]}), 3)
        self.assertEqual({e["content"]["record_id"] for e in case["evidence"]},
                         {r["record_id"] for r in case["record_manifest"]})
        query = select_related(case, {"kind": "parent_process", "anchor_ids": ["E001"],
            "existing_ids": ["E001"], "limit": 12})
        self.assertEqual(query["evidence_ids"], ["E002"])
        witness = build_relation_witness(case, "parent_process", ["E001"], ["E002"], ["E001", "E002"])
        self.assertEqual(witness["matches"][0]["record_ids"], ["L000001", "b"*16+":L000001"])
        # Parent activity is newly disclosed only through a later bounded query.
        activity = select_related(case, {"kind": "process_activity", "anchor_ids": ["E002"],
            "existing_ids": ["E001", "E002"], "limit": 12})
        self.assertEqual(activity["evidence_ids"], ["E003"])

    def test_duplicate_import_is_not_new_evidence_or_new_unique_pool_event(self):
        raw = event(ProcessGuid="{one}", Image="cmd.exe")
        original, duplicate = source([raw]), source([raw], "b"*16)
        sources = [{"analysis": original}, {"analysis": duplicate}]
        case = build_context_case(build_case(original), sources)
        self.assert_valid(case, sources)
        coverage = case["context"]["coverage"]
        self.assertEqual(coverage["scanned_source_records"], 2)
        self.assertEqual(coverage["duplicate_records"], 1)
        self.assertEqual(coverage["added_records"], 0)
        self.assertEqual(coverage["unique_pool_events"], 1)
        self.assertEqual(case["source_cases"], [])
        self.assertEqual(case["context"]["source_summaries"][1]["selected_records"], 0)

    def test_duplicate_external_sources_choose_one_deterministic_reference(self):
        case, primary, sources = self.make_cross()
        copy_source = source([event(ProcessGuid="{parent}", Image="cmd.exe"),
            event(22, second=1, ProcessGuid="{parent}", QueryName="example.test")], "c"*16)
        expanded = sources+[{"analysis": copy_source}]
        value = build_context_case(primary, list(reversed(expanded)))
        self.assert_valid(value, expanded)
        self.assertEqual(value["evidence"], case["evidence"])
        self.assertEqual(value["context"]["coverage"]["duplicate_records"], 2)
        self.assertEqual(value["context"]["coverage"]["unique_pool_events"], 3)

    def test_host_time_pid_and_generic_user_do_not_expand_scope(self):
        original = source([event(ProcessGuid="{child}", User="NT AUTHORITY\\SYSTEM", ProcessId="12")])
        other = source([event(host="win-b", ProcessGuid="{child}"),
            event(minute=6, ProcessGuid="{child}"),
            event(ProcessGuid="{other}", User="NT AUTHORITY\\SYSTEM", ProcessId="12")], "b"*16)
        sources = [{"analysis": original}, {"analysis": other}]
        case = build_context_case(build_case(original), sources)
        self.assert_valid(case, sources)
        self.assertEqual(case["context"]["coverage"]["added_records"], 0)
        self.assertEqual(case["context"]["coverage"]["excluded_by_reason"],
            {"other_host": 1, "outside_window": 1, "no_strong_relation": 1})

    def test_common_access_source_is_not_an_anchor_bridge(self):
        original = source([event(10, SourceProcessGUID="{csrss}", TargetProcessGUID="{target}")])
        other = source([event(10, SourceProcessGUID="{csrss}", TargetProcessGUID="{unrelated}")], "b"*16)
        case = build_context_case(build_case(original), [{"analysis": original}, {"analysis": other}])
        self.assertEqual(case["context"]["coverage"]["added_records"], 0)
        self.assert_valid(case)

    def test_explicit_window_applies_to_discovery_queries_and_witnesses(self):
        original = source([event(minute=8, ProcessGuid="{child}", ParentProcessGuid="{parent}")])
        parent = source([event(ProcessGuid="{parent}")], "b"*16)
        sources = [{"analysis": original}, {"analysis": parent}]
        primary = build_case(original)
        bounded = build_context_case(primary, sources)
        self.assertEqual(bounded["context"]["coverage"]["added_records"], 0)
        wider = build_context_case(primary, sources, window_seconds=600)
        self.assert_valid(wider, sources)
        result = select_related(wider, {"kind": "parent_process", "anchor_ids": ["E001"], "existing_ids": ["E001"]})
        self.assertEqual(result["evidence_ids"], ["E002"])
        witness = build_relation_witness(wider, "parent_process", ["E001"], ["E002"], ["E001", "E002"])
        self.assertEqual(witness["matches"][0]["checks"][-1]["window_seconds"], 600)
        self.assertEqual(wider["source_cases"][0]["incident_groups"][0]["window_seconds"], 300)

    def test_account_context_requires_remote_ip_or_sid(self):
        original = source([event(4625, security=True, TargetUserName="alice", IpAddress="192.0.2.1")])
        other = source([event(4624, security=True, TargetUserName="alice", IpAddress="192.0.2.1"),
            event(4624, security=True, TargetUserName="alice", IpAddress="192.0.2.2")], "b"*16)
        sources = [{"analysis": original}, {"analysis": other}]
        case = build_context_case(build_case(original), sources)
        self.assert_valid(case, sources)
        self.assertEqual(case["context"]["coverage"]["added_records"], 1)
        self.assertEqual(select_related(case, {"kind": "account_context", "anchor_ids": ["E001"],
            "existing_ids": ["E001"]})["evidence_ids"], ["E002"])

    def test_source_hayabusa_rows_remap_and_primary_indicators_stay_exact(self):
        case, primary, sources = self.make_cross()
        first, second = [s["analysis"] for s in sources]
        primary_job, context_job = hay_job(first), hay_job(second)
        primary = build_case(first, primary_job)
        sources = [{"analysis": first, "hayabusa_job": primary_job}, {"analysis": second, "hayabusa_job": context_job}]
        case = build_context_case(primary, sources)
        self.assert_valid(case, sources)
        self.assertEqual(case["indicators"][:len(primary["indicators"])], primary["indicators"])
        appended = case["indicators"][len(primary["indicators"]):]
        self.assertTrue(any(i["engine"] == "hayabusa" and i["evidence_ids"] == ["E002"] for i in appended))
        self.assertEqual(case["external_evidence"][-1]["record_id"], "b"*16+":L000001")

    def test_budget_omissions_and_repeated_records_are_disclosed(self):
        original = source([event(ProcessGuid="{one}")])
        rows = [event(11, second=i%60, minute=i//60, ProcessGuid="{one}", TargetFilename="C:\\fixture-"+str(i)+".txt") for i in range(100)]
        other = source(rows, "b"*16)
        sources = [{"analysis": original}, {"analysis": other}]
        case = build_context_case(build_case(original), sources)
        self.assert_valid(case, sources)
        coverage = case["context"]["coverage"]
        self.assertGreater(coverage["added_records"], 0)
        self.assertGreater(coverage["omitted_records"], 0)
        self.assertEqual(coverage["added_records"]+coverage["omitted_records"], 100)
        self.assertLessEqual(len(case["evidence"]), 80)
        self.assertLessEqual(_size(case["model_views"]), MAX_MODEL_BYTES)
        self.assertTrue(coverage["omitted_examples"])

    def test_offline_recomputation_rejects_resealed_derived_tampering(self):
        original, _, _ = self.make_cross()
        mutations = [lambda c: c["context"]["evidence_origins"]["E002"].update(record_id="L999999"),
            lambda c: c["context"]["coverage"].update(added_records=999),
            lambda c: c["context"].update(scope="all_hosts"),
            lambda c: c["evidence"][1]["content"]["fields"].update(ProcessGuid="{forged}"),
            lambda c: c["model_views"][1]["content"].update(record_id="L999999"),
            lambda c: c["source_cases"][0]["incident_groups"][0].update(id="INC-"+"0"*16),
            lambda c: c["source_cases"][0]["case"]["evidence"][0]["content"].update(raw="{}"),
            lambda c: c["role_catalog"]["process"]["evidence_ids"].append("E999")]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                changed = deepcopy(original)
                mutate(changed)
                self.assertFalse(verify_case(reseal(changed))["valid"])

    def test_full_source_replay_checks_zero_selected_source_claims(self):
        original = source([event(ProcessGuid="{one}")])
        unrelated = source([event(ProcessGuid="{other}")], "b"*16)
        sources = [{"analysis": original}, {"analysis": unrelated}]
        case = build_context_case(build_case(original), sources)
        self.assert_valid(case, sources)
        self.assertFalse(verify_context_sources(case, [{"analysis": original}])["valid"])
        # Offline counts describe a recorded scan, not proof of uncarried rows.
        altered = deepcopy(case)
        altered["context"]["source_summaries"][1]["analysis_digest"] = "0"*64
        self.assertFalse(verify_context_sources(reseal(altered), sources)["valid"])

    def test_scan_metadata_cannot_hide_contributing_sources_or_use_boolean_counts(self):
        original, _, _ = self.make_cross()
        mutations = [lambda c: c["context"]["coverage"].update(already_primary_records=True),
            lambda c: c["context"]["coverage"].update(scan_counts_require_original_batches=False),
            lambda c: c["context"]["source_summaries"][0].update(input_sha256="0"*64),
            lambda c: c["context"]["source_summaries"].pop(),
            lambda c: c["context"]["coverage"].update(excluded_by_reason={"invented": 1}),
            lambda c: c["context"]["source_summaries"][1].update(selected_records=0, selected_original_record_ids=[])]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                changed = deepcopy(original)
                mutate(changed)
                self.assertFalse(verify_case(reseal(changed))["valid"])

    def test_primary_raw_duplicates_remain_preserved_and_unique_events_are_distinct(self):
        raw = event(ProcessGuid="{one}")
        original = source([raw, raw])
        primary = build_case(original)
        case = build_context_case(primary, [{"analysis": original}])
        self.assert_valid(case)
        self.assertEqual(case["evidence"], primary["evidence"])
        self.assertEqual(case["context"]["coverage"]["pool_records"], 2)
        self.assertEqual(case["context"]["coverage"]["unique_pool_events"], 1)

    def test_invalid_windows_sources_and_windows_are_rejected(self):
        original = source([event(ProcessGuid="{one}")])
        primary = build_case(original)
        for window in (0, 3601, True, "300", 1.5):
            with self.subTest(window=window), self.assertRaises(ValueError):
                build_context_case(primary, [{"analysis": original}], window_seconds=window)
        with self.assertRaises(ValueError):
            build_context_case(primary, [{"analysis": original}]*9)
        with self.assertRaises(ValueError):
            build_context_case(primary, [{"analysis": original}]*2)
        changed = source([event(ProcessGuid="{changed}")])
        with self.assertRaises(ValueError):
            build_context_case(primary, [{"analysis": changed}])

    def test_persisted_case_budget_rejects_before_execution_without_dropping_evidence(self):
        case, primary, sources = self.make_cross()
        # Mirror the server's on-disk JSON formatting; canonical/minified JSON
        # is smaller and would miss large manifest/indentation overhead.
        exact_bytes = len(json.dumps(case, ensure_ascii=False, indent=2, allow_nan=False).encode("utf-8"))
        with patch("agentguard.windows_context.MAX_CASE_JSON_BYTES", exact_bytes):
            self.assertEqual(build_context_case(primary, sources), case)
            self.assert_valid(case)
        original = deepcopy(primary)
        with patch("agentguard.windows_context.MAX_CASE_JSON_BYTES", exact_bytes-1):
            with self.assertRaisesRegex(ValueError, "持久化预算.*缩小原始批次范围"):
                build_context_case(primary, sources)
            checked = verify_case(case)
            self.assertFalse(checked["valid"])
            self.assertIn("持久化预算", checked["errors"][0])
        self.assertEqual(primary, original)
        self.assertEqual(len(case["evidence"]), 3)


if __name__ == "__main__":
    unittest.main()
