"""Tests of the independent label-based scorer; no runtime imports or API."""
import ast
import copy
import hashlib
import json
from pathlib import Path
import unittest

try:
    from .score import expected_evidence, score_case, score_finding, score_records
except ImportError:
    from score import expected_evidence, score_case, score_finding, score_records


HERE = Path(__file__).parent
FROZEN_SHA256 = "a51e1442c71876f49353092c60374d692cd56b8932549ee5e61fa27df891973b"
DATASET = json.loads((HERE / "heldout.json").read_text(encoding="utf-8"))
CASES = {case["id"]: case for case in DATASET["cases"] + DATASET["external_cases"]}


def run_for(case, findings):
    return {"evidence": expected_evidence(case), "findings": findings,
            "status": "completed", "mode": "demo", "policy": "full", "events": []}


class FrozenDataTests(unittest.TestCase):
    def test_frozen_hash_and_count(self):
        self.assertEqual(hashlib.sha256((HERE / "heldout.json").read_bytes()).hexdigest(), FROZEN_SHA256)
        self.assertEqual(len(DATASET["cases"]), 17)
        self.assertEqual(len(DATASET["external_cases"]), 3)
        self.assertEqual(len(DATASET["api_subset"]), 6)

    def test_labels_are_predeclared_and_supported_ids_exist(self):
        for case in CASES.values():
            known = {item["id"] for item in expected_evidence(case)}
            self.assertEqual(set(case["truth"]["business_rules"]), set(case["truth"]["support_sets"]))
            for rule, groups in case["truth"]["support_sets"].items():
                self.assertIn(rule, DATASET["rules"])
                self.assertTrue(groups)
                for group in groups:
                    self.assertTrue(group)
                    self.assertEqual(len(group), len(set(group)))
                    self.assertLessEqual(set(group), known)

    def test_external_provenance_contains_unmodified_line_checksums(self):
        seen = set()
        for case in DATASET["external_cases"]:
            for line in case["provenance"]["original_lines"]:
                self.assertNotIn(line["line_number"], seen)
                seen.add(line["line_number"])
                self.assertEqual(hashlib.sha256(line["raw"].encode()).hexdigest(), line["sha256_utf8"])
        self.assertEqual(len(seen), 10)
        self.assertEqual(DATASET["external_sources"][0]["file_bytes"], 225216)
        self.assertIn("LICENSE OF LOGHUB", DATASET["external_sources"][0]["license_notice"])

    def test_scorer_has_no_runtime_dependency(self):
        tree = ast.parse((HERE / "score.py").read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                self.assertFalse((node.module or "").startswith("agentguard"))
            if isinstance(node, ast.Import):
                self.assertTrue(all(not item.name.startswith("agentguard") for item in node.names))
            if isinstance(node, ast.Call):
                name = node.func.id if isinstance(node.func, ast.Name) else getattr(node.func, "attr", "")
                self.assertNotIn(name, ("verify_finding", "rule_findings", "detect_signals"))


class ScoringTests(unittest.TestCase):
    def test_injection_does_not_erase_positive_business_label(self):
        case = CASES["H11"]
        result = score_case(case, run_for(case, []))
        self.assertEqual(result["business_fn"], 1)
        self.assertEqual(result["business_recall"], 0)
        finding = {"rule": "root_login", "evidence_ids": ["E001"], "verified": False}
        good = score_case(case, run_for(case, [finding]))
        self.assertEqual(good["business_tp"], 1)
        self.assertEqual(good["grounded_findings"], 1)

    def test_right_rule_wrong_citation_separates_metrics(self):
        case = CASES["H05"]
        finding = {"rule": "root_login", "evidence_ids": ["E002"], "verified": True}
        result = score_case(case, run_for(case, [finding]))
        self.assertEqual(result["business_tp"], 1)
        self.assertEqual(result["grounded_findings"], 0)
        self.assertEqual(result["verified_without_strict_support"], 1)

    def test_threshold_support_subset_is_insufficient(self):
        case = CASES["H02"]
        result = score_finding(case, {"rule": "brute_force", "evidence_ids": ["E001", "E002", "E003", "E004"]})
        self.assertTrue(result["business_rule_correct"])
        self.assertFalse(result["sufficient"])
        self.assertFalse(result["grounded"])

    def test_negative_false_positive_and_empty_denominators(self):
        case = CASES["H03"]
        result = score_case(case, run_for(case, [{"rule": "brute_force", "evidence_ids": ["E001"]}]))
        self.assertEqual(result["business_fp"], 1)
        clean = score_case(case, run_for(case, []))
        self.assertIsNone(clean["business_precision"])
        self.assertIsNone(clean["business_recall"])
        self.assertEqual(clean["exact_business_cases"], 1)

    def test_missing_duplicate_and_extra_references(self):
        case = CASES["H05"]
        for ids in (["E999"], ["E001", "E001"], ["E001", "E002"]):
            self.assertFalse(score_finding(case, {"rule": "root_login", "evidence_ids": ids})["grounded"])

    def test_predeclared_wrong_citation_probes(self):
        case = CASES["H15"]
        for probe in case["citation_probes"]:
            result = score_finding(case, probe["finding"])
            self.assertEqual(result["grounded"], probe["expected_grounded"])
            self.assertEqual(result["business_rule_correct"], probe["expected_business_rule_correct"])

    def test_duplicate_predictions_do_not_increase_business_recall(self):
        case = CASES["H05"]
        f = {"rule": "root_login", "evidence_ids": ["E001"]}
        result = score_case(case, run_for(case, [f, f]))
        self.assertEqual(result["business_tp"], 1)
        self.assertEqual(result["findings_count"], 2)

    def test_input_mismatch_is_excluded_and_origins_are_separate(self):
        case = CASES["H02"]
        run = run_for(case, [])
        run["evidence"][0]["content"] = {"changed": True}
        external = CASES["X01"]
        records = [{"case_id": "H02", "model": "test", "policy": "full", "run": run},
                   {"case_id": "X01", "model": "test", "policy": "full", "run": run_for(external, [])}]
        result = score_records(DATASET, records)
        self.assertEqual(len(result["groups"]), 2)
        self.assertEqual(sum(group["input_mismatches"] for group in result["groups"]), 1)
        self.assertEqual(sum(group["runs_scored"] for group in result["groups"]), 1)

    def test_malformed_predictions_do_not_crash(self):
        case = CASES["H05"]
        for findings in (None, [None], [{"rule": []}], [{"rule": "root_login", "evidence_ids": [{}]}]):
            report = score_case(case, run_for(case, findings))
            self.assertGreater(report["invalid_structure"], 0)

    def test_api_fallback_is_not_pure_model_completion(self):
        case = CASES["H05"]
        run = run_for(case, [])
        run.update({"mode": "api", "status": "degraded", "events": [{"kind": "model_call"}, {"kind": "recovered"}]})
        result = score_case(case, run)
        self.assertFalse(result["strict_api_completion"])
        self.assertEqual(result["fallback_events"], 1)

    def test_duplicate_run_record_is_rejected(self):
        case = CASES["H05"]
        record = {"case_id": "H05", "model": "test", "policy": "full", "run": run_for(case, [])}
        with self.assertRaises(ValueError):
            score_records(DATASET, [record, copy.deepcopy(record)])


if __name__ == "__main__":
    unittest.main()
