"""Offline tests for the frozen public-capture acceptance checks."""

import copy
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
from validate_windows import load_inputs, score_case, validate


class PublicWindowsCaptureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _, expectations = load_inputs()
        cls.cases = {item["id"]: item for item in expectations["cases"]}
        cls.summary, results = validate()
        cls.runs = {item["case_id"]: item["run"] for item in results["runs"]}

    def test_three_frozen_native_xml_captures(self):
        self.assertTrue(self.summary["all_passed"], self.summary["cases"])
        self.assertEqual(sum(item["actual_events"] for item in self.summary["cases"]), 931)
        self.assertEqual(sum(item["original_xml_event_mapping_checks"] for item in self.summary["cases"]), 931)

    def test_source_replacement_is_not_accepted(self):
        run = copy.deepcopy(self.runs["W02"])
        run["provenance"]["import_adapter"]["original_text"] += " "
        self.assertFalse(score_case(self.cases["W02"], run)["passed"])

    def test_wrong_original_event_mapping_is_not_accepted(self):
        run = copy.deepcopy(self.runs["W01"])
        run["provenance"]["import_adapter"]["line_map"][1]["char_start"] += 1
        score = score_case(self.cases["W01"], run)
        self.assertFalse(score["passed"])
        self.assertTrue(any("source mapping" in error for error in score["errors"]))

    def test_finding_objects_do_not_replace_record_match_counts(self):
        run = copy.deepcopy(self.runs["W01"])
        selected = next(item for item in run["detections"]
                        if item["rule_id"] == "66b6be3d-55d0-4f47-9855-d69df21740ea")
        selected["match_count"] = 1
        self.assertFalse(score_case(self.cases["W01"], run)["passed"])

    def test_same_event_id_counts_cannot_hide_lost_entity_fields(self):
        run = copy.deepcopy(self.runs["W03"])
        run["records"][31]["fields"]["SourceProcessGUID"] = "{DIFFERENT-GUID}"
        score = score_case(self.cases["W03"], run)
        self.assertFalse(score["passed"])
        self.assertTrue(any("process-identifier" in error for error in score["errors"]))


if __name__ == "__main__":
    unittest.main()
