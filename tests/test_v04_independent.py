"""Frozen, separately authored v0.4 inputs checked only through the public API."""

import ast
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import unittest

from evaluation.v04.run_validation import (
    HERE, PUBLIC_SHA256, SYNTHETIC_SHA256, load_inputs, score_public, score_synthetic,
)


class FrozenInputTests(unittest.TestCase):
    def test_exact_fixed_public_file_and_license(self):
        dataset, raw = load_inputs()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), PUBLIC_SHA256)
        self.assertEqual(len(raw), 225216)
        lines = raw.decode("utf-8").splitlines()
        self.assertEqual(len(lines), 2000)
        self.assertTrue(all(re.match(r"^[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\S+\s+sshd\[\d+\]:", line) for line in lines))
        license_text = (HERE / "LICENSE-Loghub.txt").read_text()
        self.assertIn("research or academic work", license_text)
        manifest = json.loads((HERE / "source-manifest.json").read_text())
        self.assertEqual(manifest["commit"], "dd61d0952749ee7963bde24220d1be5ede023033")
        for item in manifest["files"]:
            self.assertEqual(hashlib.sha256((HERE / item["path"]).read_bytes()).hexdigest(), item["sha256"])

    def test_synthetic_labels_are_frozen_outside_request(self):
        dataset, _ = load_inputs()
        manifest = json.loads((HERE / "synthetic-freeze.json").read_text())
        self.assertEqual(manifest["sha256"], SYNTHETIC_SHA256)
        self.assertEqual(len(dataset["cases"]), 19)
        self.assertEqual(len({case["id"] for case in dataset["cases"]}), 19)
        for case in dataset["cases"]:
            self.assertEqual(set(case["request"]), {"filename", "text", "format", "window_seconds", "threshold"})
            self.assertEqual(case["request"]["window_seconds"], 300)
            self.assertEqual(case["request"]["threshold"], 5)
            self.assertEqual(case["truth"]["expected_record_count"], len(case["request"]["text"].splitlines()))

    def test_scorer_does_not_import_internal_label_functions(self):
        tree = ast.parse((HERE / "run_validation.py").read_text())
        imported = []
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("agentguard"):
                imported.append((node.module, [name.name for name in node.names]))
        self.assertEqual(imported, [("agentguard.batch", ["AnalysisRunner"])])

    def test_scorer_detects_wrong_rule_duplicate_and_missing_record(self):
        dataset, _ = load_inputs()
        case = dataset["cases"][0]
        correct = {"status": "completed", "audit": {"valid": True},
                   "records": [{}] * 5, "templates": [], "detections": [],
                   "correlations": [{"rule_id": "ag_failed_burst"}]}
        self.assertTrue(score_synthetic(case, correct)["passed"])
        for alteration in ("wrong", "duplicate", "missing", "audit"):
            result = deepcopy(correct)
            if alteration == "wrong":
                result["correlations"] = [{"rule_id": "ag_password_spray"}]
            elif alteration == "duplicate":
                result["correlations"].append({"rule_id": "ag_failed_burst"})
            elif alteration == "missing":
                result["records"].pop()
            else:
                result["audit"]["valid"] = False
            self.assertFalse(score_synthetic(case, result)["passed"], alteration)


class IndependentBatchTests(unittest.TestCase):
    def test_nineteen_frozen_boundaries(self):
        from agentguard.batch import AnalysisRunner
        dataset, _ = load_inputs()
        for case in dataset["cases"]:
            with self.subTest(case=case["id"], title=case["title"]):
                request = deepcopy(case["request"])
                result = AnalysisRunner("test-independent-" + case["id"], request).execute()
                score = score_synthetic(case, result)
                self.assertTrue(score["passed"], score)
                self.assertEqual(request, case["request"], "public runner mutated its supplied request")

    def test_public_2k_parsing_scale_not_security_accuracy(self):
        from agentguard.batch import AnalysisRunner
        _, raw = load_inputs()
        request = {"filename": "OpenSSH_2k.log", "text": raw.decode("utf-8"),
                   "format": "syslog", "window_seconds": 300, "threshold": 5}
        result = AnalysisRunner("test-independent-public-2k", request).execute()
        score = score_public(result)
        self.assertTrue(score["passed"], score)


if __name__ == "__main__":
    unittest.main()
