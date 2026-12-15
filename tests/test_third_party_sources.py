"""Local source provenance checks and fixed-source Sigma build regression tests."""

from contextlib import contextmanager
import builtins
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from scripts.verify_sources import ROOT, SIGMA_PINS, SourceVerificationError, safe_path, verify_sources


@contextmanager
def reviewed_copy():
    # Copy only public source/license assets, never the app's local history/key dir.
    with tempfile.TemporaryDirectory(prefix="agentguard-source-check-") as folder:
        root = Path(folder)
        shutil.copytree(ROOT / "third_party", root / "third_party")
        shutil.copytree(ROOT / "agentguard" / "_vendor", root / "agentguard" / "_vendor",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        data = root / "agentguard" / "data"
        data.mkdir(parents=True)
        for name in ("components.json", "sigma_rules.json"):
            shutil.copyfile(ROOT / "agentguard" / "data" / name, data / name)
        shutil.copyfile(ROOT / "agentguard" / "log_mining.py", root / "agentguard" / "log_mining.py")
        yield root


def mutate_json(root, relative, transform):
    path = root / relative
    value = json.loads(path.read_text(encoding="utf-8"))
    transform(value)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


class ThirdPartySourceTests(unittest.TestCase):
    def test_current_three_components_and_catalog_match_fixed_sources(self):
        result = verify_sources()
        self.assertTrue(result["valid"], result["errors"])
        self.assertEqual({item["id"] for item in result["components"]}, {"drain3", "camel", "sigma"})
        self.assertIn("agentguard/data/components.json", result["checked_files"])
        self.assertIn("agentguard/data/sigma_rules.json", result["checked_files"])
        self.assertEqual(next(item["compiled_rules"] for item in result["components"] if item["id"] == "sigma"), 11)

    def test_verifier_needs_no_yaml_parser_or_network_library(self):
        original = builtins.__import__
        def guarded(name, *args, **kwargs):
            if name.split(".")[0] in {"yaml", "requests", "httpx", "sigma"}:
                raise AssertionError("unexpected dependency: " + name)
            return original(name, *args, **kwargs)
        with patch("builtins.__import__", side_effect=guarded):
            self.assertTrue(verify_sources()["valid"])

    def test_changed_vendored_source_is_rejected(self):
        paths = ["agentguard/_vendor/drain3/drain.py", "agentguard/_vendor/cachetools/cache.py",
                 "agentguard/_vendor/camel/utils.py"]
        for relative in paths:
            with self.subTest(path=relative), reviewed_copy() as root:
                path = root / relative
                path.write_bytes(path.read_bytes() + b"\n# unexpected local change\n")
                result = verify_sources(root)
                self.assertFalse(result["valid"])
                self.assertTrue(any(relative in error for error in result["errors"]))

    def test_license_or_attribution_removal_is_rejected(self):
        paths = ["third_party/drain3/LICENSE-SimpleProfiler-Apache-2.0.txt",
                 "agentguard/_vendor/cachetools/LICENSE", "third_party/camel/LICENSE",
                 "third_party/camel/NOTICE", "third_party/sigma/LICENSE.Detection.Rules.md"]
        for relative in paths:
            with self.subTest(path=relative), reviewed_copy() as root:
                (root / relative).unlink()
                self.assertFalse(verify_sources(root)["valid"])

    def test_rehashing_changed_yaml_into_manifest_does_not_repin_it(self):
        import hashlib
        relative = next(iter(SIGMA_PINS))
        with reviewed_copy() as root:
            path = root / "third_party" / "sigma" / "original" / relative
            path.write_bytes(path.read_bytes() + b"\n# altered\n")
            new_hash = hashlib.sha256(path.read_bytes()).hexdigest()
            mutate_json(root, "third_party/sigma/PROVENANCE.json", lambda document: document["files"][0].update(sha256=new_hash))
            result = verify_sources(root)
            self.assertFalse(result["valid"])
            self.assertTrue(any("PROVENANCE.json" in error for error in result["errors"]))

    def test_changed_manifest_commit_is_rejected(self):
        with reviewed_copy() as root:
            mutate_json(root, "third_party/camel/PROVENANCE.json", lambda document: document.update(commit="0" * 40))
            self.assertFalse(verify_sources(root)["valid"])

    def test_compiled_semantics_author_and_source_metadata_are_bound(self):
        alterations = (
            lambda rule: rule["detection"].update(condition="not keywords"),
            lambda rule: rule["logsource"].update(service="cron"),
            lambda rule: rule.update(author="changed author"),
            lambda rule: rule.update(source_url="https://github.com/SigmaHQ/sigma/blob/master/changed.yml"),
            lambda rule: rule.update(source_sha256="0" * 64),
            lambda rule: rule.update(license="MIT"),
        )
        for index, change in enumerate(alterations):
            with self.subTest(alteration=index), reviewed_copy() as root:
                mutate_json(root, "agentguard/data/sigma_rules.json", lambda document: change(document["rules"][0]))
                result = verify_sources(root)
                self.assertFalse(result["valid"])
                self.assertTrue(any(error.startswith("sigma:") for error in result["errors"]))

    def test_duplicate_compiled_rule_cannot_replace_another(self):
        with reviewed_copy() as root:
            def duplicate(document):
                document["rules"][1] = document["rules"][0]
            mutate_json(root, "agentguard/data/sigma_rules.json", duplicate)
            self.assertFalse(verify_sources(root)["valid"])

    def test_catalog_cannot_misstate_commit_license_or_source_files(self):
        alterations = (
            lambda item: item.update(commit="a" * 40),
            lambda item: item.update(license="CC0"),
            lambda item: item.update(files=[]),
            lambda item: item.update(source_url="https://example.invalid/changed"),
        )
        for index, change in enumerate(alterations):
            with self.subTest(alteration=index), reviewed_copy() as root:
                mutate_json(root, "agentguard/data/components.json", lambda document: change(document["components"][0]))
                result = verify_sources(root)
                self.assertFalse(result["valid"])
                self.assertTrue(any(error.startswith("catalog:") for error in result["errors"]))

    def test_malformed_compiled_json_is_a_verification_failure(self):
        with reviewed_copy() as root:
            (root / "agentguard/data/sigma_rules.json").write_text("not JSON")
            self.assertFalse(verify_sources(root)["valid"])

    def test_source_paths_cannot_escape_selected_project(self):
        with tempfile.TemporaryDirectory() as folder:
            for path in ("../outside", "/tmp/outside"):
                with self.subTest(path=path), self.assertRaises(SourceVerificationError):
                    safe_path(folder, path)
            (Path(folder) / "escape").symlink_to(Path(folder).parent, target_is_directory=True)
            with self.assertRaises(SourceVerificationError):
                safe_path(folder, "escape/outside")


@unittest.skipUnless(importlib.util.find_spec("yaml") is not None, "PyYAML is optional and required only for build reproduction tests")
class SigmaBuildTests(unittest.TestCase):
    def test_independent_yaml_rebuild_matches_entire_existing_json(self):
        from scripts.build_sigma_subset import build_document
        rebuilt = build_document()
        current = json.loads((ROOT / "agentguard/data/sigma_rules.json").read_text())
        self.assertEqual(rebuilt, current)
        self.assertEqual(len(rebuilt["rules"]), 11)

    def test_build_uses_original_conditions_and_preserves_localized_title(self):
        from scripts.build_sigma_subset import build_document
        with reviewed_copy() as root:
            def alter(document):
                document["rules"][0]["title_zh"] = "保留本地显示标题"
                document["rules"][0]["detection"]["condition"] = "invalid changed condition"
            mutate_json(root, "agentguard/data/sigma_rules.json", alter)
            rebuilt = build_document(root)
            self.assertEqual(rebuilt["rules"][0]["title_zh"], "保留本地显示标题")
            self.assertEqual(rebuilt["rules"][0]["detection"]["condition"], "keywords")
            # build_document is read-only: explicit --output is needed to write.
            unchanged = json.loads((root / "agentguard/data/sigma_rules.json").read_text())
            self.assertEqual(unchanged["rules"][0]["detection"]["condition"], "invalid changed condition")

    def test_build_rejects_modified_original_before_yaml_loading(self):
        from scripts.build_sigma_subset import build_document
        with reviewed_copy() as root:
            path = root / "third_party/sigma/original" / next(iter(SIGMA_PINS))
            path.write_text("!!python/object/apply:os.system ['must never execute']")
            with patch("yaml.safe_load", side_effect=AssertionError("tampered YAML reached parser")):
                with self.assertRaisesRegex(SourceVerificationError, "SHA-256 mismatch"):
                    build_document(root)


if __name__ == "__main__":
    unittest.main()
