"""Frozen provenance and independent YAML reconstruction for the v0.5 extension.

The six source byte sequences were independently compared with SigmaHQ/sigma
commit 05d1031f537e830b76da53bae2400c5814c89165 via git show. The license text is
the same fixed DRL 1.1 asset as the original subset, from the official license
repository commit bcbdc605172d00390572cd774ba395ec9e975dfc. No network is used here.
"""

import builtins
import copy
from datetime import date, datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
COMMIT = "05d1031f537e830b76da53bae2400c5814c89165"
MANIFEST_PATH = "third_party/sigma_windows/PROVENANCE.json"
COMPILED_PATH = "agentguard/data/sigma_windows_rules.json"
MANIFEST_SHA = "2b3510b016dbb78a4af062c31167657b42661287fbfd5f5d71a8d15c7922fcf8"
LICENSE_SHA = "d5f4c36a0528e01cfdd9e4fc60879201d3af49b41c520200643d321fe53da5f9"
LOCAL_FIELDS = {"title_zh", "source_url", "license", "source_sha256", "upstream_path"}
# path: (source-byte hash, canonical full-YAML hash, rule ID).
PINS = {
    "rules/windows/process_creation/proc_creation_win_net_user_add.yml": (
        "6e9c5d7ef5eaab2ecc8064d6f4176b22d9cd31676ad190ce554414212b7a4206",
        "c658d64d756a2f1a6414ed39c2a4132a5922685c2d2e4d769dfaacb7fea1c52e",
        "cd219ff3-fa99-45d4-8380-a7d15116c6dc"),
    "rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml": (
        "aaa77a412c21e6e98226e130b58f552c9e1a758bb0ae16822225b2fbc284b10c",
        "9d5c28cb2ed8078fb063613442b6cbb937606efb645f3a4ad01d98372723636c",
        "ca2092a1-c273-4878-9b4b-0d60115bf5ea"),
    "rules/windows/process_creation/proc_creation_win_susp_eventlog_clear.yml": (
        "8e7219c92a73b60128a7192521879f97407d37c12a1c567a6975247340cb5624",
        "753fbdbb7f591dab28b4d5cff159da201894871e23952cade81fe0ca2b45ce56",
        "cc36992a-4671-4f21-a91d-6c2b72a2edf5"),
    "rules/windows/process_creation/proc_creation_win_hktl_mimikatz_command_line.yml": (
        "4c09404614acf0ea647b33482d9e5314d43603f79b946f25c5cf124e16083992",
        "c2f74468a087ba0da0048f635583757ba89da6aa9e74c77b128f65ff2a5ccd0a",
        "a642964e-bead-4bed-8910-1bb4d63e3b4d"),
    "rules/windows/process_access/proc_access_win_lsass_dump_comsvcs_dll.yml": (
        "f5d1a158c4cce63db599f3ce4f231769304f3c7cbbc4909e25bf833028524e67",
        "53c6a2d46a9c82129c62c852dcef36277ced67dc37ff4d1789c544dd89a3616a",
        "a49fa4d5-11db-418c-8473-1e014a8dd462"),
    "rules/windows/registry/registry_set/registry_set_disable_defender_firewall.yml": (
        "c1f58cf72b157d6d538caf5bf6a7ef77291f6c6603373d9bc8200dcf22a227c7",
        "a3d5e0fa630e5f254c560f6709721dc867f859ae6836c0494503079bc716001a",
        "974515da-6cc5-4c95-ae65-f97f9150ec7f"),
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical_hash(value):
    return sha(json.dumps(value, sort_keys=True, ensure_ascii=False,
                          separators=(",", ":"), allow_nan=False).encode("utf-8"))


def verify_extension(root=ROOT):
    """Check compiled source semantics without importing YAML or runtime rules."""
    manifest_bytes = (root / MANIFEST_PATH).read_bytes()
    if sha(manifest_bytes) != MANIFEST_SHA:
        raise ValueError("fixed extension manifest changed")
    manifest = json.loads(manifest_bytes)
    if manifest["commit"] != COMMIT or manifest["license"] != "DRL-1.1":
        raise ValueError("commit or license differs")
    if sha((root / "third_party/sigma_windows/LICENSE.Detection.Rules.md").read_bytes()) != LICENSE_SHA:
        raise ValueError("license bytes differ")
    if manifest["license_sha256"] != LICENSE_SHA:
        raise ValueError("license hash differs")
    seen = set()
    for item in manifest["files"]:
        path = item["upstream_path"]
        if path not in PINS or path in seen or item["modified"] is not False:
            raise ValueError("unknown, duplicate or modified source")
        seen.add(path)
        source_sha, _, _ = PINS[path]
        expected_path = "third_party/sigma_windows/original/" + path
        if item["path"] != expected_path or item["sha256"] != source_sha:
            raise ValueError("source metadata differs")
        if sha((root / expected_path).read_bytes()) != source_sha:
            raise ValueError("fixed source bytes differ: " + path)
    if seen != set(PINS):
        raise ValueError("source subset is incomplete")
    compiled = json.loads((root / COMPILED_PATH).read_text(encoding="utf-8"))
    if compiled["component"] != manifest:
        raise ValueError("compiled component differs from provenance")
    seen = set()
    for rule in compiled["rules"]:
        path = rule["upstream_path"]
        if path not in PINS or path in seen:
            raise ValueError("unknown or duplicate compiled rule")
        seen.add(path)
        source_sha, semantic_sha, rule_id = PINS[path]
        upstream = {key: value for key, value in rule.items() if key not in LOCAL_FIELDS}
        if rule["id"] != rule_id or canonical_hash(upstream) != semantic_sha:
            raise ValueError("upstream semantics or attribution changed: " + path)
        if (rule["source_sha256"] != source_sha or rule["license"] != "DRL-1.1"
                or rule["source_url"] != "https://github.com/SigmaHQ/sigma/blob/" + COMMIT + "/" + path
                or not isinstance(rule["title_zh"], str) or not rule["title_zh"].strip()):
            raise ValueError("compiled attribution metadata differs: " + path)
    if seen != set(PINS):
        raise ValueError("compiled subset is incomplete")
    return compiled


class SigmaWindowsSourceTests(unittest.TestCase):
    def public_copy(self):
        temporary = tempfile.TemporaryDirectory(prefix="sigma-windows-check-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        shutil.copytree(ROOT / "third_party/sigma_windows", root / "third_party/sigma_windows")
        (root / "agentguard/data").mkdir(parents=True)
        shutil.copyfile(ROOT / COMPILED_PATH, root / COMPILED_PATH)
        return root

    def test_six_sources_manifest_license_and_compiled_semantics_match(self):
        self.assertEqual(len(verify_extension()["rules"]), 6)

    def test_no_yaml_or_network_library_needed_for_source_verification(self):
        original = builtins.__import__
        def guarded(name, *args, **kwargs):
            if name.split(".")[0] in {"yaml", "requests", "httpx", "urllib", "sigma"}:
                raise AssertionError("unexpected optional dependency")
            return original(name, *args, **kwargs)
        with patch("builtins.__import__", side_effect=guarded):
            verify_extension()

    def test_edited_yaml_cannot_be_authorized_by_rehashing_manifest(self):
        root = self.public_copy()
        manifest = json.loads((root / MANIFEST_PATH).read_text())
        source = root / manifest["files"][0]["path"]
        source.write_bytes(source.read_bytes() + b"\n# changed source\n")
        manifest["files"][0]["sha256"] = sha(source.read_bytes())
        (root / MANIFEST_PATH).write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError, "manifest changed"):
            verify_extension(root)

    def test_rule_author_condition_filters_and_false_positives_are_bound(self):
        changes = (
            lambda rule: rule.update(author="changed attribution"),
            lambda rule: rule["detection"].update(condition="selection_img"),
            lambda rule: rule["detection"].update(filter_optional_remote_signed={}),
            lambda rule: rule.update(falsepositives=["never"]),
            lambda rule: rule.update(source_url="https://example.invalid"),
        )
        for change in changes:
            with self.subTest(change=change):
                root = self.public_copy()
                compiled = json.loads((root / COMPILED_PATH).read_text())
                change(compiled["rules"][1])
                (root / COMPILED_PATH).write_text(json.dumps(compiled))
                with self.assertRaises(ValueError):
                    verify_extension(root)

    def test_license_removal_is_not_accepted(self):
        root = self.public_copy()
        (root / "third_party/sigma_windows/LICENSE.Detection.Rules.md").unlink()
        with self.assertRaises(OSError):
            verify_extension(root)

    def test_duplicate_rule_cannot_replace_a_different_rule(self):
        root = self.public_copy()
        compiled = json.loads((root / COMPILED_PATH).read_text())
        compiled["rules"][1] = copy.deepcopy(compiled["rules"][0])
        (root / COMPILED_PATH).write_text(json.dumps(compiled))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            verify_extension(root)

    def test_runtime_catalog_retains_extension_attribution_and_original_subset(self):
        from agentguard.components import get_components
        from agentguard.detection import rules
        compiled = verify_extension()
        component = next(item for item in get_components()["components"] if item["id"] == "sigma")
        self.assertEqual(component["extensions"], [compiled["component"]])
        self.assertEqual(component["commit"], COMMIT)
        self.assertEqual(component["license"], "DRL-1.1")
        self.assertEqual(len(component["files"]), 17)
        runtime_rules = rules()
        self.assertEqual(len(runtime_rules), 17)
        self.assertEqual(len({item["id"] for item in runtime_rules}), 17)
        for rule in compiled["rules"]:
            self.assertIn(rule, runtime_rules)

    @unittest.skipUnless(importlib.util.find_spec("yaml") is not None,
                         "PyYAML is a build-only dependency; fixed-hash verification still runs")
    def test_original_yaml_all_fields_reconstruct_compiled_json(self):
        import yaml
        def normalize(value):
            if isinstance(value, (date, datetime)):
                return value.isoformat()
            if isinstance(value, dict):
                return {key: normalize(item) for key, item in value.items()}
            if isinstance(value, list):
                return [normalize(item) for item in value]
            return value
        compiled = verify_extension()
        for rule in compiled["rules"]:
            with self.subTest(rule=rule["id"]):
                source = ROOT / "third_party/sigma_windows/original" / rule["upstream_path"]
                upstream = normalize(yaml.safe_load(source.read_text(encoding="utf-8")))
                self.assertEqual(upstream, {k: v for k, v in rule.items() if k not in LOCAL_FIELDS})
                self.assertEqual(upstream["author"], rule["author"])
                self.assertEqual(upstream["detection"], rule["detection"])


if __name__ == "__main__":
    unittest.main()
