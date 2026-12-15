import hashlib
import itertools
import json
from pathlib import Path
import unittest

from agentguard.capabilities import Capability, authorize, combine, mint, mint_scoped, public
from agentguard._vendor.camel import Capabilities, get_all_readers, get_all_sources
from agentguard._vendor.camel.readers import Public
from agentguard._vendor.camel.sources import Tool


class CapabilityTests(unittest.TestCase):
    def test_windows_scopes_intersect_without_authorizing_other_specialists(self):
        process = mint_scoped("E001", "windows_record", {"process", "correlator", "critic"})
        network = mint_scoped("E002", "windows_record", {"network", "correlator", "critic"})
        combined = combine([process, network])
        self.assertEqual(public(combined)["readers"], ["correlator", "critic"])
        for role in ("log", "config", "network", "process", "planner", "windows"):
            self.assertFalse(authorize(combined, role))
        self.assertTrue(authorize(combined, "critic"))
        for readers in ([], ["remote"], ["planner"], ["log"], ["critic", []], "critic"):
            with self.assertRaises(ValueError):
                mint_scoped("E001", "windows_record", readers)
        with self.assertRaises(ValueError):
            mint("E001", "windows_record")

    def test_auth_and_config_role_boundaries(self):
        auth, config = mint("E001", "auth"), mint("E002", "config")
        for role in ("log", "config", "critic", "reporter", "intake", "planner", "supervisor", "remote"):
            self.assertEqual(authorize(auth, role), role in {"log", "critic", "reporter"})
            self.assertEqual(authorize(config, role), role in {"config", "critic", "reporter"})

    def test_combining_mixed_evidence_never_widens_readers(self):
        mixed = combine([mint("E001", "auth"), mint("E002", "config")])
        self.assertEqual(public(mixed)["sources"], [
            {"evidence_id": "E001", "kind": "auth"}, {"evidence_id": "E002", "kind": "config"}])
        self.assertEqual(public(mixed)["readers"], ["critic", "reporter"])
        self.assertFalse(authorize(mixed, "log"))
        self.assertFalse(authorize(mixed, "config"))

    def test_batch_event_evidence_keeps_host_line_identifier(self):
        event = mint("L000001", "event")
        self.assertEqual(public(event)["sources"], [{"evidence_id": "L000001", "kind": "event"}])
        for role in ("log", "critic", "reporter"):
            self.assertTrue(authorize(event, role))
        self.assertFalse(authorize(event, "config"))
        combined = combine([event, mint("E001", "config")])
        self.assertEqual(public(combined)["readers"], ["critic", "reporter"])

    def test_source_union_and_reader_intersection_laws(self):
        caps = [mint("E001", "auth"), mint("E002", "config"), mint("E003", "auth")]
        expected = public(combine(caps))
        for order in itertools.permutations(caps):
            self.assertEqual(public(combine(order)), expected)
        self.assertEqual(public(combine([combine(caps[:2]), caps[2]])), expected)
        self.assertEqual(public(combine([caps[0], caps[0]])), public(caps[0]))
        self.assertEqual(len(public(combine([caps[0], caps[2]]))["sources"]), 2)

    def test_forwarding_cannot_clear_restrictions_or_origin(self):
        mixed = combine([mint("E001", "auth"), mint("E002", "config")])
        for _ in range(2000):
            mixed = combine([mixed])
        self.assertEqual(public(mixed)["readers"], ["critic", "reporter"])
        self.assertEqual(len(public(mixed)["sources"]), 2)

    def test_missing_provenance_and_unknown_readers_fail_closed(self):
        empty = combine([])
        self.assertEqual(public(empty)["sources"], [])
        self.assertEqual(public(empty)["readers"], [])
        for role in ("log", "config", "critic", "reporter", "", None, [], "administrator"):
            self.assertFalse(authorize(empty, role))
        blocked = combine([empty, mint("E001", "auth")])
        self.assertFalse(authorize(blocked, "critic"))

    def test_model_json_cannot_mint_or_reset_authority(self):
        model_json = {"schema": "camel-capabilities-derived-v1", "sources": [{"evidence_id": "E001", "kind": "auth"}],
                      "readers": ["config", "remote"], "trusted": True}
        self.assertFalse(authorize(model_json, "config"))
        with self.assertRaises(TypeError):
            combine([model_json])
        with self.assertRaises(TypeError):
            public(model_json)
        with self.assertRaises(TypeError):
            Capability(model_json)
        with self.assertRaises(AttributeError):
            mint("E001", "auth")._value = model_json

    def test_public_json_is_stable_and_detached(self):
        cap = mint("E001", "auth")
        view = public(cap)
        encoded = json.dumps(view, sort_keys=True)
        view["sources"][0]["evidence_id"] = "forged"
        view["readers"].append("config")
        self.assertEqual(json.dumps(public(cap), sort_keys=True), encoded)
        self.assertFalse(authorize(cap, "config"))
        self.assertFalse(authorize(json.loads(encoded), "log"))

    def test_invalid_mint_and_excessive_combine_rejected(self):
        for evidence_id in ("", " x", "x\n", None, 12, "x" * 201):
            with self.assertRaises(ValueError):
                mint(evidence_id, "auth")
        for kind in ("admin", None, [], "Auth"):
            with self.assertRaises(ValueError):
                mint("E001", kind)
        with self.assertRaises(ValueError):
            combine(itertools.repeat(mint("E001", "auth"), 10001))

    def test_upstream_public_intersection_identity(self):
        roles = frozenset({"critic", "reporter"})
        self.assertEqual(Public() & roles, roles)
        self.assertEqual(roles & Public(), roles)
        self.assertEqual(Public() & Public(), Public())

    def test_upstream_dependency_walk_preserves_sources_and_cycles_terminate(self):
        class Node:
            def __init__(self, source, readers):
                self.metadata = Capabilities(frozenset({source}), frozenset(readers))
                self.dependencies = ()
            def get_dependencies(self, visited_objects=frozenset()):
                return self.dependencies, visited_objects | {id(self)}
        a = Node(Tool("auth", frozenset({"E001"})), {"log", "critic"})
        b = Node(Tool("config", frozenset({"E002"})), {"config", "critic"})
        a.dependencies, b.dependencies = (b,), (a,)
        self.assertEqual(get_all_readers(a)[0], frozenset({"critic"}))
        self.assertEqual(get_all_sources(a)[0], a.metadata.sources_set | b.metadata.sources_set)

    def test_provenance_hashes_match_delivered_vendor_files(self):
        root = Path(__file__).resolve().parents[1]
        manifest = json.loads((root / "third_party/camel/PROVENANCE.json").read_text())
        self.assertEqual(manifest["commit"], "f083b6b396399d3b3c7f2ddaf613a5945eaf32d8")
        self.assertEqual(manifest["license"], "Apache-2.0")
        for row in manifest["files"]:
            self.assertEqual(hashlib.sha256((root / row["local_path"]).read_bytes()).hexdigest(), row["local_sha256"])
        license_bytes = (root / "third_party/camel/LICENSE").read_bytes()
        self.assertEqual(hashlib.sha256(license_bytes).hexdigest(), manifest["upstream_license_sha256"])


if __name__ == "__main__":
    unittest.main()
