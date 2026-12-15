"""Provenance, real cross-batch links and fail-closed public capture tests."""
from datetime import datetime
import hashlib
import json
import re
import unittest
from unittest.mock import patch

from agentguard import public_data


EXPECTED = {
    "splunk-sysmon-account": (80, 6386, "334fff113e8d15026a7a1a0d3343643ce7e8a73552b1f33ee476eaa7826cbe42"),
    "splunk-security-account": (80, 430, "d989f2eea18d026813b3123a57cd625d3066fdd5b9f2ed0c93dfc596dc4f1fa1"),
    "otrf-netsh-firewall": (96, 2366, "73456392a2de0f3d0bf61373c78ba512b3ea26718cf2c0fe0e3318b3e348389b"),
    "otrf-bits-transfer": (80, 424, "6df7ba6cdb38189b39d9b7b090c12a49eea5fce71679f7027b683365e16c1118"),
    "otrf-scheduled-task": (61, 1297, "6ba0e877d1e0757ddd7dbe9edc7abc885fa92f9ee01fe8fdfa2f16241eeaff0f"),
    "otrf-registry-run-key": (19, 40569, "9a781f7c44c2f625c6eb66f673261d7820a7c8d662dc9c91668acd50e51b9725"),
}


class PublicCaptureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = public_data.catalog()
        cls.loaded = {key: public_data.load_dataset(key) for key in EXPECTED}

    def test_fixed_sources_and_honest_excerpt_counts(self):
        self.assertEqual(set(EXPECTED), {r["id"] for r in self.catalog["datasets"]})
        self.assertEqual(2, len({r["provider"] for r in self.catalog["datasets"]}))
        for row in self.catalog["datasets"]:
            with self.subTest(dataset=row["id"]):
                n, total, digest = EXPECTED[row["id"]]
                self.assertEqual((n, total, digest), (row["event_count"], row["source_event_count"], row["source"]["sha256"]))
                self.assertEqual(row, self.loaded[row["id"]]["metadata"])
                self.assertEqual("public_controlled_lab", row["capture_kind"])
                self.assertIn("不是随机样本", row["selection"]["scope"])
                self.assertIn(row["commit"], row["source_url"])
                self.assertRegex(row["commit"], r"^[0-9a-f]{40}$")

    def test_every_record_exactly_maps_to_full_original_bytes(self):
        for key, data in self.loaded.items():
            row = data["metadata"]
            raw = public_data._source(row)
            original = {i: (a, b, r) for i, a, b, r in public_data._source_records(raw, row["source"]["format"])}
            for record in data["records"]:
                origin = record["origin"]
                index = origin["source_record"]
                with self.subTest(dataset=key, source_record=index):
                    a, b, value = original[index]
                    self.assertEqual((a, b), (origin["source_byte_start"], origin["source_byte_end"]))
                    self.assertEqual(value, raw[a:b])
                    self.assertEqual(hashlib.sha256(value).hexdigest(), origin["original_record_sha256"])
                    self.assertEqual(hashlib.sha256(public_data.canonical_bytes(record["event"])).hexdigest(), origin["normalized_sha256"])
                    self.assertEqual(EXPECTED[key][2], origin["source_sha256"])

    def test_replay_is_permutation_and_seed_never_contains_late_proof(self):
        for key, data in self.loaded.items():
            row = data["metadata"]
            with self.subTest(dataset=key):
                self.assertEqual(list(range(1, row["event_count"] + 1)), sorted(row["replay_order"]))
                self.assertEqual(row["replay_order"][:row["recommended_seed_count"]], row["seed_indices"])
                self.assertFalse(set(row["seed_indices"]) & set(row["late_indices"]))
                remaining = row["event_count"] - row["recommended_seed_count"]
                self.assertLessEqual((remaining + row["recommended_batch_size"] - 1) // row["recommended_batch_size"], 6)

    def test_real_late_parent_link_is_present_and_not_in_seed(self):
        data = self.loaded["splunk-sysmon-account"]
        child = data["records"][11]["event"]
        parent = data["records"][25]["event"]
        self.assertEqual("1", child["EventID"])
        self.assertEqual("1", parent["EventID"])
        self.assertEqual(child["Computer"], parent["Computer"])
        self.assertEqual(child["EventData"]["ParentProcessGuid"], parent["EventData"]["ProcessGuid"])
        self.assertIn(12, data["metadata"]["seed_indices"])
        self.assertNotIn(26, data["metadata"]["seed_indices"])

    def test_bits_late_creation_explains_existing_same_guid_file(self):
        data = self.loaded["otrf-bits-transfer"]
        created = data["records"][31]["event"]
        activity = data["records"][45]["event"]
        self.assertEqual(1, created["EventID"])
        self.assertEqual(11, activity["EventID"])
        self.assertEqual(created["Computer"], activity["Computer"])
        self.assertEqual(created["EventData"]["ProcessGuid"], activity["EventData"]["ProcessGuid"])
        self.assertIn(46, data["metadata"]["seed_indices"])
        self.assertNotIn(32, data["metadata"]["seed_indices"])

    def test_security_updates_belong_to_seed_accounts(self):
        data = self.loaded["splunk-security-account"]
        rows = data["records"]
        created = [rows[i-1]["event"] for i in data["metadata"]["seed_indices"]]
        self.assertEqual({"4720"}, {r["EventID"] for r in created})
        accounts = {r["EventData"]["TargetSid"] for r in created}
        self.assertEqual(16, len(accounts))
        self.assertTrue(all(r["event"]["EventData"]["TargetSid"] in accounts for r in rows))

    def test_otrf_preserves_native_fields_and_uses_explicit_utc(self):
        for key in ("otrf-netsh-firewall", "otrf-bits-transfer"):
            data = self.loaded[key]
            raw = public_data._source(data["metadata"])
            for record in data["records"]:
                origin, event = record["origin"], record["event"]
                source = json.loads(raw[origin["source_byte_start"]:origin["source_byte_end"]])
                self.assertEqual(source["Hostname"], event["Computer"])
                self.assertEqual(source["SourceName"], event["Provider_Name"])
                self.assertEqual(source["UtcTime"].replace(" ", "T") + "Z", event["TimeCreated"])
                self.assertEqual(source["TimeCreated"], event["EventData"]["TimeCreated"])
                self.assertEqual(source.get("Message", ""), event["Message"])
                if "ProcessGuid" in source:
                    self.assertEqual(source["ProcessGuid"], event["EventData"]["ProcessGuid"])
                if "RecordNumber" not in source and "EventRecordID" not in source:
                    self.assertNotIn("EventRecordID", event)

    def test_selected_event_window_is_bounded_and_original_dates_are_retained(self):
        for data in self.loaded.values():
            stamps = [datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", x["event"]["TimeCreated"]).replace("Z", "+00:00")) for x in data["records"]]
            self.assertLess((max(stamps) - min(stamps)).total_seconds(), 300)
            self.assertTrue(all(x.year <= 2023 for x in stamps))
            self.assertEqual(1, len({x["event"]["Computer"] for x in data["records"]}))

    def test_corrupt_archive_fails_before_ingest(self):
        real_read = public_data._read
        def corrupt(name):
            value = real_read(name)
            return value[:-1] + bytes([value[-1] ^ 1]) if name.startswith("raw/") else value
        with patch.object(public_data, "_read", side_effect=corrupt):
            with self.assertRaisesRegex(ValueError, "压缩包摘要"):
                public_data.load_dataset("otrf-bits-transfer")

    def test_corrupt_manifest_fails_closed(self):
        real_read = public_data._read
        with patch.object(public_data, "_read", side_effect=lambda n: real_read(n) + b" " if n == "manifest.json" else real_read(n)):
            with self.assertRaisesRegex(ValueError, "清单摘要"):
                public_data.catalog()

    def test_extension_preserves_previous_capture_identities_and_origin_pins(self):
        old = json.loads(public_data._read("manifest.json"))
        current = {r["id"]: r for r in self.catalog["datasets"]}
        for row in old["datasets"]:
            self.assertEqual(current[row["id"]], {**row, "manifest_sha256": public_data.PINNED_MANIFEST_SHA256})
        for key in ("otrf-scheduled-task", "otrf-registry-run-key"):
            self.assertEqual(current[key]["manifest_sha256"], public_data.EXTENSION_MANIFEST_SHA256)
            self.assertTrue(all(r["origin"]["manifest_sha256"] == public_data.EXTENSION_MANIFEST_SHA256
                                for r in self.loaded[key]["records"]))

    def test_extension_corruption_fails_closed(self):
        real_read = public_data._read
        with patch.object(public_data, "_read", side_effect=lambda n: real_read(n)+b" " if n == "manifest-v018.json" else real_read(n)):
            with self.assertRaisesRegex(ValueError, "清单摘要"):
                public_data.catalog()

    def test_new_persistence_scenarios_keep_missing_parent_creation(self):
        scheduled = self.loaded["otrf-scheduled-task"]
        seed = scheduled["records"][scheduled["metadata"]["seed_indices"][0]-1]["event"]
        self.assertIn("schtasks.exe", seed["EventData"]["Image"].lower())
        parent = seed["EventData"]["ParentProcessGuid"]
        self.assertFalse(any(r["event"]["EventID"] == 1 and r["event"]["EventData"].get("ProcessGuid") == parent
                             for r in scheduled["records"]))
        registry = self.loaded["otrf-registry-run-key"]
        self.assertTrue(any("\\Run\\Updater" in r["event"]["EventData"].get("TargetObject", "") for r in registry["records"]))
        self.assertFalse(any(r["event"]["EventID"] == 1 for r in registry["records"]))
        for dataset in (scheduled, registry):
            order = dataset["metadata"]["replay_order"]
            self.assertTrue(any(dataset["records"][i-1]["event"]["TimeCreated"] < dataset["records"][order[0]-1]["event"]["TimeCreated"] for i in order[1:]))

    def test_license_conflict_disclosed_and_retained_sources_validated(self):
        self.assertIn(b"MIT License", public_data._read("licenses/OTRF-MIT.txt"))
        self.assertIn(b"License: GPL-3.0", public_data._read("metadata/OTRF-README.md"))
        self.assertIn("README", self.loaded["otrf-bits-transfer"]["metadata"]["license_notice"])
        real_read = public_data._read
        with patch.object(public_data, "_read", side_effect=lambda n: b"MIT" if n == "licenses/OTRF-MIT.txt" else real_read(n)):
            with self.assertRaisesRegex(ValueError, "许可或上游元数据"):
                public_data.catalog()

    def test_unknown_dataset_and_path_traversal_are_rejected(self):
        for value in ("../settings.json", "splunk-sysmon-account/", "missing", None, {}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                public_data.load_dataset(value)


if __name__ == "__main__":
    unittest.main()
