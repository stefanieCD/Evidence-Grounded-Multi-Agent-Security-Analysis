import unittest

from agentguard import soc_dataset, soc_triage, threat_intel


def store_assets():
    return soc_dataset.store_assets({row["alias"]: "%016x" % index for index, row in enumerate(soc_dataset.ASSETS)})


def alert(identifier, when, src, dst, *, severity="medium", protocol=None, function=None, title="t"):
    return {"id": identifier, "observed_at": when, "src_ip": src, "dst_ip": dst, "severity": severity,
            "protocol": protocol, "modbus": {"function_code": function} if function else None,
            "title": title, "description": ""}


class TriageTests(unittest.TestCase):
    def test_aggregation_respects_key_and_window(self):
        rows = [alert("a", "2026-11-04T00:00:00Z", "10.0.0.1", "10.0.0.2"),
                alert("b", "2026-11-04T00:30:00Z", "10.0.0.1", "10.0.0.2"),
                alert("c", "2026-11-04T03:00:00Z", "10.0.0.1", "10.0.0.2"),
                alert("d", "2026-11-04T00:10:00Z", "10.0.0.1", "10.0.0.3")]
        groups = soc_triage.aggregate(rows)
        sizes = sorted(len(members) for _, members in groups)
        self.assertEqual(sizes, [1, 1, 2])

    def test_rarity_uses_only_earlier_history(self):
        rows = [alert("a", "2026-11-04T00:00:00Z", "10.0.0.1", "10.0.0.2"),
                alert("b", "2026-11-04T05:00:00Z", "10.0.0.1", "10.0.0.2")]
        result = soc_triage.triage(rows, [])
        by_first = {row["alert_ids"][0]: row for row in result["incidents"]}
        rarity = lambda row: next((f["points"] for f in row["factors"] if f["name"] == "rarity"), 0)
        self.assertEqual(rarity(by_first["a"]), 10)
        self.assertEqual(rarity(by_first["b"]), 5)

    def test_modbus_write_maps_to_ics_techniques_and_mitigations_need_approval(self):
        row = alert("a", "2026-11-04T00:00:00Z", "10.0.0.1", "10.0.0.2", protocol="modbus_tcp", function=16)
        incident = soc_triage.triage([row], [])["incidents"][0]
        self.assertEqual([t["id"] for t in incident["techniques"]], ["T0855", "T0836"])
        self.assertTrue(all(m["status"] == "suggested_needs_approval" for m in incident["mitigations"]))
        self.assertEqual(incident["assessment"], "candidate")

    def test_synthetic_day_finds_attack_chain_and_ranks_it_first(self):
        _, alerts, labels = soc_dataset.generate(0)
        iocs = frozenset(e["value"] for e in threat_intel.extract(soc_dataset.INTEL_REPORT)["entities"])
        result = soc_triage.triage(alerts, store_assets(), iocs)
        top = result["incidents"][0]
        self.assertEqual(max(labels[a] for a in top["alert_ids"]), 1)
        longest = max(result["attack_chains"], key=lambda c: len(c["hops"]))
        self.assertEqual([h["to"] for h in longest["hops"]], ["跳板机", "工程站-1", "PLC-2"])
        self.assertGreater(result["summary"]["compression_ratio"], 2)

    def test_feedback_learning_needs_enough_labels_and_both_classes(self):
        _, alerts, labels = soc_dataset.generate(1)
        base = soc_triage.triage(alerts, store_assets())
        self.assertEqual(base["summary"]["score_method"], "rule_weights")
        feedback = {row["id"]: max(labels[a] for a in row["alert_ids"]) for row in base["incidents"]}
        learned = soc_triage.triage(alerts, store_assets(), feedback=feedback)
        self.assertEqual(learned["summary"]["score_method"], "learned_from_feedback")
        self.assertIsNotNone(learned["model"])
        only_false = {key: 0 for key in feedback}
        self.assertEqual(soc_triage.triage(alerts, store_assets(), feedback=only_false)["summary"]["score_method"], "rule_weights")


class IntelTests(unittest.TestCase):
    def test_rules_refang_and_skip_file_names(self):
        result = threat_intel.extract(soc_dataset.INTEL_REPORT)
        values = {(e["type"], e["value"]) for e in result["entities"]}
        self.assertIn(("ipv4", "203.0.113.66"), values)
        self.assertIn(("url", "http://update-check.example/beacon"), values)
        self.assertNotIn(("domain", "update.exe"), values)
        ip = next(e for e in result["entities"] if e["value"] == "203.0.113.66")
        self.assertTrue(ip["defanged"])
        self.assertEqual(soc_dataset.INTEL_REPORT[ip["start"]:ip["end"]], "203.0.113[.]66")

    def test_proposer_entities_must_appear_verbatim(self):
        def proposer(_):
            return [{"type": "malware", "value": "ShadowPLC"},
                    {"type": "threat_actor", "value": "GreyMarsh"},
                    {"type": "malware", "value": "Stuxnet"},
                    {"type": "ipv4", "value": "999.1.1.1"},
                    {"type": "shell_command", "value": "rm -rf /"}]
        result = threat_intel.extract(soc_dataset.INTEL_REPORT, proposer)
        accepted = {(e["type"], e["value"]) for e in result["entities"] if e["method"] == "proposer_verified"}
        self.assertEqual(accepted, {("malware", "ShadowPLC"), ("threat_actor", "GreyMarsh")})
        reasons = {r["value"]: r["reason"] for r in result["rejected"]}
        self.assertIn("找不到", reasons["Stuxnet"])
        self.assertIn("校验", reasons["999.1.1.1"])
        self.assertIn("不受支持", reasons["rm -rf /"])

    def test_proposer_failure_keeps_rule_results(self):
        def proposer(_):
            raise TimeoutError("slow")
        result = threat_intel.extract(soc_dataset.INTEL_REPORT, proposer)
        self.assertTrue(result["entities"])
        self.assertIn("TimeoutError", result["rejected"][0]["reason"])
