import unittest
from agentguard.detection import rules, evaluate, detect, _pattern, _condition


class SigmaTests(unittest.TestCase):
    def setUp(self):
        self.rules = rules()

    def record(self, index, message="", fields=None):
        r = self.rules[index]
        return {"id": "L000001", "line": 1, "product": r["logsource"]["product"],
                "service": r["logsource"].get("service", "syslog"), "message": message, "fields": fields or {}}

    def test_all_eleven_rules_positive_and_source_scoped(self):
        samples = [
            ("Corrupted MAC on input", {}), ("Stopping firewalld service", {}), ("(root) REPLACE (root)", {}),
            ("file /tmp/x: Trojan.Example FOUND", {}), ("syscall 123 out of bounds", {}),
            ("new user: name=admin, UID=0, GID=0, home=/root", {}),
            ("", {"EventID": 1102, "Provider_Name": "Microsoft-Windows-Eventlog"}),
            ("", {"EventID": 4720}), ("", {"EventID": 4728}),
            ("", {"EventID": 4701, "TaskName": r"\Microsoft\Windows\SystemRestore\SR"}),
            ("", {"EventID": 4719, "AuditPolicyChanges": "%%8448", "SubcategoryGuid": "{unknown-guid}"})]
        for index, (message, fields) in enumerate(samples):
            with self.subTest(rule=index):
                record = self.record(index, message, fields)
                self.assertIs(evaluate(self.rules[index], record), True)
                record["product"] = "unrelated"
                self.assertIsNone(evaluate(self.rules[index], record))

    def test_negated_filter_and_missing_fields(self):
        rule = self.rules[9]
        fields = {"EventID": 4699, "TaskName": "\\Microsoft\\Windows\\Windows Defender\\Scan"}
        record = self.record(9, fields=fields)
        self.assertIsNone(evaluate(rule, record))
        fields["SubjectUserName"] = "COMPUTER$"
        self.assertIs(evaluate(rule, record), False)
        fields["SubjectUserName"] = "operator"
        self.assertIs(evaluate(rule, record), True)
        record = self.record(10, fields={"EventID": 4719, "AuditPolicyChanges": "%%8448"})
        self.assertIsNone(evaluate(self.rules[10], record))

    def test_windows_provider_and_boolean_id_do_not_match(self):
        self.assertIsNone(evaluate(self.rules[6], self.record(6, fields={"EventID": 1102})))
        self.assertIs(evaluate(self.rules[6], self.record(6, fields={"EventID": 1102, "Provider_Name": "Other"})), False)
        self.assertIs(evaluate(self.rules[7], self.record(7, fields={"EventID": True})), False)

    def test_coverage_unknown_is_not_negative(self):
        findings, coverage = detect([self.record(10, fields={"EventID": 4719, "AuditPolicyChanges": "%%8448"})])
        item = next(c for c in coverage if c["id"] == self.rules[10]["id"])
        self.assertEqual(item["status"], "not_available")
        self.assertEqual(item["unknown_records"], 1)
        self.assertFalse(findings)

    def test_author_source_license_are_on_every_match(self):
        findings, _ = detect([self.record(0, "Corrupted MAC on input")])
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0]["author"])
        self.assertEqual(findings[0]["license"], "DRL-1.1")
        self.assertIn("/blob/", findings[0]["source_url"])

    def test_sigma_backslash_and_wildcard_semantics(self):
        for pattern in (r"\Windows\System", r"\\Windows\\System"):
            self.assertTrue(_pattern(pattern, "exact").search(r"\Windows\System"))
        self.assertTrue(_pattern(r"file\*", "exact").search("file*"))
        self.assertFalse(_pattern(r"file\*", "exact").search("filename"))
        self.assertTrue(_pattern(r"file\\*", "exact").search("file\\abc"))

    def test_unknown_condition_is_never_executed(self):
        with self.assertRaises(ValueError):
            _condition("__import__('os').system('false')", {})

    def test_unrelated_message_negative_for_linux_rules(self):
        for index in range(6):
            self.assertIs(evaluate(self.rules[index], self.record(index, "ordinary completed maintenance")), False)


if __name__ == "__main__":
    unittest.main()
