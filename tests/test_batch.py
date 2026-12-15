import copy
import json
import threading
import unittest
from agentguard.batch import AnalysisRunner, validate_request, verify_analysis, handoff


LINE = "2026-10-21T09:00:00+08:00 host sshd[12]: Failed password for alice from 192.0.2.1 port 2222 ssh2"


class BatchTests(unittest.TestCase):
    def run_batch(self, text=LINE, **kwargs):
        r = AnalysisRunner("test-batch", {"text": text, **kwargs}).execute()
        self.assertEqual(r["status"], "completed", r["limitations"])
        self.assertTrue(r["audit"]["valid"], r["audit"])
        return r

    def test_limits_reject_not_truncate(self):
        for patch in ({"text": "a" * 4097}, {"text": "x\n" * 10001}, {"text": "中" * 400000},
                      {"threshold": True}, {"threshold": 1}, {"window_seconds": 0}, {"format": "evtx"}, {"text": "\ud800"}):
            with self.subTest(patch=list(patch)):
                with self.assertRaises(ValueError):
                    validate_request({"text": LINE, **patch})

    def test_unknown_blank_and_time_gap_are_explicit(self):
        r = self.run_batch(LINE + "\n\nnot syslog\nOct 21 09:00:01 host sshd: session closed")
        self.assertEqual(r["overview"]["parsed_records"], 2)
        self.assertEqual(r["coverage"]["unparsed_line_ids"], [3])
        self.assertEqual(r["coverage"]["blank_line_ids"], [2])
        self.assertEqual(r["coverage"]["no_absolute_time_line_ids"], [4])
        members = sorted(n for t in r["templates"] for n in t["line_ids"])
        self.assertEqual(members, [1, 3, 4])

    def test_handoff_preserves_origins_and_no_network(self):
        r = self.run_batch()
        result = handoff(r, ["L000001"])
        self.assertEqual(result["custom_data"]["auth_logs"][0]["user"], "alice")
        self.assertIn(r["provenance"]["input_sha256"], result["custom_data"]["auth_logs"][0]["note"])
        for ids in ([], ["L000001", "L000001"], ["L999999"], [{}]):
            with self.assertRaises(ValueError):
                handoff(r, ids)

    def test_jsonl_eventid_normalization_and_no_implicit_auth(self):
        line = json.dumps({"product": "windows", "service": "security", "host": "win1", "fields": {"EventID": "4720"}})
        r = self.run_batch(line, format="jsonl")
        self.assertEqual(len(r["detections"]), 1)
        self.assertEqual(r["records"][0]["fields"]["EventID"], 4720)
        self.assertEqual(r["records"][0]["kind"], "event")
        with self.assertRaises(ValueError):
            handoff(r, ["L000001"])

    def test_injected_authority_field_not_accepted(self):
        line = json.dumps({"product": "linux", "service": "sshd", "host": "h", "capabilities": {"readers": ["all"]}})
        r = self.run_batch(line, format="jsonl")
        self.assertEqual(r["overview"]["unsupported_records"], 1)
        self.assertFalse(r["records"])

    def test_jsonl_multiline_description_does_not_abort_detection(self):
        message = "A user account was created.\r\nSubject:\r\nSecurity ID: S-1-5-18"
        line = json.dumps({"product": "windows", "service": "security", "host": "win1", "fields": {"EventID": 4720}, "message": message})
        r = self.run_batch(line, format="jsonl")
        self.assertEqual(r["records"][0]["message"], message)
        self.assertEqual(r["records"][0]["raw"], line)
        self.assertEqual(len(r["detections"]), 1)
        self.assertEqual(r["templates"][0]["line_ids"], [1])

    def test_audit_detects_all_major_tampering(self):
        original = self.run_batch(LINE + "\n2026-10-21T09:01:00+08:00 host sshd: Corrupted MAC on input")
        mutations = [lambda r: r["records"][0]["fields"].update(user="root"),
                     lambda r: r.update(input_text=r["input_text"] + "\nextra"),
                     lambda r: r["overview"].update(parsed_records=99),
                     lambda r: r["provenance"].update(components=[]),
                     lambda r: r["detections"][0]["capabilities"].update(readers=["external"]),
                     lambda r: r["templates"][0].update(count=90)]
        for change in mutations:
            r = copy.deepcopy(original)
            change(r)
            self.assertFalse(verify_analysis(r)["valid"])

    def test_cancellation_seals_partial_without_success_claim(self):
        cancel = threading.Event()
        cancel.set()
        r = AnalysisRunner("cancel", {"text": LINE}, cancel_event=cancel).execute()
        self.assertEqual(r["status"], "cancelled")
        self.assertEqual(r["coverage"]["unprocessed_line_ids"], [1])
        self.assertTrue(r["audit"]["valid"])
        with self.assertRaises(ValueError):
            handoff(r, ["L000001"])

    def test_terminal_callback_already_has_audit(self):
        observed = []
        AnalysisRunner("atomic", {"text": LINE}, callback=lambda r: observed.append(copy.deepcopy(r))).execute()
        terminal = [r for r in observed if r["finished_at"]]
        self.assertEqual(len(terminal), 1)
        self.assertTrue(terminal[0]["audit"]["valid"])

    def test_invalid_ssh_port_or_conflicting_success_remains_event(self):
        for line in (LINE.replace("2222", "99999"), LINE.replace("Failed password for", "Accepted password for invalid user")):
            r = self.run_batch(line)
            self.assertEqual(r["records"][0]["kind"], "event")

    def test_actual_program_names_map_into_sigma_sources(self):
        r = self.run_batch("\n".join([
            "2026-10-21T09:00:00Z host crontab[12]: (root) REPLACE (root)",
            "2026-10-21T09:00:01Z host clamd[13]: /tmp/sample: Trojan.Test FOUND",
            "2026-10-21T09:00:02Z host systemd[1]: Stopping firewalld service"
        ]))
        self.assertEqual(len(r["detections"]), 3)
        self.assertEqual([v["service"] for v in r["records"]], ["cron", "clamav", "syslog"])
        self.assertEqual(r["records"][0]["fields"]["program"], "crontab")


if __name__ == "__main__":
    unittest.main()
