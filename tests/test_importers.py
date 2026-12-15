"""Import boundary tests; all inputs are synthetic, with no file or API access."""

from copy import deepcopy
import unittest

from agentguard.importers import preview_import


def ssh_line(message, *, pid=2100, second=1):
    return f"Oct 21 09:10:{second:02d} test-host sshd[{pid}]: {message}"


def log_payload(lines, **overrides):
    payload = {
        "auth_log": {"filename": "sample-auth.log", "text": "\n".join(lines)},
        "use_config": False,
    }
    payload.update(overrides)
    return payload


def config_payload(lines, *, acknowledge_listener=True, **overrides):
    payload = {
        "sshd_config": {"filename": "sshd_config", "text": "\n".join(lines)},
        "acknowledgements": {"ssh_listener_as_admin": acknowledge_listener},
    }
    payload.update(overrides)
    return payload


BASE_CONFIG = [
    "PermitRootLogin no",
    "PasswordAuthentication yes",
    "ListenAddress 127.0.0.1",
]


class AuthLogImportTests(unittest.TestCase):
    def test_password_and_publickey_outcomes_preserve_ipv4_and_ipv6(self):
        cases = [
            ("Failed password for alice from 192.0.2.8 port 40200 ssh2", "alice", "192.0.2.8", "failure"),
            ("Accepted password for root from 192.0.2.9 port 40201 ssh2", "root", "192.0.2.9", "success"),
            ("Failed publickey for bob from 2001:db8::8 port 40202 ssh2", "bob", "2001:db8::8", "failure"),
            ("Accepted publickey for carol from 2001:db8::9 port 40203 ssh2: ED25519 SHA256:synthetic", "carol", "2001:db8::9", "success"),
        ]
        lines = [ssh_line(message, second=index + 1) for index, (message, *_) in enumerate(cases)]
        result = preview_import(log_payload(lines))
        self.assertTrue(result["ready"], result)
        records = result["custom_data"]["auth_logs"]
        self.assertEqual(len(records), 4)
        self.assertEqual(result["summary"]["log_parsed_lines"], 4)
        self.assertEqual(result["summary"]["log_unsupported_lines"], 0)
        for record, (_, user, ip, outcome) in zip(records, cases):
            self.assertEqual((record["user"], record["ip"], record["result"]), (user, ip, outcome))
            self.assertTrue(record["timestamp"])
        self.assertFalse(result["custom_data"]["config"], "Log-only import must not manufacture config facts")

    def test_each_record_keeps_original_filename_line_and_log_text(self):
        lines = [
            ssh_line("Accepted password for alice from 192.0.2.8 port 40200 ssh2"),
            ssh_line("Failed password for bob from 192.0.2.9 port 40201 ssh2", second=2),
        ]
        result = preview_import(log_payload(lines))
        for number, (record, line) in enumerate(zip(result["custom_data"]["auth_logs"], lines), 1):
            note = record["note"]
            self.assertIn("sample-auth.log", note)
            self.assertIn(line, note)
            self.assertRegex(note, rf"(?<!\d){number}(?!\d)")

    def test_invalid_user_pair_counts_one_authentication_attempt(self):
        lines = [
            ssh_line("Invalid user ghost from 192.0.2.8 port 40200"),
            ssh_line("Failed password for invalid user ghost from 192.0.2.8 port 40200 ssh2", second=2),
        ]
        result = preview_import(log_payload(lines))
        self.assertTrue(result["ready"], result)
        self.assertEqual(result["summary"]["log_parsed_lines"], 2)
        self.assertEqual(result["summary"]["log_records"], 1)
        records = result["custom_data"]["auth_logs"]
        self.assertEqual(len(records), 1)
        self.assertEqual((records[0]["user"], records[0]["result"]), ("ghost", "failure"))
        self.assertIn("sample-auth.log", records[0]["note"])
        for number, line in enumerate(lines, 1):
            self.assertIn(line, records[0]["note"])
            self.assertRegex(records[0]["note"], rf"行\s*{number}(?!\d)")

    def test_daemon_prefix_without_syslog_host_or_time_does_not_crash(self):
        lines = [
            "sshd[2100]: Invalid user ghost from 192.0.2.8 port 40200",
            "sshd[2100]: Failed password for invalid user ghost from 192.0.2.8 port 40200 ssh2",
        ]
        result = preview_import(log_payload(lines))
        self.assertFalse(result["ready"], result)
        self.assertEqual(result["summary"]["log_parsed_lines"], 2)
        self.assertEqual(len(result["custom_data"]["auth_logs"]), 1)
        self.assertEqual(result["coverage"]["projected_records"], 0)
        self.assertEqual(result["coverage"]["excluded_records"], 1)
        self.assertIn("provide_projectable_input", result["required_actions"])
        self.assertTrue(result["warnings"], "Missing timestamps must stay explicit")
        for line in lines:
            self.assertTrue(any(line in item["note"] for item in result["custom_data"]["auth_logs"]))

    def test_partial_projection_preserves_unusable_source_and_reports_exclusion(self):
        missing_time = "sshd[3100]: Accepted password for bob from 192.0.2.9 port 40300 ssh2"
        result = preview_import(log_payload([
            ssh_line("Failed password for alice from 192.0.2.8 port 40200 ssh2"), missing_time,
        ]))
        self.assertTrue(result["ready"], result)
        self.assertEqual(result["summary"]["log_parsed_lines"], 2)
        self.assertEqual(result["summary"]["log_unsupported_lines"], 0)
        self.assertEqual(len(result["custom_data"]["auth_logs"]), 2,
                         "Preview must retain the original parsed material for audit")
        self.assertIn(missing_time, result["custom_data"]["auth_logs"][1]["note"])
        self.assertEqual(result["coverage"]["projected_records"], 1)
        self.assertEqual(result["coverage"]["excluded_records"], 1)
        exclusion, = result["coverage"]["projection_exclusions"]
        self.assertTrue(exclusion["source"])
        self.assertTrue(exclusion["reason"])
        self.assertIn("projection_excluded", [warning["code"] for warning in result["warnings"]])

    def test_equal_pid_from_different_hosts_does_not_merge(self):
        first = ssh_line("Invalid user ghost from 192.0.2.8 port 40200")
        second = ssh_line("Failed password for invalid user ghost from 192.0.2.8 port 40200 ssh2", second=2).replace("test-host", "other-host")
        result = preview_import(log_payload([first, second]))
        self.assertTrue(result["ready"], result)
        self.assertEqual(len(result["custom_data"]["auth_logs"]), 2)

    def test_missing_pid_does_not_merge_different_time_prefixes(self):
        first = ssh_line("Invalid user ghost from 192.0.2.8 port 40200").replace("sshd[2100]", "sshd")
        second = ssh_line("Failed password for invalid user ghost from 192.0.2.8 port 40200 ssh2", second=2).replace("sshd[2100]", "sshd")
        result = preview_import(log_payload([first, second]))
        self.assertTrue(result["ready"], result)
        self.assertEqual(len(result["custom_data"]["auth_logs"]), 2)

    def test_invalid_user_merges_only_first_matching_failure(self):
        lines = [
            ssh_line("Invalid user ghost from 192.0.2.8 port 40200"),
            ssh_line("Failed password for invalid user ghost from 192.0.2.8 port 40200 ssh2", second=2),
            ssh_line("Failed password for invalid user ghost from 192.0.2.8 port 40200 ssh2", second=3),
        ]
        result = preview_import(log_payload(lines))
        self.assertTrue(result["ready"], result)
        self.assertEqual(result["summary"]["log_parsed_lines"], 3)
        self.assertEqual(result["summary"]["log_records"], 2)
        self.assertEqual(len(result["custom_data"]["auth_logs"]), 2)

    def test_invalid_user_pair_requires_pid_ip_port_and_user_to_match(self):
        first = ssh_line("Invalid user ghost from 192.0.2.8 port 40200")
        changes = [
            ("pid", 2101, "ghost", "192.0.2.8", 40200),
            ("ip", 2100, "ghost", "192.0.2.9", 40200),
            ("port", 2100, "ghost", "192.0.2.8", 40201),
            ("user", 2100, "other", "192.0.2.8", 40200),
        ]
        for field, pid, user, ip, port in changes:
            with self.subTest(mismatched=field):
                second = ssh_line(f"Failed password for invalid user {user} from {ip} port {port} ssh2", pid=pid, second=2)
                result = preview_import(log_payload([first, second]))
                self.assertTrue(result["ready"], result)
                self.assertEqual(len(result["custom_data"]["auth_logs"]), 2)

    def test_unpaired_invalid_user_is_retained_as_failure(self):
        result = preview_import(log_payload([ssh_line("Invalid user ghost from 2001:db8::8 port 40200")]))
        self.assertTrue(result["ready"], result)
        record, = result["custom_data"]["auth_logs"]
        self.assertEqual((record["user"], record["ip"], record["result"]), ("ghost", "2001:db8::8", "failure"))

    def test_unsupported_line_requires_explicit_partial_log_acknowledgement(self):
        unknown = ssh_line("Connection closed by authenticating user alice 192.0.2.8 port 40200 [preauth]", second=2)
        payload = log_payload([ssh_line("Failed password for alice from 192.0.2.8 port 40200 ssh2"), unknown])
        result = preview_import(payload)
        self.assertFalse(result["ready"])
        self.assertEqual(result["summary"]["log_parsed_lines"], 1)
        self.assertEqual(result["summary"]["log_unsupported_lines"], 1)
        unsupported = [item for item in result["unsupported_lines"] if item["text"] == unknown]
        self.assertEqual(len(unsupported), 1)
        self.assertEqual(unsupported[0]["line"], 2)
        self.assertTrue(unsupported[0]["reason"])
        self.assertTrue(result["required_actions"])
        payload["acknowledgements"] = {"partial_logs": True}
        accepted = preview_import(payload)
        self.assertTrue(accepted["ready"], accepted)
        self.assertEqual(accepted["summary"]["log_unsupported_lines"], 1)
        self.assertTrue(accepted["warnings"], "Acknowledgement must not erase incomplete-coverage warnings")

    def test_zero_parsed_lines_cannot_be_accepted_even_with_acknowledgement(self):
        result = preview_import(log_payload(["not an OpenSSH authentication record"], acknowledgements={"partial_logs": True}))
        self.assertFalse(result["ready"])
        self.assertEqual(result["summary"]["log_parsed_lines"], 0)
        self.assertEqual(result["custom_data"]["auth_logs"], [])
        self.assertTrue(result["required_actions"] or result["warnings"])

    def test_blank_lines_are_not_reported_as_unsupported_logs(self):
        result = preview_import(log_payload([
            "", ssh_line("Accepted password for alice from 192.0.2.8 port 40200 ssh2"), "   ",
        ]))
        self.assertTrue(result["ready"], result)
        self.assertEqual(result["summary"]["log_total_lines"], 3)
        self.assertEqual(result["summary"]["log_blank_lines"], 2)
        self.assertEqual(result["summary"]["log_unsupported_lines"], 0)

    def test_201_records_cannot_succeed_by_silently_truncating(self):
        lines = [ssh_line(f"Failed password for user{index} from 192.0.2.8 port {40000 + index} ssh2", pid=3000 + index) for index in range(201)]
        try:
            result = preview_import(log_payload(lines, acknowledgements={"partial_logs": True}))
        except ValueError as error:
            self.assertTrue(str(error))
        else:
            self.assertFalse(result["ready"])
            self.assertEqual(result["summary"]["log_total_lines"], 201)
            self.assertTrue(result["required_actions"] or result["warnings"])

    def test_import_does_not_mutate_the_callers_payload(self):
        payload = log_payload([ssh_line("Accepted password for alice from 192.0.2.8 port 40200 ssh2")])
        original = deepcopy(payload)
        result = preview_import(payload)
        self.assertEqual(payload, original)
        self.assertIn("coverage", result)
        self.assertIn("source_files", result)
        self.assertIn("schema_version", result)


class SshConfigImportTests(unittest.TestCase):
    def test_config_only_projection_counts_one_record_not_three_directives(self):
        result = preview_import(config_payload(BASE_CONFIG))
        self.assertTrue(result["ready"], result)
        self.assertEqual(result["summary"]["config_recognized_lines"], 3)
        self.assertEqual(result["coverage"]["auth_records"], 0)
        self.assertCountEqual(result["coverage"]["config_fields"],
                              ["password_auth", "permit_root_login", "admin_bind"])
        self.assertEqual(result["coverage"]["projected_records"], 1)
        self.assertEqual(result["coverage"]["excluded_records"], 0)
        self.assertEqual(result["coverage"]["projection_exclusions"], [])

    def test_boolean_directives_map_exact_values_and_config_only_is_supported(self):
        for password, root in [("yes", "no"), ("no", "yes")]:
            with self.subTest(password=password, root=root):
                result = preview_import(config_payload([
                    f"PasswordAuthentication {password}", f"PermitRootLogin {root}", "ListenAddress 127.0.0.1",
                ]))
                self.assertTrue(result["ready"], result)
                config = result["custom_data"]["config"]
                self.assertIs(config["password_auth"], password == "yes")
                self.assertIs(config["permit_root_login"], root == "yes")
                self.assertEqual(config["admin_bind"], "127.0.0.1")
                self.assertFalse(result["custom_data"]["auth_logs"])

    def test_listener_is_not_assumed_to_be_admin_endpoint_without_acknowledgement(self):
        result = preview_import(config_payload(BASE_CONFIG, acknowledge_listener=False))
        self.assertFalse(result["ready"])
        self.assertTrue(result["required_actions"])
        accepted = preview_import(config_payload(BASE_CONFIG))
        self.assertTrue(accepted["ready"], accepted)

    def test_restricted_root_login_values_are_not_coerced_to_booleans(self):
        for restricted in ("prohibit-password", "without-password", "forced-commands-only"):
            with self.subTest(value=restricted):
                result = preview_import(config_payload([
                    f"PermitRootLogin {restricted}", "PasswordAuthentication no", "ListenAddress 127.0.0.1",
                ]))
                self.assertFalse(result["ready"])
                self.assertTrue(result["required_actions"] or result["warnings"])

    def test_match_include_and_distinct_listeners_block_automatic_mapping(self):
        ambiguous = {
            "match": BASE_CONFIG + ["Match User root", "PasswordAuthentication no"],
            "include": ["Include /etc/ssh/sshd_config.d/*.conf"] + BASE_CONFIG,
            "multiple_listeners": BASE_CONFIG + ["ListenAddress 0.0.0.0"],
        }
        for reason, lines in ambiguous.items():
            with self.subTest(reason=reason):
                result = preview_import(config_payload(lines))
                self.assertFalse(result["ready"])
                self.assertTrue(result["required_actions"] or result["warnings"])

    def test_config_resolution_requires_a_context_note(self):
        payload = config_payload(["Include /etc/ssh/sshd_config.d/*.conf"] + BASE_CONFIG,
                                 config_resolution={"password_auth": False, "permit_root_login": False, "admin_bind": "127.0.0.1"})
        try:
            result = preview_import(payload)
        except ValueError as error:
            self.assertTrue(str(error))
        else:
            self.assertFalse(result["ready"])
        payload["config_resolution_note"] = "人工依据完整配置及目标管理员连接上下文确认。"
        accepted = preview_import(payload)
        self.assertTrue(accepted["ready"], accepted)
        config = accepted["custom_data"]["config"]
        self.assertIs(config["password_auth"], False)
        self.assertIs(config["permit_root_login"], False)
        self.assertEqual(config["admin_bind"], "127.0.0.1")
        self.assertIn(payload["config_resolution_note"], config["note"])

    def test_resolution_replaces_config_without_inheriting_unselected_fields(self):
        result = preview_import(config_payload(["Include /etc/ssh/sshd_config.d/*.conf"] + BASE_CONFIG,
            config_resolution={"password_auth": False},
            config_resolution_note="仅确认该连接上下文禁止密码认证，其他配置未知。"))
        self.assertTrue(result["ready"], result)
        config = result["custom_data"]["config"]
        self.assertIs(config["password_auth"], False)
        self.assertNotIn("permit_root_login", config)
        self.assertNotIn("admin_bind", config)

    def test_missing_directives_are_not_filled_with_assumed_defaults(self):
        result = preview_import(config_payload(["PasswordAuthentication no"]))
        config = result["custom_data"]["config"]
        self.assertIs(config["password_auth"], False)
        self.assertNotIn("permit_root_login", config)
        self.assertNotIn("admin_bind", config)

    def test_log_only_choice_excludes_supplied_ambiguous_config(self):
        payload = log_payload([ssh_line("Accepted password for alice from 192.0.2.8 port 40200 ssh2")],
            sshd_config={"filename": "sshd_config", "text": "Include missing-file\nPermitRootLogin prohibit-password"})
        result = preview_import(payload)
        self.assertTrue(result["ready"], result)
        self.assertFalse(result["custom_data"]["config"])
        self.assertEqual(len(result["custom_data"]["auth_logs"]), 1)


if __name__ == "__main__":
    unittest.main()
