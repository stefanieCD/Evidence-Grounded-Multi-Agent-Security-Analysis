import copy
import json
import os
from pathlib import Path
import stat
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from agentguard import collectors
from agentguard.collectors import CollectorError, SourceCursor, initial_cursor, read_batch


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        # macOS exposes /var and /tmp through symlinks. The collector explicitly
        # rejects these aliases; tests select the resolved physical directory.
        self.root = Path(self.temp.name).resolve()
        self.path = self.root / "events.jsonl"

    def tearDown(self):
        self.temp.cleanup()

    def write(self, content):
        self.path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))

    def append(self, content):
        with self.path.open("ab") as stream:
            stream.write(content if isinstance(content, bytes) else content.encode("utf-8"))

    def assert_error(self, code, function, *args, **kwargs):
        with self.assertRaises(CollectorError) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_complete_lines_crlf_blank_and_exact_byte_spans(self):
        self.write("alpha\r\n中\n\n")
        result = read_batch(self.path)
        self.assertEqual(result["lines"], [
            {"raw": "alpha", "line": 1, "byte_start": 0, "byte_end": 7},
            {"raw": "中", "line": 2, "byte_start": 7, "byte_end": 11},
            {"raw": "", "line": 3, "byte_start": 11, "byte_end": 12},
        ])
        self.assertEqual(result["cursor"]["offset"], 12)
        self.assertEqual(result["pending_bytes"], 0)
        self.assertFalse(result["has_more"])

    def test_partial_line_waits_and_retry_replays_without_cursor_commit(self):
        self.write("one\ntwo")
        original = initial_cursor(self.path)
        before = copy.deepcopy(original)
        first = read_batch(self.path, original)
        self.assertEqual(first["cursor"]["offset"], 4)
        self.assertEqual(first["pending_bytes"], 3)
        self.assertEqual(first["notices"][0]["code"], "partial_line")
        self.assertFalse(first["has_more"])
        self.assertEqual(original, before)
        self.assertEqual(read_batch(self.path, original)["lines"], first["lines"])
        self.append(" more\n")
        second = read_batch(self.path, first["cursor"])
        self.assertEqual([item["raw"] for item in second["lines"]], ["two more"])
        self.assertEqual(second["lines"][0]["line"], 2)

    def test_cursor_json_roundtrip_restart_and_no_duplicate(self):
        self.write("a\nb\nc\n")
        first = read_batch(self.path, max_lines=1)
        saved = json.loads(json.dumps(first["cursor"]))
        second = read_batch(self.path, SourceCursor.from_dict(saved))
        self.assertEqual([item["raw"] for item in second["lines"]], ["b", "c"])
        third = read_batch(self.path, second["cursor"])
        self.assertEqual(third["lines"], [])
        self.assertEqual(third["bytes_read"], 0)

    def test_utf8_codepoint_split_at_eof_waits_for_completion(self):
        encoded = "中".encode("utf-8")
        self.write(encoded[:2])
        result = read_batch(self.path)
        self.assertEqual(result["cursor"]["offset"], 0)
        self.assertEqual(result["pending_bytes"], 2)
        self.append(encoded[2:] + b"\n")
        complete = read_batch(self.path, result["cursor"])
        self.assertEqual(complete["lines"][0]["raw"], "中")

    def test_utf8_split_at_poll_limit_does_not_advance_partial(self):
        self.write("a\n中\n")
        result = read_batch(self.path, max_bytes=4)
        self.assertEqual([item["raw"] for item in result["lines"]], ["a"])
        self.assertEqual(result["cursor"]["offset"], 2)
        self.assertTrue(result["has_more"])
        self.assertEqual(result["notices"][0]["code"], "batch_limit_partial")
        complete = read_batch(self.path, result["cursor"], max_bytes=4)
        self.assertEqual(complete["lines"][0]["raw"], "中")

    def test_illegal_utf8_complete_or_partial_is_error_without_commit(self):
        for content in (b"good\nbad\xff\n", b"good\nbad\xff", b"good\n\xe4\xb8\n"):
            with self.subTest(content=content):
                self.write(content)
                cursor = initial_cursor(self.path)
                before = copy.deepcopy(cursor)
                error = self.assert_error("invalid_utf8", read_batch, self.path, cursor)
                self.assertGreaterEqual(error.byte_offset, 5)
                self.assertEqual(cursor, before)

    def test_long_complete_or_partial_line_is_explicit_error(self):
        for content in ("x" * 4097 + "\n", "中" * 4097, "good\n" + "x" * 4097 + "\n"):
            with self.subTest(size=len(content)):
                self.write(content)
                cursor = initial_cursor(self.path)
                before = copy.deepcopy(cursor)
                self.assert_error("line_too_long", read_batch, self.path, cursor)
                self.assertEqual(cursor, before)

    def test_max_length_unicode_crlf_is_accepted(self):
        self.write("中" * 4096 + "\r\n")
        self.assertEqual(len(read_batch(self.path)["lines"][0]["raw"]), 4096)

    def test_windows_jsonl_can_opt_into_larger_lines(self):
        self.write('{' + 'x' * 60000 + '}\n')
        self.assert_error("line_too_long", read_batch, self.path)
        result = read_batch(self.path, max_line_chars=65536)
        self.assertEqual(len(result["lines"][0]["raw"]), 60002)
        for value in (0, 65537, True):
            self.assert_error("invalid_limit", read_batch, self.path, max_line_chars=value)

    def test_line_exceeding_byte_budget_fails_instead_of_waiting_forever(self):
        self.write("x" * 33 + "\n")
        cursor = initial_cursor(self.path)
        before = copy.deepcopy(cursor)
        self.assert_error("line_too_long", read_batch, self.path, cursor, max_bytes=32, max_line_chars=65536)
        self.assertEqual(cursor, before)

    def test_line_and_byte_budgets_are_bounded_without_reading_whole_file(self):
        self.write("x\n" * 200000)
        observed = []
        original = collectors._read

        def capture(fd, offset, count):
            observed.append(count)
            return original(fd, offset, count)

        with patch.object(collectors, "_read", side_effect=capture):
            result = read_batch(self.path)
        self.assertEqual(len(result["lines"]), 500)
        self.assertEqual(result["bytes_read"], collectors.MAX_BYTES)
        self.assertTrue(result["has_more"])
        self.assertEqual(result["cursor"]["offset"], 1000)
        self.assertLessEqual(sum(observed), collectors.MAX_BYTES + 6 * collectors.ANCHOR_BYTES)
        self.assertTrue(all(count <= collectors.MAX_BYTES for count in observed))

    def test_concurrent_append_uses_fixed_snapshot_and_next_poll_reads_new_data(self):
        self.write("original\n")
        writer_go, writer_done = threading.Event(), threading.Event()

        def writer():
            if writer_go.wait(3):
                self.append("appended\n")
            writer_done.set()

        worker = threading.Thread(target=writer)
        worker.start()
        original = collectors._read
        triggered = []

        def gated(fd, offset, count):
            if offset == 0 and count == 9 and not triggered:
                triggered.append(True)
                writer_go.set()
                self.assertTrue(writer_done.wait(3))
            return original(fd, offset, count)

        try:
            with patch.object(collectors, "_read", side_effect=gated):
                first = read_batch(self.path)
        finally:
            writer_go.set()
            worker.join(3)
        self.assertFalse(worker.is_alive())
        self.assertEqual([item["raw"] for item in first["lines"]], ["original"])
        self.assertEqual(first["file_size"], 9)
        second = read_batch(self.path, first["cursor"])
        self.assertEqual([item["raw"] for item in second["lines"]], ["appended"])

    def test_rotation_warns_of_known_and_unknown_old_tail(self):
        self.write("seen\nunseen\n")
        first = read_batch(self.path, max_lines=1)
        self.path.rename(self.root / "events.old")
        self.write("replacement\n")
        result = read_batch(self.path, first["cursor"])
        self.assertEqual([item["raw"] for item in result["lines"]], ["replacement"])
        self.assertEqual(result["cursor"]["generation"], 1)
        self.assertEqual(result["lines"][0]["line"], 1)
        self.assertEqual(result["notices"][0]["code"], "rotation")
        self.assertEqual(result["notices"][0]["known_unread_bytes"], len("unseen\n"))
        self.assertTrue(result["coverage_gap_possible"])

    def test_rotation_at_eof_still_does_not_claim_lossless(self):
        self.write("seen\n")
        first = read_batch(self.path)
        self.path.rename(self.root / "events.old")
        self.write("new\n")
        result = read_batch(self.path, first["cursor"])
        self.assertEqual(result["notices"][0]["known_unread_bytes"], 0)
        self.assertTrue(result["coverage_gap_possible"])

    def test_truncate_and_copytruncate_regrow_are_distinguished(self):
        for content, expected in (("x\n", "truncated"), ("DIFFERENT CONTENT\n", "rewritten")):
            with self.subTest(expected=expected):
                self.write("original\n")
                first = read_batch(self.path)
                old_inode = self.path.stat().st_ino
                self.write(content)
                self.assertEqual(self.path.stat().st_ino, old_inode)
                result = read_batch(self.path, first["cursor"])
                self.assertEqual(result["notices"][0]["code"], expected)
                self.assertEqual(result["lines"][0]["raw"], content.rstrip("\n"))
                self.assertEqual(result["cursor"]["generation"], 1)
                self.assertTrue(result["coverage_gap_possible"])

    def test_truncate_during_read_raises_without_advancing(self):
        self.write("one\ntwo\n")
        cursor = initial_cursor(self.path)
        before = copy.deepcopy(cursor)
        original = collectors._read
        changed = []

        def truncate(fd, offset, count):
            if count == 8 and not changed:
                changed.append(True)
                self.write("x\n")
            return original(fd, offset, count)

        with patch.object(collectors, "_read", side_effect=truncate):
            self.assert_error("source_changed", read_batch, self.path, cursor)
        self.assertEqual(cursor, before)

    def test_shrink_of_unread_tail_is_not_hidden_by_unchanged_anchor(self):
        self.write("seen\nold unread content\n")
        first = read_batch(self.path, max_lines=1)
        self.write("seen\nshort\n")
        self.assertGreater(self.path.stat().st_size, first["cursor"]["offset"])
        result = read_batch(self.path, first["cursor"])
        self.assertEqual(result["notices"][0]["code"], "truncated")
        self.assertTrue(result["coverage_gap_possible"])
        self.assertEqual(result["lines"][0]["raw"], "seen")

    def test_beginning_and_end_start_points(self):
        self.write("historical\n")
        beginning = initial_cursor(self.path)
        self.assertEqual(beginning["offset"], 0)
        end = initial_cursor(self.path, "end")
        self.assertEqual(end["offset"], len("historical\n"))
        self.assertIsNone(end["line"])
        self.assertFalse(end["skip_until_newline"])
        self.append("new\n")
        result = read_batch(self.path, end)
        self.assertEqual([item["raw"] for item in result["lines"]], ["new"])
        self.assertIsNone(result["lines"][0]["line"])

    def test_end_skips_old_partial_continuation_even_utf8_midpoint(self):
        encoded = "中".encode("utf-8")
        self.write(b"old " + encoded[:1])
        cursor = initial_cursor(self.path, "end")
        self.assertTrue(cursor["skip_until_newline"])
        self.append(encoded[1:] + b" continued\nnew\n")
        result = read_batch(self.path, cursor)
        self.assertEqual([item["raw"] for item in result["lines"]], ["new"])
        self.assertEqual(result["notices"][0]["code"], "initial_partial_skipped")
        self.assertFalse(result["cursor"]["skip_until_newline"])

    def test_end_skip_can_progress_in_bounded_chunks_before_newline(self):
        self.write("old")
        cursor = initial_cursor(self.path, "end")
        self.append("fragmentfragment")
        first = read_batch(self.path, cursor, max_bytes=4)
        self.assertEqual(first["lines"], [])
        self.assertEqual(first["cursor"]["offset"], 7)
        self.assertTrue(first["cursor"]["skip_until_newline"])
        self.append("\nnew\n")
        second = read_batch(self.path, first["cursor"])
        self.assertEqual([item["raw"] for item in second["lines"]], ["new"])

    def test_empty_file_is_valid_and_end_does_not_skip_first_line(self):
        self.write(b"")
        cursor = initial_cursor(self.path, "end")
        self.assertFalse(cursor["skip_until_newline"])
        self.assertEqual(read_batch(self.path, cursor)["lines"], [])
        self.append("first\n")
        self.assertEqual(read_batch(self.path, cursor)["lines"][0]["raw"], "first")

    def test_private_directories_names_and_explicit_forbidden_root(self):
        self.write("ok\n")
        for name in ("settings.json", "config.prod.json", "credentials.json", "api-key.log", "secrets.ndjson", "auth.json", ".env.json"):
            private = self.root / name
            private.write_text("secret", encoding="utf-8")
            self.assert_error("private_path", read_batch, private)
        for name in (".data", ".ssh", ".aws", ".codex"):
            private = self.root / name
            private.mkdir()
            (private / "events.log").write_text("secret", encoding="utf-8")
            self.assert_error("private_path", read_batch, private / "events.log")
        self.assert_error("private_path", read_batch, self.path, forbidden_roots=[self.root])

    def test_allowed_syslog_basenames_and_extensions(self):
        for name in ("auth.log", "syslog", "messages", "secure", "event.JSON", "event.jsonl", "event.ndjson"):
            target = self.root / name
            target.write_text("line\n", encoding="utf-8")
            self.assertEqual(read_batch(target)["lines"][0]["raw"], "line")

    def test_invalid_path_extension_missing_file_and_limits(self):
        self.write("ok\n")
        self.assert_error("invalid_path", read_batch, "events.log")
        self.assert_error("invalid_path", read_batch, str(self.root / ".." / "events.log"))
        self.assert_error("unsupported_file", read_batch, self.root / "settings.txt")
        self.assert_error("file_missing", read_batch, self.root / "missing.log")
        for kwargs in ({"max_bytes": 0}, {"max_bytes": 262145}, {"max_lines": 501}, {"max_lines": True}):
            self.assert_error("invalid_limit", read_batch, self.path, **kwargs)
        self.assert_error("invalid_start", initial_cursor, self.path, "oldest")

    def test_unc_and_device_namespace_paths_are_rejected_before_io(self):
        for value in (r"\\server\share\events.log", r"\\?\C:\events.log", "//server/share/events.log"):
            self.assert_error("network_path", read_batch, value)

    def test_invalid_cursors_are_rejected_before_read(self):
        self.write("line\n")
        valid = initial_cursor(self.path)
        for value in ({}, {**valid, "offset": -1}, {**valid, "offset": True},
                      {**valid, "last_anchor": "bad"}, {**valid, "observed_size": -1},
                      {**valid, "line": False}, {**valid, "extra": "authority"}):
            self.assert_error("invalid_cursor", read_batch, self.path, value)

    @unittest.skipUnless(hasattr(os, "symlink"), "requires symlink support")
    def test_symlink_file_and_parent_are_rejected(self):
        self.write("line\n")
        alias = self.root / "alias.log"
        alias.symlink_to(self.path)
        self.assert_error("unsafe_file", read_batch, alias)
        folder = self.root / "aliasdir"
        folder.symlink_to(self.root, target_is_directory=True)
        self.assert_error("unsafe_file", read_batch, folder / self.path.name)

    @unittest.skipUnless(hasattr(os, "link"), "requires hardlink support")
    def test_hardlinks_cannot_bypass_private_path_checks(self):
        self.write("line\n")
        linked = self.root / "hardlink.log"
        os.link(self.path, linked)
        self.assert_error("unsafe_file", read_batch, linked)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires FIFO support")
    def test_fifo_and_directory_are_rejected_without_blocking(self):
        fifo = self.root / "pipe.log"
        os.mkfifo(fifo)
        self.assert_error("unsafe_file", read_batch, fifo)
        directory = self.root / "directory.log"
        directory.mkdir()
        self.assert_error("unsafe_file", read_batch, directory)

    def test_windows_reparse_attribute_is_rejected(self):
        fake = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_nlink=1, st_file_attributes=0x400)
        self.assert_error("unsafe_file", collectors._regular, fake)


if __name__ == "__main__":
    unittest.main()
