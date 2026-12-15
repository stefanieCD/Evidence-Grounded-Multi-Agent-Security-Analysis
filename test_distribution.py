"""Release boundaries. These tests never use the developer's real data store."""
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from scripts import package


class DistributionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for folder in package.DIRS:
            (self.root / folder).mkdir()
        for name in package.TOP:
            (self.root / name).write_bytes(name.encode("utf-8"))
        (self.root / "agentguard/main.py").write_bytes(b"print(1)\n")

    def test_local_state_outputs_and_installed_tools_are_never_collected(self):
        for folder in (".data", ".data-paired-inputs", ".tools", "output", ".vendor",
                       "agentguard/.data", "agentguard/__pycache__", "tests/node_modules",
                       "scripts/build", ".git", "runtime", "docs/.personal"):
            path = self.root / folder
            path.mkdir(parents=True)
            (path / "settings.json").write_bytes(b"private")
        self.assertEqual(set(package.collect(self.root)), {*package.TOP, "agentguard/main.py"})

    def test_unrecognized_file_or_nested_settings_is_an_error(self):
        for name in ("docs/settings.json", "examples/feeds.json", "docs/declaration.pdf",
                     "agentguard/api.key", "scripts/local.zip"):
            path = self.root / name
            path.write_bytes(b"excluded")
            with self.assertRaises(ValueError, msg=name):
                package.collect(self.root)
            path.unlink()

    def test_source_links_are_rejected(self):
        path = self.root / "docs/link"
        try:
            path.symlink_to(self.root / "agentguard", target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("No local symlink support")
        with self.assertRaises(ValueError):
            package.collect(self.root)

    def test_release_content_filter_in_ordinary_files(self):
        path = self.root / "docs/note.md"
        path.write_bytes(b"-----BEGIN " + b"PRIVATE KEY-----")
        with self.assertRaises(ValueError):
            package.collect(self.root)

    def test_deterministic_archive_preserves_unicode_bytes_hash_and_launch_mode(self):
        files = package.collect(self.root)
        files["examples/示例.txt"] = b"original\r\n"
        first, second = self.root / "a.zip", self.root / "b.zip"
        for path, items in ((first, files), (second, dict(reversed(list(files.items()))))):
            log = io.StringIO()
            with redirect_stdout(log):
                package.archive(path, items)
            fingerprint = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(json.loads(log.getvalue())["sha256"], fingerprint)
            self.assertEqual(path.with_suffix(".zip.sha256").read_text(), fingerprint+"  "+path.name+"\n")
        self.assertEqual(first.read_bytes(), second.read_bytes())
        with zipfile.ZipFile(first) as packed:
            self.assertEqual({n: packed.read(n) for n in packed.namelist()}, files)
            for info in packed.infolist():
                self.assertEqual((info.external_attr >> 16) & 0o777,
                                 0o755 if info.filename.endswith(".command") else 0o644)


if __name__ == "__main__":
    unittest.main()
