import json
from pathlib import Path
import tempfile
import unittest

from agentguard.engine import Runner
from agentguard.server import Application


class ArchivedRunTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.app = Application(self.temp.name)
        self.folder = Path(self.temp.name) / "evaluation-runs"
        self.folder.mkdir()
        self.rid = "1" * 16
        self.run = Runner(self.rid, {"scenario": "baseline", "mode": "demo"}).execute()

    def save(self, run):
        (self.folder / (self.rid + ".json")).write_text(json.dumps(run), encoding="utf-8")

    def test_archived_run_rechecks_audit_without_altering_recent_history(self):
        self.save(self.run)
        loaded = self.app.get_run(self.rid)
        self.assertTrue(loaded["audit"]["valid"])
        self.assertEqual(self.app.list_runs(), [])
        self.run["metrics"]["blocked"] = 999
        self.save(self.run)
        self.assertFalse(self.app.get_run(self.rid)["audit"]["valid"])

    def test_traversal_mismatch_and_malformed_archive_are_rejected(self):
        self.assertIsNone(self.app.get_run("../settings"))
        self.assertIsNone(self.app.get_run(None))
        self.run["id"] = "2" * 16
        self.save(self.run)
        self.assertIsNone(self.app.get_run(self.rid))
        self.save([])
        self.assertIsNone(self.app.get_run(self.rid))


if __name__ == "__main__":
    unittest.main()
