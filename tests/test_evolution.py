import tempfile
import unittest

from agentguard import batch
from agentguard.evolution import EvolutionManager
from agentguard.server import Application, private_write


class EvolutionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.app = Application(self.tmp.name)
        self.manager = EvolutionManager(self.app, private_write)

    def tearDown(self):
        self.tmp.cleanup()

    def test_proposals_are_derived_from_sealed_coverage_not_auto_applied(self):
        raw = "\n".join([
            "2026-01-01T00:00:00Z host sshd: Failed password for alice from 192.0.2.1 port 22",
            "not a supported syslog line",
        ])
        result = batch.AnalysisRunner("a" * 16, {"filename": "sample.log", "format": "syslog", "text": raw}).execute()
        self.app.update_analysis(result)

        proposed = self.manager.propose()
        candidates = proposed["created"]
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["kind"], "parser_coverage")
        self.assertEqual(candidates[0]["status"], "proposed")
        self.assertEqual(self.manager.propose()["created"], [])

        state = self.manager.decide(candidates[0]["id"], "accepted", "在冻结回放集复测")
        self.assertEqual(state["counts"]["accepted"], 1)
        self.assertEqual(state["counts"]["proposed"], 0)
        self.assertTrue(state["chain_valid"])
        self.assertIn("不会自动改写检测规则", state["guardrails"][0])
        with self.assertRaises(ValueError):
            self.manager.decide(candidates[0]["id"], "rejected")

    def test_corrupt_journal_is_not_continued(self):
        path = self.app.data_dir / "evolution.json"
        path.write_text('{"schema_version":1,"candidates":[],"events":[{"bad":true}]}', encoding="utf-8")
        manager = EvolutionManager(self.app, private_write)
        self.assertIsNotNone(manager.status()["recovery_notice"])
        with self.assertRaises(ValueError):
            manager.propose()


if __name__ == "__main__":
    unittest.main()
