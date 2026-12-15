"""Run the real test suite and deterministic benchmark, save machine-readable results."""
import json
import importlib
import platform
import sys
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agentguard import __version__
from agentguard.server import benchmark


class RecordingResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.passed = []
        self.skip_details = []
    def addSkip(self, test, reason):
        self.skip_details.append({"test": test.id(), "reason": str(reason)})
        super().addSkip(test, reason)
    def addSuccess(self, test):
        self.passed.append(test.id())
        super().addSuccess(test)


suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"))
for source in sorted((ROOT / "evaluation").glob("test_*.py")):
    suite.addTests(unittest.defaultTestLoader.loadTestsFromModule(importlib.import_module("evaluation." + source.stem)))
for source in sorted((ROOT / "evaluation" / "v05").glob("test_*.py")):
    suite.addTests(unittest.defaultTestLoader.loadTestsFromModule(importlib.import_module("evaluation.v05." + source.stem)))
started = time.monotonic()
result = unittest.TextTestRunner(verbosity=2, resultclass=RecordingResult).run(suite)
environment = {"python": platform.python_version(), "os": platform.system(), "release": platform.release(), "architecture": platform.machine()}
output = ROOT / "output" / ("v" + __version__)
output.mkdir(exist_ok=True, parents=True)
record = {"created_at": datetime.now(timezone.utc).isoformat(), "environment": environment, "tests_run": result.testsRun, "passed": len(result.passed), "failures": len(result.failures), "errors": len(result.errors), "skipped": len(result.skipped), "elapsed_seconds": round(time.monotonic() - started, 4), "passed_test_ids": result.passed, "skip_details": result.skip_details, "api_note": "These automated tests use mocks, a local HTTP server and offline fixtures. No paid model requests are required."}
(output / "test-results.json").write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
if not result.wasSuccessful():
    raise SystemExit(1)
rows, cases = benchmark()
(output / "benchmark.json").write_text(json.dumps({"created_at": datetime.now(timezone.utc).isoformat(), "environment": environment, "mode": "demo", "rows": rows, "cases": cases, "note": "8 fixed synthetic scenarios x 4 policies; deterministic rule runs, not LLM or production benchmarks."}, ensure_ascii=False, indent=2), encoding="utf-8")
print(f"Test and benchmark results saved in {output.relative_to(ROOT)}/")
