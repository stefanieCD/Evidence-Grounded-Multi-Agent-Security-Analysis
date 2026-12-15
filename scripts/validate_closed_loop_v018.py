"""Run real public-capture integration checks without credentials or model fees.

The Windows stream check uses the real source, case, delta and review managers;
its deterministic roles are deliberately not represented as model evaluation.
The paired check additionally uses an isolated actual HTTP service and restart.
"""
import io
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tests.test_public_streams import PublicCaptureIntegrationTests
from agentguard import __version__
from smoke_package_v0170 import run as paired_acceptance


def main():
    target = ROOT / 'output/v0.18.0'
    target.mkdir(parents=True, exist_ok=True)
    case = PublicCaptureIntegrationTests('test_every_pinned_capture_runs_through_real_ingestion_and_agent_workers')
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.TestSuite([case]))
    report = {'version': __version__, 'passed': result.wasSuccessful(),
              'scope': 'Pinned unchanged public logs through actual intake/case/delta/review workers; deterministic roles, not model accuracy.',
              'scenarios': getattr(case, 'validation_reports', []),
              'physical_windows_host': False, 'model_calls': 0,
              'test_output': stream.getvalue()}
    (target / 'public-closed-loop-validation.json').write_text(json.dumps(report, ensure_ascii=False, indent=2))
    print(json.dumps({'public_scenarios': len(report['scenarios']), 'passed': report['passed']}), flush=True)
    if not result.wasSuccessful():
        print(stream.getvalue())
        return 1
    paired = paired_acceptance(source=True)
    (target / 'source-paired-validation.json').write_text(json.dumps(paired, ensure_ascii=False, indent=2))
    print(json.dumps({'paired_checks': len(paired['checks']), 'passed': paired['passed']}), flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
