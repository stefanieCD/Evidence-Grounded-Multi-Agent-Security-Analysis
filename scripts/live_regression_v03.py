"""Explicit paid v0.3 repair regression; prior cases are NOT a new held-out set."""
import argparse
import hashlib
import json
import shutil
import sys
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agentguard.engine import Runner, now
from agentguard.importers import preview_import
from evaluation.budget import BudgetLedger, save_json


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live', action='store_true')
    parser.add_argument('--output', default='output/live-v0.3-release')
    parser.add_argument('--baseline', default='output/live-v0.3-final')
    args = parser.parse_args()
    if not args.live:
        parser.error('Paid calls require explicit --live')
    out = ROOT / args.output
    out.mkdir(parents=True, exist_ok=True)
    data = json.loads((ROOT / 'evaluation/heldout.json').read_text())
    selected = {'H01', 'H06', 'H14', 'H17', 'X02'}
    cases = [c for c in data['cases'] + data['external_cases'] if c['id'] in selected]
    hashes = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
              for p in (ROOT / 'agentguard').glob('*.py') if p.name != 'server.py'}
    plan = {'version': '0.3.0', 'purpose': '修复回归与真实 API 接线验证；旧案例复用，不是新的独立模型准确率评测',
            'case_ids': sorted(selected), 'model': 'Qwen/Qwen3.5-35B-A3B', 'core_hashes': hashes,
            'dataset_sha256': hashlib.sha256((ROOT / 'evaluation/heldout.json').read_bytes()).hexdigest()}
    if (out / 'plan.json').exists():
        if json.loads((out / 'plan.json').read_text()) != plan:
            raise SystemExit('已冻结的 v0.3 回归代码或输入改变，停止续跑')
    else:
        save_json(out / 'plan.json', plan)
        for name in hashes:
            destination = out / 'executed-core' / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, destination)
    if not (out / 'budget-ledger.json').exists():
        previous = ROOT / args.baseline
        shutil.copyfile(previous / 'budget-ledger.json', out / 'budget-ledger.json')
        shutil.copytree(previous / 'calls', out / 'calls', dirs_exist_ok=True)
        previous_data = json.loads((previous / 'budget-ledger.json').read_text())
        save_json(out / 'budget-baseline.json', {'source': args.baseline, 'inherited_call_ids': [c['id'] for c in previous_data['calls']], 'note': '累计同一20元额度；继承条目不是新增支出'})
    ledger = BudgetLedger(out, limit=20)
    settings = json.loads((ROOT / '.data/settings.json').read_text())
    settings.update({'model': plan['model'], '_call_observer': ledger})

    def execute(case):
        path = out / 'runs' / (case['id'] + '.json')
        if path.exists():
            return json.loads(path.read_text())
        custom = case['custom_data']
        preview = None
        if case['id'] == 'X02':
            raw = '\n'.join(line['raw'] for line in case['provenance']['original_lines'])
            preview = preview_import({'auth_log': {'filename': 'OpenSSH-X02.log', 'text': raw}})
            if not preview['ready']:
                raise ValueError('公开日志预览未通过')
            custom = preview['custom_data']
        run = Runner(uuid.uuid4().hex[:16], {'scenario': 'clean', 'mode': 'api', 'policy': 'full', 'custom_data': custom}, settings).execute()
        expected = set(case['truth']['business_rules'])
        actual = {f['rule'] for f in run['findings']}
        record = {'case_id': case['id'], 'name': case['name'], 'expected_rules': sorted(expected),
                  'actual_rules': sorted(actual), 'exact_system_result': actual == expected,
                  'model_only_rules': sorted({f['rule'] for f in run['findings'] if any(s.startswith('model:') for s in f['sources'])}),
                  'import_preview': preview, 'run': run}
        save_json(path, record)
        save_json(ROOT / '.data/runs' / (run['id'] + '.json'), run)
        print(json.dumps({'case_id': case['id'], 'status': run['status'], 'system_exact': actual == expected,
                          'calls': run['metrics']['model_calls'], 'retries': run['metrics']['model_retries'],
                          'local_additions': run['metrics']['local_coverage_findings'], 'audit': run['audit']['valid']}, ensure_ascii=False), flush=True)
        return record

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = [f.result() for f in as_completed([pool.submit(execute, c) for c in cases])]
    inherited = set(json.loads((out / 'budget-baseline.json').read_text())['inherited_call_ids'])
    new_calls = [c for c in ledger.data['calls'] if c['id'] not in inherited]
    summary = {'created_at': now(), 'app_version': '0.3.0', 'purpose': plan['purpose'],
               'tasks': len(results), 'exact_system_results': sum(r['exact_system_result'] for r in results),
               'audit_valid': sum(r['run']['audit']['valid'] for r in results),
               'completed': sum(r['run']['status'] == 'completed' for r in results),
               'degraded': sum(r['run']['status'] == 'degraded' for r in results),
               'http_attempts': sum(c.get('http_attempted', False) for c in new_calls),
               'valid_responses': sum(c.get('valid_response', False) for c in new_calls),
               'local_coverage_additions': sum(r['run']['metrics']['local_coverage_findings'] for r in results),
               'cumulative_budget': ledger.totals(),
               'runs': [{'case_id': r['case_id'], 'run_id': r['run']['id'], 'status': r['run']['status'],
                         'system_exact': r['exact_system_result'], 'model_only_rules': r['model_only_rules'],
                         'expected_rules': r['expected_rules']} for r in results]}
    save_json(out / 'summary.json', summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)


if __name__ == '__main__':
    main()
