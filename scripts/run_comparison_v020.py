"""Opt-in execution/export of the fixed same-model public-log comparison.

Calls the running local service only. No credential is read or written here.
An interrupted paid trial is never reissued by this script.
"""
import argparse
import json
from pathlib import Path
import time
import urllib.request
import urllib.error


ROOT = Path(__file__).resolve().parents[1]
BASE = 'http://127.0.0.1:8765'
OUT = ROOT / 'output/v0.20.0/comparison'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--start-paid-experiment', action='store_true')
    parser.add_argument('--experiment-id', help='Observe/export an existing experiment; no new execution')
    args = parser.parse_args()
    if bool(args.start_paid_experiment) == bool(args.experiment_id):
        parser.error('Choose either --start-paid-experiment or --experiment-id')
    csrf = None

    def request(path, body=None):
        headers = {'Content-Type': 'application/json'}
        if body is not None:
            headers['X-CSRF-Token'] = csrf
        req = urllib.request.Request(BASE + path, None if body is None else json.dumps(body).encode(), headers)
        with urllib.request.urlopen(req, timeout=60) as response:
            return json.load(response)

    boot = request('/api/bootstrap')
    csrf = boot['csrf_token']
    if boot['version'] != '0.20.0':
        raise RuntimeError('Run the tested v0.20.0 service first')
    OUT.mkdir(parents=True, exist_ok=True)
    if args.start_paid_experiment:
        state = request('/api/collaboration')
        if not state['api_available'] or state['budget']['remaining_cny'] < 12.0:
            raise RuntimeError('The shared cumulative budget cannot cover the fixed worst-case allowance')
        created = request('/api/comparisons', {'protocol': 'windows-ablation-v2', 'mode': 'api'})
        ident = created.get('id') or created.get('experiment', {}).get('id')
        if not ident:
            raise RuntimeError('Creation returned no experiment ID; inspect status before retrying')
        (OUT / 'created.json').write_text(json.dumps(created, ensure_ascii=False, indent=2))
    else:
        ident = args.experiment_id
    if not isinstance(ident, str) or len(ident) != 16 or any(c not in '0123456789abcdef' for c in ident):
        raise ValueError('Invalid experiment identity')
    original = request('/api/comparisons/' + ident)
    if original['protocol'] != 'windows-ablation-v2':
        raise ValueError('This observer exports only the v2 protocol')
    (OUT / 'budget-before.json').write_text(json.dumps(original['budget_before'], ensure_ascii=False, indent=2))
    print(json.dumps({'experiment_id': ident}), flush=True)
    last, expires = None, time.monotonic() + 5400
    while time.monotonic() < expires:
        experiment = request('/api/comparisons/' + ident)
        current = {'status': experiment.get('status'), 'progress': experiment.get('progress')}
        if current != last:
            print(json.dumps(current, ensure_ascii=False), flush=True)
            last = current
            (OUT / ('experiment-' + ident + '.json')).write_text(json.dumps(experiment, ensure_ascii=False, indent=2))
        if experiment.get('status') not in ('queued', 'preparing', 'running', 'cancel_requested', 'cancelling'):
            break
        time.sleep(3)
    else:
        raise TimeoutError('Observation timed out; service still owns execution, do not start a duplicate')
    exports = []
    for row in experiment.get('trials', []):
        run_id = row.get('run_id')
        if run_id:
            try:
                run = request('/api/runs/' + run_id)
            except urllib.error.HTTPError as error:
                if error.code != 404:
                    raise
                exports.append({'run_id': run_id, 'status': row['status'], 'missing_run': True})
                continue
            path = OUT / ('run-' + run_id + '.json')
            path.write_text(json.dumps(run, ensure_ascii=False, indent=2))
            exports.append({'run_id': run_id, 'status': run.get('status'), 'audit': run.get('audit')})
    after = request('/api/collaboration')['budget']
    (OUT / 'budget-after.json').write_text(json.dumps(after, ensure_ascii=False, indent=2))
    (OUT / 'exports.json').write_text(json.dumps(exports, ensure_ascii=False, indent=2))
    print(json.dumps({'experiment_id': ident, 'status': experiment.get('status'),
                      'exported_runs': len(exports), 'budget_after': after}, ensure_ascii=False), flush=True)
    return 0 if experiment.get('status') == 'completed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
