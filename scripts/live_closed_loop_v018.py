"""Opt-in metered tests of two new public captures in the visible local service.

No key is read by this script. Existing dataset sessions are reused, so repeated
execution cannot silently reset cursors, audit lineage or model accounting.
"""
import argparse
import json
from pathlib import Path
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
BASE = 'http://127.0.0.1:8765'
DATASETS = ('otrf-scheduled-task', 'otrf-registry-run-key')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-paid-smoke', action='store_true')
    args = parser.parse_args()
    if not args.run_paid_smoke:
        parser.error('--run-paid-smoke is required for actual model calls')
    csrf = None

    def request(path, body=None):
        headers = {'Content-Type': 'application/json'}
        if body is not None:
            headers['X-CSRF-Token'] = csrf
        req = urllib.request.Request(BASE+path, None if body is None else json.dumps(body).encode(), headers)
        with urllib.request.urlopen(req, timeout=60) as response:
            return json.load(response)

    boot = request('/api/bootstrap')
    csrf = boot['csrf_token']
    collaboration = request('/api/collaboration')
    if boot['version'] != '0.18.0' or not collaboration['api_available']:
        raise RuntimeError('The tested v0.18.0 API runtime must be running')
    before = collaboration['budget']
    if before['remaining_cny'] < 4:
        raise RuntimeError('Not enough shared budget for the bounded experiment')
    folder = ROOT / 'output/v0.18.0/live-public'
    folder.mkdir(parents=True, exist_ok=True)
    started = []
    for name in DATASETS:
        response = request('/api/public-streams', {
            'dataset_id': name, 'mode': 'api', 'fault_profile': 'resilience',
            'interval_seconds': 2, 'max_auto_runs': 3, 'max_calls': 16,
            'max_parallel': 3, 'budget_cny': .5, 'deadline_seconds': 180,
            'hayabusa_mode': 'auto'})
        started.append({'dataset_id': name, 'session_id': response['session']['id'],
                        'duplicate_start': response['duplicate']})
    (folder/'sessions.json').write_text(json.dumps(started, indent=2))
    print(json.dumps({'started': started}), flush=True)
    deadline, last = time.monotonic()+1800, None
    while time.monotonic() < deadline:
        sessions = [s for s in request('/api/public-streams')['sessions'] if s['dataset_id'] in DATASETS]
        state = [(s['dataset_id'], s['status'], s['stage'], s['stats']['model_calls'],
                  s.get('active_run_id'), s.get('latest_run_id')) for s in sessions]
        if state != last:
            print(json.dumps(state, ensure_ascii=False), flush=True)
            last = state
        if len(sessions) == 2 and all(s['status'] in ('completed', 'attention') for s in sessions):
            break
        time.sleep(2)
    watches = {w['id']: w for w in request('/api/live-cases')['watches']}
    summaries = []
    for session in sessions:
        watch = watches.get(session.get('watch_id'), {})
        ids = {session.get('seed_run_id'), session.get('latest_run_id')}
        ids.update(e.get('run_id') for e in session['timeline'])
        ids.update(e.get('run_id') for e in watch.get('timeline', []))
        runs = []
        for rid in sorted(i for i in ids if i):
            run = request('/api/runs/'+rid)
            exported = request('/api/runs/'+rid+'/export')
            (folder/('run-'+rid+'.json')).write_text(json.dumps(exported, ensure_ascii=False, indent=2))
            inv = run.get('collaboration', {}).get('investigation', {})
            runs.append({'id': rid, 'status': run['status'], 'audit': run.get('audit'),
                'model_calls': run['metrics']['model_calls'],
                'model_health': run['collaboration'].get('model_health'),
                'plan_source': run['collaboration']['plan']['source'],
                'peak_parallel': run['collaboration']['metrics']['peak_parallel'],
                'review_sources': [r['source'] for r in run['collaboration']['review']['rounds']],
                'review_repairs': run['collaboration']['review'].get('repairs', []),
                'issues': [{k: q.get(k) for k in ('id', 'kind', 'status', 'stop_reason')} for q in inv.get('issues', [])],
                'new_evidence': inv.get('coverage', {}).get('new_records'),
                'delta': inv.get('live_delta'),
                'budget_guards': [e['data'] for e in run['events'] if e['kind'] == 'model_budget_guard']})
        summaries.append({'session': session, 'watch': watch, 'runs': runs})
    after = request('/api/collaboration')['budget']
    passed = (len(summaries) == 2 and all(row['session']['status'] == 'completed' for row in summaries)
              and all(r['audit'] and r['audit']['valid'] for row in summaries for r in row['runs']))
    report = {'version': boot['version'], 'passed': passed, 'budget_before': before, 'budget_after': after,
        'all_models_succeeded': all(r['status'] == 'completed' for row in summaries for r in row['runs']),
        'scope': 'Actual paid models on unchanged public lab capture logs, fresh incremental reviews; no production Windows host or accuracy claim.',
        'results': summaries}
    (folder/'acceptance.json').write_text(json.dumps(report, ensure_ascii=False, indent=2))
    print(json.dumps({'passed': passed, 'model_calls': sum(r['model_calls'] for row in summaries for r in row['runs']),
        'all_models_succeeded': report['all_models_succeeded'], 'remaining_budget_cny': after['remaining_cny']}), flush=True)
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())
