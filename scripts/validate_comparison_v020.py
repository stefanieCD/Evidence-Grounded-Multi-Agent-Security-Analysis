"""Independently check saved paid receipts, fairness, scoring and ledger totals.

This is read-only except for the acceptance JSON output. It cannot call a model
or resume an experiment. Correct measurement does not imply any arm wins.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agentguard.comparison import code_fingerprint, score_trial, summarize_arms
from agentguard.comparison_cases_v020 import DEFAULT_CASE_IDS, FIXTURE_SHA256
from agentguard.security import digest, verify_bundle


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('experiment_id')
    args = parser.parse_args()
    ident = args.experiment_id
    if len(ident) != 16 or any(c not in '0123456789abcdef' for c in ident):
        raise ValueError('Invalid experiment identity')
    output = ROOT / 'output/v0.20.0/comparison'
    job = json.loads((output / ('experiment-' + ident + '.json')).read_text())
    fixture_path = ROOT / '.data/comparisons' / (ident + '-fixtures.json')
    fixtures = json.loads(fixture_path.read_text())
    lookup = {f['id']: f for f in fixtures}
    before = json.loads((output / 'budget-before.json').read_text())
    after = json.loads((output / 'budget-after.json').read_text())
    baseline = json.loads((ROOT / 'output/v0.20.0/comparison-baseline.json').read_text())
    checks = []

    def check(label, condition):
        checks.append({'check': label, 'passed': bool(condition)})
        if not condition:
            raise AssertionError(label)

    check('fixed campaign completed all planned attempts', job['status'] == 'completed' and len(job['trials']) == 24)
    check('four preregistered staged cases, three arms, two repeats', Counter((r['scenario_id'], r['arm'], r['repeat']) for r in job['trials']) == Counter((c, a, n) for c in DEFAULT_CASE_IDS for a in ('single', 'fixed', 'adaptive') for n in (1, 2)))
    check('source and gold frozen before execution', job['freeze']['fixture_sha256'] == FIXTURE_SHA256 and digest(fixtures) == job['freeze']['fixture_snapshot_digest'])
    check('implementation matches the frozen experiment', code_fingerprint() == job['freeze']['code'])
    check('saved operator settings unchanged', hashlib.sha256((ROOT / '.data/settings.json').read_bytes()).hexdigest() == baseline['settings_sha256'])
    old_path = ROOT / '.data/comparisons/e081db2676eb4d70.json'
    check('historical v1 journal unchanged', hashlib.sha256(old_path.read_bytes()).hexdigest() == baseline['historical_v1_sha256'])
    check('v2 protocol uses original budget and equal limits', job['protocol'] == 'windows-ablation-v2' and job['limits'] == {'per_trial_calls': 24, 'per_trial_seconds': 240, 'per_trial_budget_cny': .5, 'worst_case_cny': 12.0})
    check('unique dispatch identity per trial', len({t['run_id'] for t in job['trials']}) == 24)
    call_count, outcomes = 0, Counter()
    for trial in job['trials']:
        fixture = lookup[trial['scenario_id']]
        label = trial['id']
        check(label + ': identical frozen case and gold', trial['case_digest'] == fixture['case']['case_digest'] and trial['gold_digest'] == fixture['freeze']['gold_sha256'])
        run = json.loads((output / ('run-' + trial['run_id'] + '.json')).read_text())
        audit_valid = verify_bundle(run)['valid']
        check(label + ': completion/audit status is honest', bool(run.get('finished_at')) and
              (audit_valid if trial['status'] in ('completed', 'degraded') else not trial.get('audit_valid')))
        calls = [e for e in run['events'] if e['kind'] == 'model_call']
        models = {e['data'].get('model_requested') for e in calls}
        check(label + ': only the common model was used', models <= {job['model']} and
              (bool(calls) or trial['status'] not in ('completed', 'degraded')))
        check(label + ': every real request counted', len(calls) == trial['metrics']['model_calls'] == run['metrics']['model_calls'])
        check(label + ': uniform call and CNY caps', len(calls) <= 24 and trial['metrics']['estimated_cny'] + trial['metrics']['reserved_unknown_cny'] <= .50000001)
        score = score_trial(fixture, run)
        check(label + ': raw answers and factual scores independently recompute', score['raw_score'] == trial['raw_score'] and score['guarded_score'] == trial['guarded_score'])
        check(label + ': missing answers retain predefined denominator', trial['metrics']['answer_accuracy']['denominator'] == len(fixture['questions']))
        readouts = [e for e in run['events'] if e['kind'] == 'comparison_final_readout']
        check(label + ': stage scoring and selected raw answers reproduce', score['stage_scores'] == trial['stage_scores'] and score['guarded_stage_scores'] == trial['guarded_stage_scores'] and score['stage_observations'] == trial['stage_observations'])
        check(label + ': stage denominators retain missing batches', trial['metrics']['stage_question_accuracy']['denominator'] == len(fixture['questions']) * len(fixture['stages']))
        check(label + ': unmodified full original case preserved', run.get('windows_case') == fixture['case'])
        available = set(fixture['stages'][0]['evidence_ids'])
        for event in run['events']:
            data = event.get('data', {})
            if event['kind'] == 'evidence_batch_arrived':
                available = set(data['available_evidence_ids'])
                stage_index = data['stage_index']
                wanted = set().union(*(set(s['evidence_ids']) for s in fixture['stages'][:stage_index+1]))
                check(label + ': batch authority equals common frozen schedule ' + str(stage_index), available == wanted)
            if event['kind'] == 'model_call':
                check(label + ': actual request has no future evidence ' + str(event['seq']), set(data['evidence_ids']) <= available)
            if event['kind'] in ('comparison_raw_response', 'comparison_raw_failure'):
                check(label + ': raw answer scope has no future IDs ' + str(event['seq']), set(data.get('request_evidence_ids', [])) <= available)
        check(label + ': at most one final measured answer', len(readouts) <= 1)
        for e in readouts:
            check(label + ': final answer disclosure is a source subset', set(e['data']['disclosed_evidence_ids']) <= {x['id'] for x in fixture['case']['evidence']})
        outcomes[trial['status']] += 1
        call_count += len(calls)
    check('display aggregates independently reproduce from every trial', summarize_arms(job['trials']) == job['arms'])
    known = sum(t['metrics']['estimated_cny'] for t in job['trials'])
    unknown = sum(t['metrics']['reserved_unknown_cny'] for t in job['trials'])
    check('known experiment cost reconciles with shared ledger', abs(after['estimated_cny'] - before['estimated_cny'] - known) < 1e-6)
    check('unknown usages preserved in shared ledger', abs(after['reserved_unknown_cny'] - before['reserved_unknown_cny'] - unknown) < 1e-6)
    check('all historical and new costs remain under original20CNY', after['limit_cny'] == before['limit_cny'] == 20 and after['estimated_cny'] + after['reserved_unknown_cny'] <= 20)
    # Public telemetry/gold only. This is a reproducibility artifact, never a
    # copy of operator configuration or the private budget ledger.
    (output / 'frozen-cases.json').write_text(json.dumps(fixtures, ensure_ascii=False, indent=2))
    result = {'passed': True, 'checks': checks, 'experiment_id': ident,
              'trial_outcomes': dict(outcomes), 'real_model_calls': call_count,
              'new_estimated_cny': round(known, 8), 'new_unknown_reserved_cny': round(unknown, 8),
              'budget_after': after, 'arms': job['arms'],
              'scope': 'Same-model three-batch public-log relationship experiment with known historical-opinion regression. Valid measurement does not establish superiority, attack detection accuracy, or physical Windows deployment acceptance.'}
    (output / 'acceptance.json').write_text(json.dumps(result, ensure_ascii=False, indent=2))
    print(json.dumps({'passed': True, 'checks': len(checks), 'model_calls': call_count,
                      'outcomes': dict(outcomes), 'new_estimated_cny': round(known, 8),
                      'new_unknown_reserved_cny': round(unknown, 8)}, ensure_ascii=False))


if __name__ == '__main__':
    main()
