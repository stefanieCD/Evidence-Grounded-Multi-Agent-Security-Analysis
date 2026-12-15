"""Replay frozen public lab captures through actual loopback HTTP ingestion.

Uses an isolated data directory, no paid model calls and no attack execution.
This checks transport/persistence on the current OS, not Windows native channels.
"""
import hashlib
import json
import platform
import sys
import tempfile
import threading
import time
import urllib.request
import urllib.error
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agentguard.server import create_server
from agentguard.windows_events import xml_events
from evaluation.v05.validate_windows import load_inputs


def main():
    manifest, expected = load_inputs()
    checks, cases = [], []
    def check(name, condition):
        if not condition:
            raise AssertionError(name)
        checks.append(name)
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix='agentguard-v05-replay-') as directory:
        server = worker = None
        base = csrf = None
        def start():
            nonlocal server, worker, base, csrf
            server = create_server(Path(directory) / 'data', 0)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            base = 'http://127.0.0.1:' + str(server.server_port)
            csrf = request('/api/bootstrap')['csrf_token']
        def stop():
            server.shutdown()
            server.server_close()
            worker.join(timeout=5)
        def request(path, payload=None, bearer=None):
            headers = {}
            if payload is not None:
                headers.update({'Content-Type': 'application/json', 'X-CSRF-Token': csrf or ''})
            if bearer:
                headers.pop('X-CSRF-Token', None)
                headers['Authorization'] = 'Bearer ' + bearer
            req = urllib.request.Request(base + path, None if payload is None else json.dumps(payload).encode(), headers)
            with urllib.request.urlopen(req, timeout=30) as response:
                return json.loads(response.read())
        try:
            start()
            for case in expected['cases']:
                raw = (ROOT / 'evaluation/v05' / case['file']).read_text()
                normalized, _ = xml_events(raw)
                events = [json.loads(line) for line in normalized.splitlines()]
                configured = request('/api/sources', {'name': '公开受控实验 ' + case['id'], 'kind': 'http', 'format': 'windows_event'})
                identifier, token = configured['source']['id'], configured['ingest_token']
                ingest = '/api/sources/' + identifier + '/ingest'
                request('/api/sources/' + identifier + '/pause', {})
                try:
                    request(ingest, {'batch_id': 'paused', 'events': events[:1]}, token)
                    raise AssertionError('paused batch was accepted')
                except urllib.error.HTTPError as exc:
                    check(case['id'] + ':paused_unacknowledged', exc.code == 409)
                request('/api/sources/' + identifier + '/resume', {})
                observed, exported, last = [], [], None
                for offset in range(0, len(events), 50):
                    payload = {'batch_id': case['id'] + '-' + str(offset), 'events': events[offset:offset + 50]}
                    ack = request(ingest, payload, token)
                    check(case['id'] + ':ack_' + str(offset), ack['accepted'] and not ack['duplicate'] and ack['received'] == len(payload['events']))
                    bundle = request('/api/analyses/' + ack['analysis_id'] + '/export')
                    origins = {o['line']: o for o in bundle['provenance']['collection']['origins']}
                    new_records = [r for r in bundle['records'] if origins[r['line']].get('publisher_batch_id') == payload['batch_id']]
                    observed.extend(str(r['fields']['EventRecordID']) for r in new_records)
                    check(case['id'] + ':new_record_mapping_' + str(offset),
                          [json.loads(r['raw']) for r in new_records] == payload['events'] and bundle['audit']['valid'])
                    exported.append(ack['analysis_id'])
                    # Lost ACK simulation: retry the exact request after acceptance.
                    again = request(ingest, payload, token)
                    check(case['id'] + ':duplicate_' + str(offset), again['accepted'] and again['duplicate'] and again['analysis_id'] == ack['analysis_id'])
                    if offset == 0:
                        stop()
                        start()
                        restored = request(ingest, payload, token)
                        check(case['id'] + ':restart_receipt_persisted', restored['duplicate'] and restored['analysis_id'] == ack['analysis_id'])
                    last = bundle
                detail = request('/api/sources/' + identifier)
                stats = detail['stats']
                check(case['id'] + ':total_parsed_without_duplicates', stats['parsed_records'] == len(events) and stats['received_lines'] == len(events) and stats['unsupported_records'] == 0)
                check(case['id'] + ':every_original_record_id', observed == [str(e['EventRecordID']) for e in events])
                counts = dict(Counter(a['rule_id'] for a in detail['alerts'] if a['source'] == 'sigma'))
                for rule_id, count in (case['expected_named_rule_counts'] or {}).items():
                    check(case['id'] + ':frozen_rule_count:' + rule_id, counts.get(rule_id, 0) == count)
                persisted = (Path(directory) / 'data/sources' / (identifier + '.json')).read_text()
                check(case['id'] + ':secret_not_persisted', token not in persisted and 'token_hash' in persisted)
                check(case['id'] + ':all_batch_exports_still_available', all(request('/api/analyses/' + key + '/export')['audit']['valid'] for key in exported))
                request('/api/sources/' + identifier + '/pause', {})
                cases.append({'case_id': case['id'], 'source_sha256': case['sha256'], 'events': len(events),
                              'parsed_records': stats['parsed_records'], 'unsupported_records': stats['unsupported_records'],
                              'analysis_batches': len(exported), 'duplicate_batches': stats['duplicate_batches'],
                              'sigma_alert_counts_observed': counts, 'source_buffer': detail['buffer'],
                              'latest_window_processes': len(last['entities']['processes']),
                              'latest_window_process_access_edges': sum(e['kind'] == 'process_access' for e in last['entities']['edges'])})
        finally:
            if server:
                stop()
    report = {'version': '0.5.0', 'python': platform.python_version(), 'os': platform.platform(),
              'checks_passed': len(checks), 'checks': checks, 'cases': cases,
              'total_original_events': sum(c['events'] for c in cases), 'model_api_calls': 0,
              'elapsed_seconds': round(time.monotonic() - started, 3),
              'dataset_commit': manifest['commit'],
              'scope': 'Frozen public controlled-lab captures over real local HTTP on macOS. Parsing, receipts, restart, preserved evidence, selected rule predicates. Not Windows host collection, not production accuracy.'}
    output = ROOT / 'output/v0.5'
    output.mkdir(parents=True, exist_ok=True)
    (output / 'real-ingestion-tests.json').write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({k: v for k, v in report.items() if k != 'checks'}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
