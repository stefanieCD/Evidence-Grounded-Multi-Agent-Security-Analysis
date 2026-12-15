"""Evidence binding, task recovery and fee ceilings; no paid model requests."""
import copy
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.request
import urllib.error

from agentguard import hayabusa_adapter as h
from agentguard.batch import AnalysisRunner
from agentguard.integrations import IntegrationManager, verify_job
from agentguard.server import private_write, create_server, verify_artifact
from agentguard.sources import SourceError


def batch():
    events = [{'EventID': 1102, 'Channel': 'Security', 'Provider_Name': 'Microsoft-Windows-Eventlog',
               'Computer': host, 'TimeCreated': '2026-10-21T01:00:00Z', 'EventRecordID': 10,
               'EventData': {'SubjectUserName': 'user'}} for host in ('win-a', 'win-b')]
    return AnalysisRunner('1234567890abcdef', {'format': 'windows_event', 'text': '\n'.join(json.dumps(e) for e in events)}).execute()


class MappingTests(unittest.TestCase):
    def test_projection_keeps_duplicate_native_ids_separate(self):
        source = batch()
        rows, mapping = h.project(source)
        self.assertEqual([r['RecordNumber'] for r in rows], [1, 2])
        self.assertEqual([m['original_record_id'] for m in mapping], [10, 10])
        detections = h.map_rows([{'RecordID': i, 'EventID': 1102, 'Channel': 'Security',
                                 'Provider': 'Microsoft-Windows-Eventlog', 'Computer': host, 'Timestamp': '2026-10-21T01:00:00Z'}
                                for i, host in ((1, 'win-a'), (2, 'win-b'), (1, 'win-b'))], mapping)
        self.assertEqual([d['evidence_ids'] for d in detections], [['L000001'], ['L000002'], []])
        self.assertEqual(detections[-1]['mapping_status'], 'unmapped')

    def test_tampered_or_unfinished_source_rejected(self):
        for field, value in (('status', 'running'), ('input_text', 'forged')):
            source = batch()
            source[field] = value
            with self.assertRaises(ValueError):
                h.project(source)

    def test_unmapped_output_not_in_comparison(self):
        source = batch()
        rid = source['detections'][0]['rule_id']
        diff = h.comparison(source, [{'rule_id': rid, 'evidence_ids': ['L000001']}, {'rule_id': 'other', 'evidence_ids': []}])
        self.assertEqual(len(diff['shared_rule_event_pairs']), 1)
        self.assertEqual(len(diff['only_agentguard']), 1)
        self.assertEqual(diff['only_hayabusa'], [])


class ManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name)
        self.settings = {'base_url': 'https://api.siliconflow.cn/v1', 'model': 'Qwen/Qwen3.5-35B-A3B', 'api_key': 'fake-test-secret'}
        self.manager = self.new()
        self.available = patch('agentguard.agentdojo_adapter.status', return_value={'available': True, 'error': None})
        self.available.start()

    def new(self):
        return IntegrationManager(self.path, private_write, lambda identifier: batch(), lambda: self.settings)

    def tearDown(self):
        self.manager.close()
        self.available.stop()
        self.temp.cleanup()

    def wait(self, identifier):
        for _ in range(300):
            job = self.manager.get(identifier)
            if job.get('finished_at'):
                return job
            time.sleep(.01)
        self.fail('job did not finish')

    def start(self, **extra):
        return self.manager.create({'kind': 'agentdojo', 'mode': 'api', 'budget_cny': 1, **extra})

    def test_request_and_result_bound_export_tamper_rejected(self):
        result = {'status': 'completed', 'rows': [], 'usage': {'model_calls': 1, 'estimated_cny': .02, 'reserved_unknown_cny': 0, 'usage_complete': True}}
        with patch('agentguard.agentdojo_adapter.run', return_value=result):
            job = self.wait(self.start()['id'])
        self.assertTrue(verify_artifact(job)['valid'])
        self.assertEqual(job['request']['model'], self.settings['model'])
        self.assertEqual(job['request']['base_url'], self.settings['base_url'])
        self.assertNotIn('api_key', job['request'])
        self.assertAlmostEqual(self.manager.budget()['estimated_cny'], .1962108 + .02)
        for mutate in (lambda j: j['request'].update(budget_cny=3), lambda j: j['result']['rows'].append({'utility': True}), lambda j: j['events'].pop(0)):
            changed = copy.deepcopy(job)
            mutate(changed)
            self.assertFalse(verify_job(changed)['valid'])
        restored = self.new().get(job['id'])
        self.assertEqual(restored, job)
        self.assertNotIn(self.settings['api_key'], (self.path/'integration-jobs'/(job['id']+'.json')).read_text())

    def test_failure_and_restart_retain_full_unknown_reservation(self):
        with patch('agentguard.agentdojo_adapter.run', side_effect=RuntimeError('simulated worker failure')):
            job = self.wait(self.start()['id'])
        self.assertEqual(job['status'], 'failed')
        self.assertAlmostEqual(self.new().budget()['reserved_unknown_cny'], 1.8212608 + 1)
        self.assertTrue(job['audit']['valid'])  # sealed failure is not a success

    def test_missing_ledger_with_paid_history_fails_closed(self):
        with patch('agentguard.agentdojo_adapter.run', side_effect=RuntimeError('failure')):
            self.wait(self.start()['id'])
        self.manager.budget_path.unlink()
        restored = self.new()
        self.assertFalse(restored.budget()['available'])
        with self.assertRaises(SourceError):
            restored.create({'kind': 'agentdojo', 'mode': 'api'})

    def test_corrupt_ledger_not_reset(self):
        for value in ('{broken', '[]', 'null', 'false', '42'):
            self.manager.budget_path.write_text(value)
            restored = self.new()
            self.assertFalse(restored.budget()['available'])

    def test_bad_history_does_not_break_list_or_hide_recovery(self):
        path = self.path/'integration-jobs'/'1234567890abcdef.json'
        private_write(path, {'id': path.stem, 'status': 'completed'})
        restored = self.new()
        self.assertEqual(restored.list(), {'jobs': []})
        self.assertTrue(restored.recovery_notices)
        self.assertTrue(path.exists())

    def test_large_final_result_does_not_leave_running_orphan(self):
        with patch('agentguard.integrations.MAX_JOB_BYTES', 16000), patch('agentguard.agentdojo_adapter.run', return_value={'status': 'completed', 'trace': 'x'*20000}):
            job = self.wait(self.start(mode='offline', budget_cny=0)['id'])
        self.assertEqual(job['status'], 'failed')
        self.assertIsNone(job['result'])
        self.assertTrue(job['audit']['valid'], job['audit'])
        self.assertFalse(self.manager.active)

    def test_final_disk_failure_is_visible_and_not_claimed_sealed(self):
        real = self.manager.writer
        def writer(path, value):
            if isinstance(value, dict) and value.get('finished_at'):
                raise OSError('full disk')
            real(path, value)
        self.manager.writer = writer
        with patch('agentguard.agentdojo_adapter.run', return_value={'status': 'completed'}):
            job = self.wait(self.start(mode='offline', budget_cny=0)['id'])
        self.assertEqual(job['status'], 'failed')
        self.assertTrue(job['persistence_error'])
        self.assertFalse(job['audit']['valid'])

    def test_low_balance_rejects_before_worker(self):
        self.manager.ledger['jobs']['old'] = {'estimated_cny': 17, 'reserved_unknown_cny': 0}
        with patch('agentguard.agentdojo_adapter.run') as run:
            with self.assertRaises(SourceError):
                self.start()
            run.assert_not_called()

    def test_concurrency_cancel_and_checkpoint_recovery(self):
        entered = threading.Event()
        def runner(config, settings, cancelled, callback):
            entered.set()
            while not cancelled():
                time.sleep(.01)
            return {'status': 'cancelled', 'usage': {}, 'note': 'cancelled'}
        with patch('agentguard.agentdojo_adapter.run', side_effect=runner):
            first = self.start()
            self.assertTrue(entered.wait(2))
            with self.assertRaises(SourceError):
                self.start()
            loaded = self.new().get(first['id'])
            self.assertEqual(loaded['status'], 'interrupted')
            self.assertFalse(loaded['audit']['valid'])
            self.manager.cancel(first['id'])
            finished = self.wait(first['id'])
        self.assertEqual(finished['status'], 'cancelled')
        self.assertAlmostEqual(self.manager.budget()['reserved_unknown_cny'], 2.8212608)

    def test_forbidden_paths_and_invalid_values(self):
        for extra in ({'binary': '/tmp/attacker'}, {'budget_cny': True}, {'budget_cny': 6}, {'max_calls': 81}, {'task_ids': ['unknown']}):
            with self.assertRaises((ValueError, SourceError)):
                self.start(**extra)


class HTTPTests(unittest.TestCase):
    def test_csrf_job_export_verifier_and_unknown_routes(self):
        with tempfile.TemporaryDirectory() as directory:
            server = create_server(directory, 0)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = 'http://127.0.0.1:' + str(server.server_port)
            def request(path, body=None, token=True):
                headers = {'Content-Type': 'application/json'}
                if token:
                    headers['X-CSRF-Token'] = server.app.token
                return urllib.request.urlopen(urllib.request.Request(base+path, data=json.dumps(body).encode() if body is not None else None, headers=headers))
            try:
                with self.assertRaises(urllib.error.HTTPError) as failed:
                    request('/api/integration-jobs', {'kind': 'agentdojo'}, token=False)
                self.assertEqual(failed.exception.code, 403)
                with patch('agentguard.agentdojo_adapter.status', return_value={'available': True}), patch('agentguard.agentdojo_adapter.run', return_value={'status': 'completed', 'usage': {}, 'rows': []}):
                    job = json.load(request('/api/integration-jobs', {'kind': 'agentdojo', 'mode': 'offline', 'budget_cny': 0}))
                    for _ in range(100):
                        result = json.load(request('/api/integration-jobs/'+job['id']))
                        if result['finished_at']:
                            break
                        time.sleep(.01)
                exported = json.load(request('/api/integration-jobs/'+job['id']+'/export'))
                self.assertEqual(exported, result)
                self.assertTrue(json.load(request('/api/verify', {'bundle': exported}))['valid'])
                with self.assertRaises(urllib.error.HTTPError) as missing:
                    request('/api/integration-jobs/../../settings.json')
                self.assertEqual(missing.exception.code, 404)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(3)


if __name__ == '__main__':
    unittest.main()
