"""Bounded traffic planning correction: mocked requests only, no live API."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from agentguard.model import ModelError
from agentguard.multi_agent import RunCancelled, RunDeadline
from agentguard.runtime_budget import RunBudget
from agentguard.security import digest, verify_bundle
from agentguard.server import Application, private_write
from agentguard.traffic import TrafficManager
from agentguard.traffic_agents import TrafficMultiAgentRunner, ORCHESTRATION
from tests.test_model_reliability import Clock
from tests.test_model_resilience import ChunkResponse, response_packet
from tests.test_traffic_agents import raw_material, SETTINGS


class TrafficPlanRepairTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        manager = TrafficManager(SimpleNamespace(data_dir=Path(self.temp.name)), private_write)
        self.analysis = manager.ingest(raw_material(), 'zeek_jsonl', 'traffic.jsonl')

    def runner(self, settings=None, **request):
        return TrafficMultiAgentRunner('fa' * 8, {'mode': 'api', 'orchestration': ORCHESTRATION, **request},
                                       self.analysis, settings or SETTINGS)

    def response(self, settings, role, evidence, candidates=None, **kwargs):
        kwargs['on_attempt']()
        context = json.loads(kwargs['messages'][0]['content'])
        if kwargs.get('response_kind') == 'plan':
            answer = {'reason': '分别核查完整角色证据', 'tasks': [
                {'id': r, 'role': r, 'goal': '核查' + r, 'evidence_ids': ids, 'depends_on': []}
                for r, ids in context['required_role_scopes'].items()]}
        elif kwargs.get('response_kind') == 'review':
            answer = {'reason': '逐项复核', 'decisions': [
                {'candidate_id': c['id'], 'verdict': 'accept', 'reason': '原始证据直接支持'}
                for c in candidates], 'rechecks': []}
        else:
            answer = {'findings': [{'claim_id': c['claim_id'], 'evidence_ids': c['evidence_ids']}
                                  for c in context['claim_catalog']], 'tool_requests': []}
        return answer, {'input_tokens': 20, 'output_tokens': 10, 'input_reported': True,
                        'output_reported': True, 'usage_reported': True}

    @staticmethod
    def omit_correlator(answer):
        answer['tasks'] = [t for t in answer['tasks'] if t['role'] != 'correlator']
        return answer

    def test_missing_role_gets_original_json_and_explicit_role_feedback_once(self):
        planner = []
        def model(settings, role, evidence, candidates=None, **kwargs):
            answer, usage = self.response(settings, role, evidence, candidates, **kwargs)
            if role == 'planner':
                planner.append(deepcopy(kwargs['messages']))
                if len(planner) == 1:
                    self.omit_correlator(answer)
            return answer, usage
        runner = self.runner()
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            run = runner.execute()
        self.assertEqual(len(planner), 2)
        original = json.loads(planner[1][1]['content'])
        feedback = json.loads(planner[1][2]['content'])
        self.assertNotIn('correlator', [t['role'] for t in original['tasks']])
        self.assertEqual(feedback['required_role_scopes'], runner.context['scopes'])
        self.assertEqual(feedback['missing_role_evidence_ids']['correlator'], sorted(runner.context['scopes']['correlator']))
        self.assertIn('覆盖', feedback['validation_error'])
        repair = run['collaboration']['plan_repairs'][0]
        self.assertEqual(repair['original_plan'], original)
        self.assertEqual(repair['original_plan_digest'], digest(original))
        self.assertEqual(repair['status'], 'accepted')
        self.assertEqual(repair['repaired_plan_digest'], digest(repair['repaired_plan']))
        self.assertEqual(run['status'], 'completed')
        self.assertEqual(run['collaboration']['plan']['source'], 'model')
        self.assertEqual(run['metrics']['model_calls'], 6)
        self.assertEqual(run['execution_limits']['max_plan_repairs'], 1)
        self.assertTrue(verify_bundle(run)['valid'], run['audit'])

    def test_still_invalid_correction_kept_and_local_plan_honestly_degrades(self):
        def model(settings, role, evidence, candidates=None, **kwargs):
            answer, usage = self.response(settings, role, evidence, candidates, **kwargs)
            if role == 'planner':
                self.omit_correlator(answer)
            return answer, usage
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            run = self.runner().execute()
        self.assertEqual(run['status'], 'degraded')
        self.assertEqual(run['collaboration']['plan']['source'], 'fallback')
        repair = run['collaboration']['plan_repairs'][0]
        self.assertEqual(repair['status'], 'rejected')
        self.assertEqual(repair['original_plan'], repair['repaired_plan'])
        self.assertEqual(sum(e['kind'] == 'model_call' and e['actor'] == 'planner' for e in run['events']), 2)
        self.assertTrue(verify_bundle(run)['valid'])

    def test_oversized_original_plan_is_not_truncated_into_a_repair(self):
        planner = []
        def model(settings, role, evidence, candidates=None, **kwargs):
            answer, usage = self.response(settings, role, evidence, candidates, **kwargs)
            if role == 'planner':
                planner.append(1)
                answer['reason'] = 'x' * (24 * 1024)
            return answer, usage
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            run = self.runner().execute()
        self.assertEqual(len(planner), 1)
        repair = run['collaboration']['plan_repairs'][0]
        self.assertIsNone(repair['original_plan'])
        self.assertIsNone(repair['repaired_plan'])
        self.assertIsNotNone(repair['original_plan_digest'])
        self.assertEqual(repair['status'], 'rejected')
        self.assertEqual(run['status'], 'degraded')
        self.assertTrue(verify_bundle(run)['valid'])

    def test_dependency_cycle_is_not_repaired_by_host(self):
        planner = []
        def model(settings, role, evidence, candidates=None, **kwargs):
            answer, usage = self.response(settings, role, evidence, candidates, **kwargs)
            if role == 'planner':
                planner.append(1)
                if len(planner) == 1:
                    self.omit_correlator(answer)
                else:
                    answer['tasks'][0]['depends_on'] = [answer['tasks'][1]['id']]
                    answer['tasks'][1]['depends_on'] = [answer['tasks'][0]['id']]
            return answer, usage
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            run = self.runner().execute()
        self.assertEqual(run['collaboration']['plan_repairs'][0]['status'], 'rejected')
        self.assertEqual(run['status'], 'degraded')
        self.assertEqual(len(planner), 2)
        self.assertTrue(verify_bundle(run)['valid'])

    def test_correction_after_dispatcher_transport_switch_stays_on_actual_model(self):
        models = []
        settings = {'base_url': 'https://example.invalid/v1', 'model': 'Qwen/Qwen3.5-35B-A3B',
                    'routing_mode': 'dispatcher', 'model_pool': ['Qwen/Qwen3.5-35B-A3B', 'Qwen/Qwen3-8B']}
        def model(settings, role, evidence, candidates=None, **kwargs):
            if role == 'planner':
                models.append(settings['model'])
                if len(models) in (1, 3):
                    kwargs['on_attempt']()
                    raise ModelError('synthetic temporary timeout', code='timeout', retryable=True, retry_after_seconds=.2)
            answer, usage = self.response(settings, role, evidence, candidates, **kwargs)
            if role == 'planner' and len(models) == 2:
                self.omit_correlator(answer)
            return answer, usage
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            run = self.runner(settings).execute()
        self.assertEqual(models, ['Qwen/Qwen3-8B'] + ['Qwen/Qwen3.5-35B-A3B'] * 3)
        self.assertEqual(run['status'], 'completed')
        self.assertEqual(run['metrics']['model_calls'], 8)
        self.assertEqual(run['metrics']['model_retries'], 2)
        correction = [e for e in run['events'] if e['kind'] == 'model_call' and e['data'].get('invocation_id') == 'I0002']
        self.assertEqual(len(correction), 2)
        self.assertTrue(all(e['data']['model_selection']['semantic_repair_of'] for e in correction))
        self.assertTrue(verify_bundle(run)['valid'])

    def test_actual_call_cap_includes_initial_retry_and_semantic_correction(self):
        calls = []
        def model(settings, role, evidence, candidates=None, **kwargs):
            if not calls:
                kwargs['on_attempt'](); calls.append(role)
                raise ModelError('synthetic unavailable', code='http_503', retryable=True, retry_after_seconds=.2)
            answer, usage = self.response(settings, role, evidence, candidates, **kwargs)
            calls.append(role)
            if len(calls) == 2:
                self.omit_correlator(answer)
            return answer, usage
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            run = self.runner(max_calls=3).execute()
        self.assertEqual(calls, ['planner', 'planner', 'critic'])
        self.assertEqual(run['metrics']['model_calls'], 3)
        self.assertEqual(run['collaboration']['plan_repairs'][0]['status'], 'rejected')
        self.assertTrue(any(e['kind'] == 'model_budget_guard' and e['data']['code'] == 'review_call_reserve'
                            for e in run['events']))
        self.assertEqual(run['collaboration']['review']['rounds'][0]['source'], 'model')
        self.assertEqual(run['status'], 'degraded')
        self.assertTrue(verify_bundle(run)['valid'])

    def test_correction_uses_remaining_original_planning_phase(self):
        runner, clock, timeouts = self.runner(), Clock(), []
        runner._prepare_input()
        def model(settings, role, evidence, candidates=None, **kwargs):
            timeouts.append(kwargs['timeout'])
            answer, usage = self.response(settings, role, evidence, candidates, **kwargs)
            if len(timeouts) == 1:
                clock.value += 24
                self.omit_correlator(answer)
            return answer, usage
        with patch('agentguard.multi_agent.time.monotonic', clock.monotonic), \
                patch('agentguard.multi_agent.call_model', side_effect=model):
            runner._model_plan(list(runner._views.values()))
        self.assertEqual(len(timeouts), 2)
        self.assertAlmostEqual(timeouts[0], 25)
        self.assertAlmostEqual(timeouts[1], 21)

    def test_phase_expired_does_not_send_semantic_correction(self):
        runner, clock = self.runner(), Clock()
        runner._prepare_input()
        def model(settings, role, evidence, candidates=None, **kwargs):
            answer, usage = self.response(settings, role, evidence, candidates, **kwargs)
            clock.value += 45
            return self.omit_correlator(answer), usage
        with patch('agentguard.multi_agent.time.monotonic', clock.monotonic), \
                patch('agentguard.multi_agent.call_model', side_effect=model) as call:
            with self.assertRaises(ModelError) as caught:
                runner._model_plan(list(runner._views.values()))
        self.assertEqual(caught.exception.code, 'phase_deadline_exceeded')
        self.assertEqual(call.call_count, 1)
        self.assertEqual(runner.r['metrics']['model_calls'], 1)

    def test_cancel_or_global_deadline_stops_repair_without_extra_request(self):
        for stopped in ('cancel', 'deadline'):
            with self.subTest(stopped=stopped):
                runner, clock = self.runner(), Clock()
                runner._prepare_input()
                def callback(snapshot):
                    if snapshot['events'][-1]['kind'] == 'plan_repair_requested':
                        if stopped == 'cancel':
                            runner.cancel_event.set()
                        else:
                            clock.value = runner.deadline + 1
                runner.callback = callback
                def model(settings, role, evidence, candidates=None, **kwargs):
                    answer, usage = self.response(settings, role, evidence, candidates, **kwargs)
                    return self.omit_correlator(answer), usage
                with patch('agentguard.multi_agent.time.monotonic', clock.monotonic), \
                        patch('agentguard.multi_agent.call_model', side_effect=model) as call:
                    with self.assertRaises(RunCancelled if stopped == 'cancel' else RunDeadline):
                        runner._model_plan(list(runner._views.values()))
                self.assertEqual(call.call_count, 1)
                self.assertEqual(runner.r['collaboration']['plan_repairs'][0]['status'], 'stopped')

    def test_correction_is_separately_metered_and_unknown_initial_usage_remains(self):
        settings = {'base_url': 'https://api.siliconflow.cn/v1', 'model': 'Qwen/Qwen3.5-35B-A3B',
                    'api_key': 'never-sent-test-secret', 'role_models': {'planner': 'Qwen/Qwen3.5-35B-A3B'}}
        runner = self.runner(settings)
        runner._prepare_input()
        app = Application(Path(self.temp.name) / 'meter')
        meter = RunBudget(app.integrations, 'd' * 16, settings, limit=.5, max_calls=12)
        runner.settings['_call_observer'] = meter
        requests = []
        class Opener:
            def open(inner, request, **kwargs):
                body = json.loads(request.data)
                requests.append(body)
                if len(requests) == 1:
                    raise TimeoutError('injected unknown-usage timeout')
                context = json.loads(body['messages'][1]['content'])
                answer = {'reason': '完整角色分工', 'tasks': [
                    {'id': role, 'role': role, 'goal': '核查' + role, 'evidence_ids': ids, 'depends_on': []}
                    for role, ids in context['required_role_scopes'].items()]}
                if len(requests) == 2:
                    self.omit_correlator(answer)
                return ChunkResponse(response_packet(json.dumps(answer), {'prompt_tokens': 50, 'completion_tokens': 20}))
        with patch('agentguard.model.urllib.request.build_opener', return_value=Opener()):
            result = runner._model_plan(list(runner._views.values()))
        self.assertEqual(len(requests), 3)
        self.assertEqual({r['model'] for r in requests}, {settings['model']})
        self.assertEqual(len(result['tasks']), 3)
        cost = meter.close()
        self.assertEqual(cost['model_calls'], 3)
        self.assertGreater(cost['reserved_unknown_cny'], 0)
        self.assertEqual(cost['by_model'][settings['model']]['input_tokens'], 100)
        self.assertGreater(cost['estimated_cny'], 0)
        self.assertFalse(cost['usage_complete'])
        self.assertEqual(app.integrations.ledger['jobs']['d' * 16]['state'], 'unknown_usage')

    def test_empty_catalog_stays_empty_and_initial_evidence_requires_no_reread(self):
        rows = [json.loads(row) for row in raw_material().splitlines()]
        for row in rows:
            row.pop('server_name')
        manager = TrafficManager(SimpleNamespace(data_dir=Path(self.temp.name)), private_write)
        self.analysis = manager.ingest(('\n'.join(json.dumps(row) for row in rows) + '\n').encode(),
                                       'zeek_jsonl', 'no-protocol-metadata.jsonl')
        runner = self.runner()
        observed = []
        def model(settings, role, evidence, candidates=None, **kwargs):
            if kwargs.get('response_kind') == 'findings':
                context = json.loads(kwargs['messages'][0]['content'])
                observed.append((context, kwargs['system']))
            return self.response(settings, role, evidence, candidates, **kwargs)
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            run = runner.execute()
        empty = [context for context, prompt in observed if not context['claim_catalog']]
        self.assertTrue(empty)
        self.assertTrue(all('claim_catalog 为空时必须返回 findings=[]' in prompt and '初始只读工具的完整返回' in prompt for _, prompt in observed))
        for context in empty:
            task = next(t for t in run['collaboration']['tasks'] if t['id'] == context['task']['id'])
            self.assertEqual(task['candidate_ids'], [])
            self.assertEqual(task['model_calls'], 1)
        self.assertEqual(run['metrics']['model_calls'], 5)
        self.assertTrue(verify_bundle(run)['valid'])
