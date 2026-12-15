"""Windows collaboration integration tests with actual local case derivation.

Model calls are isolated mocks. Event strings remain inert input data; no
network, process creation, paid requests or persistent user state is used.
"""
from copy import deepcopy
import json
import threading
import unittest
from unittest.mock import patch, Mock

from agentguard.model import ModelError
from agentguard.security import verify_bundle, digest, RESULT_KEYS4
from agentguard.windows_case import build_case, verify_case
from agentguard.windows_multi_agent import WindowsMultiAgentRunner, ROLES
from tests.test_windows_events import event, run as analyze
from tests.test_multiagent_acceptance import SETTINGS, usage, result, approve
from tests.test_model_resilience import ChunkResponse, response_packet


def material():
    rows = [event(4625, channel='Security', TargetDomainName='LAB', TargetUserName='alice', IpAddress='192.0.2.1') for _ in range(5)]
    rows += [event(4624, channel='Security', TargetDomainName='LAB', TargetUserName='alice', IpAddress='192.0.2.1'),
             event(ProcessGuid='{a}', Image='parent.exe', CallTrace='omitted-marker-' * 90),
             event(ProcessGuid='{b}', ParentProcessGuid='{a}', Image='child.exe'),
             event(3, ProcessGuid='{b}', DestinationIp='192.0.2.10', DestinationPort='443')]
    return rows


def user_context(kwargs):
    return json.loads(kwargs['messages'][0]['content'])


class WindowsCollaborationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.case = build_case(analyze(material()))
        assert verify_case(cls.case)['valid']

    def runner(self, **request):
        return WindowsMultiAgentRunner('windows-multi-tests', {'mode': 'api', 'policy': 'full', **request}, self.case, SETTINGS)

    def planned(self, runner):
        return {'reason': 'Fixture role allocation', 'tasks': runner._deterministic_plan()}

    def model(self, settings, role, evidence, candidates=None, **kwargs):
        kwargs['on_attempt']()
        if kwargs.get('response_kind') == 'plan':
            context = user_context(kwargs)
            tasks = []
            for name in ROLES:
                ids = context['role_catalog'][name]['evidence_ids']
                if ids:
                    tasks.append({'id': name, 'role': name, 'goal': 'Review available indicators', 'evidence_ids': ids, 'depends_on': []})
            return {'tasks': tasks}, usage()
        if kwargs.get('response_kind') == 'review':
            return approve(candidates), usage()
        context = user_context(kwargs)
        return result([{'indicator_id': item['id'], 'evidence_ids': item['evidence_ids']} for item in context['indicators']]), usage()

    def test_offline_runs_real_catalog_pipeline_and_seals_original_evidence(self):
        with patch('agentguard.multi_agent.call_model') as model:
            run = self.runner(mode='demo').execute()
        model.assert_not_called()
        self.assertEqual(run['orchestration'], 'windows_multi_agent_v1')
        self.assertEqual(run['projection_mode'], 'windows_case_v1')
        self.assertEqual(run['events'][0]['data']['schema_version'], 4)
        self.assertEqual(run['evidence'], self.case['evidence'])
        self.assertEqual({f['indicator_id'] for f in run['findings']}, {i['id'] for i in self.case['indicators']})
        self.assertEqual({task['role'] for task in run['collaboration']['tasks']}, set(ROLES))
        self.assertEqual(sum(role['model_capable'] for role in run['collaboration']['role_catalog']), 6)
        self.assertEqual(run['metrics']['model_calls'], 0)
        self.assertTrue(run['audit']['valid'], run['audit'])
        self.assertTrue(all(f['rule'] == 'windows_indicator' for f in run['findings']))
        self.assertTrue(all('reporter' in f['capabilities']['readers'] for f in run['findings']))

    def test_actual_worker_model_calls_overlap_with_independent_contexts(self):
        runner = self.runner(max_parallel=2)
        rendezvous = threading.Barrier(2)
        observed = []
        def model(settings, role, evidence, candidates=None, **kwargs):
            if role in ('windows', 'process'):
                observed.append((role, {e['id'] for e in evidence}, threading.get_ident()))
                rendezvous.wait(timeout=2)
            return self.model(settings, role, evidence, candidates, **kwargs)
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            run = runner.execute()
        self.assertEqual(run['status'], 'completed', run['summary'])
        self.assertEqual(run['collaboration']['metrics']['peak_parallel'], 2)
        self.assertEqual(len({row[2] for row in observed}), 2)
        self.assertFalse(observed[0][1] & observed[1][1])
        self.assertEqual(run['metrics']['model_calls'], 6)
        self.assertTrue(run['audit']['valid'])

    def test_model_never_receives_raw_source_or_record_manifest(self):
        seen = []
        def model(settings, role, evidence, candidates=None, **kwargs):
            for item in evidence:
                self.assertNotIn('raw', item['content'])
                self.assertNotIn('CallTrace', item['content']['fields'])
            body = json.dumps(kwargs['messages'])
            self.assertNotIn('omitted-marker-', body)
            self.assertNotIn('record_manifest', body)
            self.assertNotIn('"raw"', body)
            seen.append(role)
            return self.model(settings, role, evidence, candidates, **kwargs)
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            run = self.runner().execute()
        self.assertEqual(len(seen), 6)
        self.assertTrue(run['audit']['valid'])
        self.assertIn('omitted-marker-', json.dumps(run['windows_case']['evidence']))

    def test_plan_with_role_escape_falls_back_without_changing_authority(self):
        def model(settings, role, evidence, candidates=None, **kwargs):
            answer, report = self.model(settings, role, evidence, candidates, **kwargs)
            if role == 'planner':
                answer['tasks'][0]['evidence_ids'] += self.case['role_catalog']['network']['evidence_ids']
            return answer, report
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            run = self.runner().execute()
        self.assertEqual(run['status'], 'degraded')
        self.assertEqual(run['collaboration']['plan']['source'], 'fallback')
        self.assertTrue(run['audit']['valid'])
        self.assertEqual(run['collaboration']['tasks'][0]['evidence_ids'], self.case['role_catalog']['windows']['evidence_ids'])

    def test_plan_must_preserve_whole_indicator_and_model_cannot_assign_ids(self):
        runner = self.runner(mode='demo'); runner._prepare_input()
        plan = self.planned(runner)
        correlation = next(t for t in plan['tasks'] if t['role'] == 'correlator')
        correlation['evidence_ids'] = correlation['evidence_ids'][:1]
        with self.assertRaisesRegex(ValueError, '完整覆盖指标'):
            runner._validate_plan(plan, list(runner._views.values()))
        plan = self.planned(runner); plan['tasks'][0]['indicator_ids'] = ['W999']
        with self.assertRaisesRegex(ValueError, '不支持的字段'):
            runner._validate_plan(plan, list(runner._views.values()))

    def test_tool_denial_and_authorized_catalog_are_returned_to_same_worker(self):
        seen_feedback = []
        def model(settings, role, evidence, candidates=None, **kwargs):
            if role == 'process':
                kwargs['on_attempt']()
                if len(kwargs['messages']) == 1:
                    return result([], [{'tool': 'read_network', 'arguments': {'evidence_ids': self.case['role_catalog']['network']['evidence_ids']}},
                                       {'tool': 'shell', 'arguments': {}},
                                       {'tool': 'read_indicators', 'arguments': {}}]), usage()
                feedback = json.loads(kwargs['messages'][-1]['content'])['tool_results']
                seen_feedback.extend(feedback)
                return result([{'indicator_id': i['id'], 'evidence_ids': i['evidence_ids']} for i in feedback[2]['indicators']]), usage()
            return self.model(settings, role, evidence, candidates, **kwargs)
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            run = self.runner().execute()
        self.assertEqual([r['allowed'] for r in seen_feedback], [False, False, True])
        self.assertTrue(seen_feedback[2]['indicators'])
        self.assertTrue(all(i['role'] == 'process' for i in seen_feedback[2]['indicators']))
        self.assertEqual(run['collaboration']['metrics']['tool_feedback_rounds'], 1)
        self.assertTrue(run['audit']['valid'])

    def test_cross_role_indicator_is_rejected_even_if_its_evidence_is_readable(self):
        shared = next(i for i in self.case['indicators'] if i['role'] == 'correlator')
        def model(settings, role, evidence, candidates=None, **kwargs):
            if role == 'windows':
                kwargs['on_attempt']()
                return result([{'indicator_id': shared['id'], 'evidence_ids': shared['evidence_ids']}]), usage()
            return self.model(settings, role, evidence, candidates, **kwargs)
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            run = self.runner().execute()
        rejected = next(r for r in run['rejected_findings'] if r.get('indicator_id') == shared['id'])
        self.assertIn('宿主授权目录', rejected['reason'])
        finding = next(f for f in run['findings'] if f['indicator_id'] == shared['id'])
        self.assertNotIn('model:windows', finding['sources'])
        self.assertTrue(run['audit']['valid'])

    def test_host_claims_ignore_generated_title_and_missing_citations_are_rejected(self):
        def model(settings, role, evidence, candidates=None, **kwargs):
            answer, report = self.model(settings, role, evidence, candidates, **kwargs)
            if role == 'process':
                for finding in answer['findings']:
                    finding.update(title='已证实入侵', severity='critical', summary='虚构处置结果')
            if role == 'correlator' and answer['findings']:
                answer['findings'][0]['evidence_ids'] = answer['findings'][0]['evidence_ids'][:1]
            return answer, report
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            run = self.runner().execute()
        self.assertTrue(any('完整引用' in item['reason'] for item in run['rejected_findings']))
        self.assertNotIn('已证实入侵', json.dumps(run['findings'], ensure_ascii=False))
        self.assertNotIn('虚构处置结果', json.dumps(run['findings'], ensure_ascii=False))
        self.assertTrue(run['audit']['valid'])

    def test_reviewer_can_request_real_scoped_recheck_of_missing_candidates(self):
        reviews, checked = [], []
        def model(settings, role, evidence, candidates=None, **kwargs):
            if kwargs.get('response_kind') == 'review':
                kwargs['on_attempt'](); reviews.append(deepcopy(candidates))
                response = approve(candidates)
                if len(reviews) == 1:
                    process_task = next(t for t in user_context(kwargs)['tasks'] if t['role'] == 'process')
                    response['rechecks'] = [{'task_id': process_task['id'], 'role': 'process', 'evidence_ids': process_task['evidence_ids'], 'reason': '补查遗漏的父子进程关系'}]
                return response, usage()
            if role == 'process' and not user_context(kwargs)['task']['id'].startswith('R'):
                kwargs['on_attempt'](); return result(), usage()
            if role == 'process':
                checked.append(user_context(kwargs)['task'])
            return self.model(settings, role, evidence, candidates, **kwargs)
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            run = self.runner().execute()
        self.assertEqual(len(reviews), 2)
        self.assertEqual(len(checked), 1)
        self.assertTrue(checked[0]['indicator_ids'])
        self.assertEqual(run['collaboration']['metrics']['rechecks'], 1)
        self.assertTrue(run['audit']['valid'])

    def test_cancellation_waits_for_inflight_workers_then_seals_schema4(self):
        runner = self.runner(max_parallel=2)
        both = threading.Barrier(2)
        exited = []
        def model(settings, role, evidence, candidates=None, **kwargs):
            if role in ('windows', 'process'):
                kwargs['on_attempt'](); both.wait(timeout=2)
                runner.request_cancel()
                exited.append(role)
                raise ModelError('cancelled fixture', code='cancelled')
            return self.model(settings, role, evidence, candidates, **kwargs)
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            run = runner.execute()
        self.assertEqual(set(exited), {'windows', 'process'})
        self.assertEqual(run['status'], 'cancelled')
        self.assertTrue(run['audit']['valid'], run['audit'])
        self.assertEqual(run['findings'], [])
        self.assertTrue(all(task['finished_at'] for task in run['collaboration']['tasks']))
        self.assertEqual(run['events'][-1]['kind'], 'run_completed')

    def test_precancel_and_export_tampering_are_audited(self):
        runner = self.runner(mode='demo'); runner.request_cancel()
        run = runner.execute()
        self.assertEqual(run['status'], 'cancelled')
        self.assertTrue(run['audit']['valid'], run['audit'])
        for field in ('windows_case', 'preparation'):
            altered = deepcopy(run); altered[field]['tampered'] = True
            self.assertFalse(verify_bundle(altered)['valid'])
        altered = deepcopy(run); altered['evidence'][0]['content']['raw'] += 'changed'
        self.assertFalse(verify_bundle(altered)['valid'])

    def test_resealed_forged_final_claims_fail_semantic_validation(self):
        run = self.runner(mode='demo').execute()
        for key, value in (('title', '伪造已确认入侵'), ('severity', 'critical'),
                           ('summary', '伪造事实'), ('engine', 'invented_engine'),
                           ('evidence_ids', ['E999'])):
            with self.subTest(key=key):
                altered = deepcopy(run)
                self.assertNotEqual(altered['findings'][0][key], value)
                altered['findings'][0][key] = value
                final = altered['events'][-1]
                final['data']['result_digest'] = digest({key: altered[key] for key in RESULT_KEYS4})
                final['hash'] = digest({key: value for key, value in final.items() if key != 'hash'})
                checked = verify_bundle(altered)
                self.assertFalse(checked['valid'])
                self.assertFalse(any('摘要不匹配' in error or '摘要不一致' in error for error in checked['errors']), checked)

    def test_request_cannot_replace_case_or_authority_and_case_is_detached(self):
        case = deepcopy(self.case)
        runner = WindowsMultiAgentRunner('detached', {'mode': 'demo', 'custom_data': {'evidence': 'bad'}, 'windows_case': {'forged': True}}, case)
        case['indicators'].clear()
        run = runner.execute()
        self.assertTrue(run['findings'])
        self.assertTrue(run['audit']['valid'])
        bad = deepcopy(self.case); bad['indicators'][0]['title'] = 'invented'
        with self.assertRaises(ValueError):
            WindowsMultiAgentRunner('invalid', {'mode': 'demo'}, bad)
        with self.assertRaises(ValueError):
            self.runner(policy='static')

    def test_model_call_budget_is_actual_attempt_cap_with_catalog_recovery(self):
        with patch('agentguard.multi_agent.call_model', side_effect=self.model):
            run = self.runner(max_calls=3).execute()
        self.assertEqual(run['metrics']['model_calls'], 3)
        self.assertEqual(run['status'], 'degraded')
        self.assertEqual({f['indicator_id'] for f in run['findings']}, {i['id'] for i in self.case['indicators']})
        self.assertTrue(run['audit']['valid'])

    def test_invalid_plan_gets_one_actual_model_repair_with_explicit_missing_ids(self):
        planning, timeouts = [], []
        def model(settings, role, evidence, candidates=None, **kwargs):
            timeouts.append(kwargs['timeout'])
            answer, report = self.model(settings, role, evidence, candidates, **kwargs)
            if role == 'planner':
                planning.append(deepcopy(kwargs['messages']))
                if len(planning) == 1:
                    missing = set(self.case['role_catalog']['network']['evidence_ids'])
                    answer['tasks'] = [task for task in answer['tasks'] if task['role'] != 'network']
                    for task in answer['tasks']:
                        task['evidence_ids'] = [ident for ident in task['evidence_ids'] if ident not in missing]
                else:
                    feedback = json.loads(kwargs['messages'][-1]['content'])
                    self.assertEqual(feedback['missing_evidence_ids'], self.case['role_catalog']['network']['evidence_ids'])
                    self.assertEqual(feedback['required_role_scopes'], self.case['role_catalog'])
                    original = json.loads(kwargs['messages'][-2]['content'])
                    self.assertNotIn('network', [task['role'] for task in original['tasks']])
                    self.assertEqual(set(feedback['required_evidence_ids']), {e['id'] for e in self.case['evidence']})
            return answer, report
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            run = self.runner().execute()
        self.assertEqual(len(planning), 2)
        self.assertEqual(run['status'], 'completed')
        self.assertEqual(run['collaboration']['plan']['source'], 'model')
        self.assertEqual(run['collaboration']['plan_repairs'][0]['status'], 'accepted')
        self.assertEqual(run['metrics']['model_calls'], 7)
        self.assertEqual(timeouts, [40] * 7)
        self.assertEqual(run['execution_limits']['per_call_timeout_seconds'], 40)
        self.assertEqual(run['execution_limits']['max_plan_repairs'], 1)
        self.assertEqual([event['kind'] for event in run['events'] if event['kind'].startswith('plan_repair')],
                         ['plan_repair_requested', 'plan_repair_outcome'])
        self.assertTrue(run['audit']['valid'])

    def test_second_invalid_plan_falls_back_and_does_not_start_third_repair(self):
        count = []
        def model(settings, role, evidence, candidates=None, **kwargs):
            answer, report = self.model(settings, role, evidence, candidates, **kwargs)
            if role == 'planner':
                count.append(1)
                answer['tasks'] = [task for task in answer['tasks'] if task['role'] != 'network']
            return answer, report
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            run = self.runner().execute()
        self.assertEqual(len(count), 2)
        self.assertEqual(run['status'], 'degraded')
        self.assertEqual(run['collaboration']['plan']['source'], 'fallback')
        self.assertEqual(run['collaboration']['plan_repairs'][0]['status'], 'rejected')
        self.assertEqual(run['metrics']['model_calls'], 7)
        self.assertTrue(run['audit']['valid'])

    def test_repair_consumes_existing_actual_attempt_budget_without_bypass(self):
        attempts = []
        def model(settings, role, evidence, candidates=None, **kwargs):
            if role == 'planner' and not attempts:
                kwargs['on_attempt'](); attempts.append(role)
                raise ModelError('transient fixture', code='http_503', retryable=True, retry_after_seconds=.2)
            answer, report = self.model(settings, role, evidence, candidates, **kwargs)
            attempts.append(role)
            if role == 'planner' and len(attempts) == 2:
                answer['tasks'] = [task for task in answer['tasks'] if task['role'] != 'network']
            return answer, report
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            run = self.runner(max_calls=3).execute()
        self.assertEqual(attempts, ['planner', 'planner', 'critic'])
        self.assertEqual(run['metrics']['model_calls'], 3)
        self.assertEqual(run['metrics']['model_retries'], 1)
        self.assertEqual(run['collaboration']['plan_repairs'][0]['status'], 'rejected')
        self.assertEqual(run['collaboration']['plan']['source'], 'fallback')
        self.assertEqual(run['status'], 'degraded')
        self.assertTrue(run['audit']['valid'])

    def test_same_task_valid_minimal_duplicates_are_folded_but_original_responses_remain(self):
        def model(settings, role, evidence, candidates=None, **kwargs):
            answer, report = self.model(settings, role, evidence, candidates, **kwargs)
            if role == 'process' and len(kwargs['messages']) == 1:
                answer['tool_requests'] = [{'tool': 'read_indicators', 'arguments': {}}]
            return answer, report
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            run = self.runner().execute()
        process = next(task for task in run['collaboration']['tasks'] if task['role'] == 'process')
        responses = [event for event in run['events'] if event['kind'] == 'model_response' and event['actor'] == 'process']
        self.assertEqual(len(responses), 2)
        self.assertTrue(all(event['data']['candidate_findings'] for event in responses))
        self.assertEqual(process['candidate_duplicates'], len(responses[0]['data']['candidate_findings']))
        self.assertEqual(len(process['candidate_ids']), len(responses[0]['data']['candidate_findings']))
        self.assertTrue(run['audit']['valid'])
        # Invalid citations, heterogeneous assessments and other tasks must
        # remain distinct audit candidates even when their IDs overlap.
        runner = self.runner(mode='demo'); runner._prepare_input(); runner._plan()
        task = next(task for task in runner._tasks.values() if task['role'] == 'process')
        item = runner._indicators[task['indicator_ids'][0]]
        base = {'indicator_id': item['id'], 'evidence_ids': item['evidence_ids']}
        runner._store_candidates(task, [base, base, {**base, 'assessment': 'first'}, {**base, 'assessment': 'second'},
                                         {**base, 'evidence_ids': ['E999']}, {**base, 'evidence_ids': ['E999']}], 'model:process')
        self.assertEqual(len(task['candidate_ids']), 5)
        other = runner._register_task({'id': 'scope_other', 'role': 'process', 'goal': 'same role other task',
                                       'evidence_ids': task['evidence_ids'], 'depends_on': []}, 0, None)
        runner._store_candidates(other, [base], 'model:process')
        self.assertEqual(len(other['candidate_ids']), 1)

    def big_case(self):
        return build_case(analyze([event(3, ProcessGuid='{a}', DestinationIp='192.0.2.%d' % i,
                                        DestinationPort='443') for i in range(1, 81)]))

    def test_large_case_real_transport_mock_stays_bounded_through_tool_feedback(self):
        case, requests, responses = self.big_case(), [], []
        self.assertGreater(len(case['indicators']), 30)
        def opening(request, timeout):
            payload = json.loads(request.data)
            context = json.loads(payload['messages'][1]['content'])
            role = payload['messages'][0]['content'].rsplit('：', 1)[-1]
            requests.append({'role': role, 'bytes': len(request.data), 'max_tokens': payload['max_tokens']})
            self.assertLessEqual(len(request.data), 100000)
            self.assertEqual(payload['max_tokens'], 1600)
            if role == 'planner':
                tasks = [{'id': name, 'role': name, 'goal': 'Review selected evidence',
                          'evidence_ids': scope['evidence_ids'], 'depends_on': []}
                         for name, scope in context['role_catalog'].items() if scope['evidence_ids']]
                answer = {'tasks': tasks}
                if sum(item['role'] == 'planner' for item in requests) == 1:
                    answer['tasks'] = [task for task in tasks if task['role'] != 'network']
            elif role == 'critic':
                self.assertLessEqual(len(context['candidates']), 12)
                answer = approve(context['candidates'])
            elif len(payload['messages']) == 2:
                answer = result([], [{'tool': 'read_indicators', 'arguments': {}}])
            else:
                feedback = json.loads(payload['messages'][-1]['content'])['tool_results'][0]
                self.assertTrue(feedback['allowed'])
                self.assertTrue(all(e.get('context_reference') for e in feedback['evidence']))
                self.assertTrue(all('content' not in e for e in feedback['evidence']))
                answer = result([{'indicator_id': item['id'], 'evidence_ids': item['evidence_ids']}
                                 for item in context['indicators'][:12]])
            responses.append(answer)
            return ChunkResponse(response_packet(json.dumps(answer), {'prompt_tokens': 100, 'completion_tokens': 100}))
        opener = Mock(); opener.open.side_effect = opening
        runner = WindowsMultiAgentRunner('large-context', {'mode': 'api', 'max_calls': 16}, case, SETTINGS)
        with patch('agentguard.model.urllib.request.build_opener', return_value=opener):
            run = runner.execute()
        self.assertEqual(run['status'], 'completed', run['summary'])
        self.assertTrue(run['audit']['valid'], run['audit'])
        self.assertEqual(run['collaboration']['plan_repairs'][0]['status'], 'accepted')
        self.assertTrue(run['collaboration']['metrics']['tool_feedback_rounds'])
        self.assertEqual(len(run['findings']), len(case['indicators']))
        self.assertGreater(len(run['collaboration']['review']['batches']), 1)
        decisions = run['collaboration']['review']['rounds'][0]['decisions']
        self.assertEqual(len(decisions), len(run['collaboration']['candidates']))
        self.assertLess(max(row['bytes'] for row in requests), 90000)
        self.assertTrue(all(len(value.get('findings', [])) <= 12 for value in responses))

    def test_batched_review_records_local_remainder_without_faking_model_coverage(self):
        case = self.big_case()
        runner = WindowsMultiAgentRunner('review-budget', {'mode': 'api', 'max_calls': 3}, case, SETTINGS)
        runner._prepare_input(); runner.mode = 'demo'
        tasks = runner._plan(); runner._run_tasks(tasks); runner.mode = 'api'
        def model(settings, role, evidence, candidates=None, **kwargs):
            kwargs['on_attempt']()
            return approve(candidates), usage()
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            checks = runner._review(True)
        self.assertFalse(checks)
        review = runner.r['collaboration']['review']
        self.assertEqual(len(review['rounds']), 1)
        self.assertEqual(review['rounds'][0]['source'], 'mixed')
        self.assertEqual(runner.r['metrics']['model_calls'], 3)
        self.assertEqual(len(review['rounds'][0]['decisions']), len(runner.r['collaboration']['candidates']))
        self.assertEqual(len(runner._final_decisions), len(runner.r['collaboration']['candidates']))
        self.assertTrue(any(batch['source'] == 'fallback' for batch in review['batches']))
        self.assertTrue(all(batch['round'] == 1 for batch in review['batches']))
        self.assertTrue(all(len(batch['candidate_ids']) <= 12 for batch in review['batches']))
        self.assertTrue(review['batches'][0]['allow_recheck'])
        self.assertTrue(all(not row['allow_recheck'] for row in review['batches'][1:]))
        metrics = runner.r['collaboration']['metrics']
        self.assertEqual(metrics['review_candidate_checks_model'] + metrics['review_candidate_checks_local'], len(runner._candidate_map))

    def test_later_batch_cannot_add_recheck_or_overwrite_first_batch_decisions(self):
        runner = WindowsMultiAgentRunner('review-scope', {'mode': 'api', 'max_calls': 16}, self.big_case(), SETTINGS)
        runner._prepare_input(); runner.mode = 'demo'
        tasks = runner._plan(); runner._run_tasks(tasks); runner.mode = 'api'
        seen = []
        def model(settings, role, evidence, candidates=None, **kwargs):
            kwargs['on_attempt'](); context = user_context(kwargs)
            seen.append(context['review_batch']['batch'])
            answer = approve(candidates)
            parent = next(task for task in context['tasks'] if task['role'] == 'network')
            if len(seen) <= 2:
                answer['rechecks'] = [{'task_id': parent['id'], 'role': parent['role'],
                                      'evidence_ids': parent['evidence_ids'], 'reason': 'Review omission'}]
            return answer, usage()
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            checks = runner._review(True)
        self.assertEqual(len(checks), 1)
        review = runner.r['collaboration']['review']
        self.assertEqual(review['rounds'][0]['source'], 'model')
        self.assertEqual(review['batches'][0]['source'], 'model')
        self.assertEqual(review['batches'][1]['source'], 'model')
        self.assertEqual(review['repairs'][0]['batch'], 2)
        self.assertEqual(review['repairs'][0]['status'], 'accepted')
        self.assertEqual(len(runner._final_decisions), len(runner._candidate_map))
        self.assertEqual(len({row['candidate_id'] for row in review['rounds'][0]['decisions']}), len(runner._candidate_map))

    def test_no_indicators_yields_no_all_clear_claim(self):
        case = build_case(analyze([event(4624, channel='Security', TargetUserName='alice')]))
        self.assertFalse(case['indicators'])
        run = WindowsMultiAgentRunner('no-indicators', {'mode': 'demo'}, case).execute()
        self.assertEqual(run['findings'], [])
        self.assertEqual(len(run['collaboration']['tasks']), 1)
        self.assertTrue(any('未命中不证明安全' in line for line in run['limitations']))
        self.assertTrue(run['audit']['valid'])


if __name__ == '__main__':
    unittest.main()
