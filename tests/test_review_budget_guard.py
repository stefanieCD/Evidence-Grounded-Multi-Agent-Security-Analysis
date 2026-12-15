"""Bounded closed-loop scheduling; isolated clocks and models, no remote calls."""
import unittest
from unittest.mock import patch

from agentguard.model import ModelError
from agentguard.multi_agent import MultiAgentRunner
from agentguard.security import verify_bundle
from tests.test_model_reliability import Clock
from tests.test_multiagent_acceptance import SETTINGS, approve, material, plan, result, usage


class ReviewBudgetGuardTests(unittest.TestCase):
    def runner(self, **changes):
        return MultiAgentRunner('budget-guard-test', {'orchestration': 'multi_agent_v1',
            'mode': 'api', 'policy': 'full', 'custom_data': material(),
            'max_parallel': 1, **changes}, SETTINGS)

    def model(self, settings, role, evidence, candidates=None, **kwargs):
        kwargs['on_attempt']()
        if kwargs.get('response_kind') == 'plan':
            return plan(), usage()
        if kwargs.get('response_kind') == 'review':
            return approve(candidates), usage()
        return result(), usage()

    def test_minimum_call_budget_keeps_final_request_for_actual_critic(self):
        roles = []
        def model(settings, role, evidence, candidates=None, **kwargs):
            roles.append(role)
            return self.model(settings, role, evidence, candidates, **kwargs)
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            run = self.runner(max_calls=3).execute()
        self.assertEqual(roles, ['planner', 'log', 'critic'])
        self.assertEqual(run['status'], 'degraded')
        self.assertEqual(run['collaboration']['review']['rounds'][0]['source'], 'model')
        guarded = [e for e in run['events'] if e['kind'] == 'model_budget_guard']
        self.assertEqual(guarded[-1]['data']['code'], 'review_call_reserve')
        self.assertEqual(guarded[-1]['data']['available_calls'], 1)
        self.assertTrue(verify_bundle(run)['valid'])

    def test_worker_retry_preserves_first_attempt_for_independent_peer(self):
        roles = []
        def model(settings, role, evidence, candidates=None, **kwargs):
            roles.append(role)
            if role == 'log':
                kwargs['on_attempt']()
                raise ModelError('temporary error', code='timeout', retryable=True)
            return self.model(settings, role, evidence, candidates, **kwargs)
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            run = self.runner(max_calls=4).execute()
        self.assertEqual(roles, ['planner', 'log', 'config', 'critic'])
        guard = next(e for e in run['events'] if e['kind'] == 'model_budget_guard')
        self.assertEqual(guard['data']['code'], 'task_fairness_reserve')
        self.assertEqual(guard['data']['protected_calls'], 2)
        self.assertFalse(any(e['kind'] == 'retry_scheduled' for e in run['events']))
        task = next(t for t in run['collaboration']['tasks'] if t['role'] == 'log')
        self.assertEqual(task['execution_source'], 'deterministic_fallback')
        ended = next(e for e in run['events'] if e['kind'] == 'task_finished' and e['data']['task_id'] == task['id'])
        self.assertEqual(ended['status'], 'warning')
        self.assertEqual(ended['data']['error_code'], 'timeout')
        self.assertEqual(run['collaboration']['model_health']['active_calls'], 0)
        self.assertTrue(run['audit']['valid'])

    def test_tool_feedback_cannot_take_reserved_first_attempt_from_peer(self):
        roles = []
        def model(settings, role, evidence, candidates=None, **kwargs):
            roles.append(role)
            if role == 'log':
                kwargs['on_attempt']()
                return result(tools=[{'tool': 'read_auth', 'arguments': {'evidence_ids': ['E001']}}]), usage()
            return self.model(settings, role, evidence, candidates, **kwargs)
        with patch('agentguard.multi_agent.call_model', side_effect=model):
            run = self.runner(max_calls=4).execute()
        self.assertEqual(roles, ['planner', 'log', 'config', 'critic'])
        self.assertTrue(any(e['kind'] == 'model_budget_guard' and e['data']['code'] == 'task_fairness_reserve' for e in run['events']))
        self.assertTrue(run['audit']['valid'])

    def test_late_worker_stops_locally_and_critic_uses_protected_time(self):
        runner, clock, roles = self.runner(deadline_seconds=30), Clock(), []
        def model(settings, role, evidence, candidates=None, **kwargs):
            roles.append(role)
            value = self.model(settings, role, evidence, candidates, **kwargs)
            if role == 'planner':
                clock.value = runner.deadline - runner.r['execution_limits']['review_reserved_seconds'] + .1
            return value
        with patch('agentguard.multi_agent.time.monotonic', clock.monotonic), patch('agentguard.multi_agent.call_model', side_effect=model):
            run = runner.execute()
        self.assertEqual(roles, ['planner', 'critic'])
        self.assertEqual(run['status'], 'degraded')
        self.assertTrue(any(e['kind'] == 'model_budget_guard' and e['data']['code'] == 'review_time_reserve' for e in run['events']))
        self.assertEqual(run['collaboration']['review']['rounds'][0]['source'], 'model')
        self.assertTrue(run['audit']['valid'])

    def test_task_tool_rounds_share_phase_deadline(self):
        runner, clock, timeouts = self.runner(), Clock(), []
        runner._prepare_input()
        task = runner._register_task(plan()['tasks'][0], 0, None)
        def model(settings, role, evidence, candidates=None, **kwargs):
            timeouts.append(kwargs['timeout'])
            kwargs['on_attempt']()
            clock.value += 20
            return result(), usage()
        with patch('agentguard.multi_agent.time.monotonic', clock.monotonic), patch('agentguard.multi_agent.call_model', side_effect=model):
            runner._invoke('log', [], task=task)
            runner._invoke('log', [], task=task)
            with self.assertRaises(ModelError) as caught:
                runner._invoke('log', [], task=task)
        self.assertEqual(caught.exception.code, 'phase_deadline_exceeded')
        self.assertEqual(len(timeouts), 2)
        self.assertAlmostEqual(timeouts[0], 25)
        self.assertAlmostEqual(timeouts[1], 20)
        self.assertEqual(task['model_calls'], 2)
        self.assertEqual(runner.r['collaboration']['model_health']['active_calls'], 0)

    def test_review_batches_share_phase_time_but_next_round_gets_own_budget(self):
        runner, clock, timeouts = self.runner(deadline_seconds=180), Clock(), []
        def model(settings, role, evidence, candidates=None, **kwargs):
            timeouts.append(kwargs['timeout'])
            kwargs['on_attempt']()
            clock.value += 24
            return approve(candidates), usage()
        with patch('agentguard.multi_agent.time.monotonic', clock.monotonic), patch('agentguard.multi_agent.call_model', side_effect=model):
            runner._invoke('critic', [], response_kind='review')
            runner._invoke('critic', [], response_kind='review')
            clock.value += 3
            with self.assertRaises(ModelError):
                runner._invoke('critic', [], response_kind='review')
            runner.r['collaboration']['review']['rounds'].append({'round': 1})
            runner._invoke('critic', [], response_kind='review')
        self.assertEqual(timeouts, [25, 25, 25])
        self.assertEqual(runner.r['metrics']['model_calls'], 3)

    def test_parallel_workers_cannot_race_through_critic_reservation(self):
        runner = self.runner(max_parallel=3, max_calls=3)
        runner._prepare_input()
        runner._enable_review_guard()
        runner.r['metrics']['model_calls'] = 1
        entered = []
        def model(settings, role, evidence, candidates=None, **kwargs):
            kwargs['on_attempt']()
            entered.append(role)
            return result(), usage()
        from concurrent.futures import ThreadPoolExecutor
        with patch('agentguard.multi_agent.call_model', side_effect=model), ThreadPoolExecutor(3) as pool:
            futures = [pool.submit(runner._invoke, role, []) for role in ('log', 'config', 'process')]
            results = []
            for future in futures:
                try:
                    results.append(future.result())
                except ModelError:
                    pass
        self.assertEqual(len(entered), 1)
        self.assertEqual(len(results), 1)
        self.assertEqual(runner.r['metrics']['model_calls'], 2)
        self.assertEqual(runner.r['collaboration']['model_health']['active_calls'], 0)

    def test_final_critic_timeout_preserves_local_verification_and_audit(self):
        runner, clock = self.runner(deadline_seconds=30), Clock()
        def model(settings, role, evidence, candidates=None, **kwargs):
            if role == 'critic':
                kwargs['on_attempt']()
                clock.value += kwargs['timeout']
                raise ModelError('timeout', code='timeout', retryable=True)
            return self.model(settings, role, evidence, candidates, **kwargs)
        with patch('agentguard.multi_agent.time.monotonic', clock.monotonic), \
                patch.object(runner.cancel_event, 'wait', side_effect=clock.wait), \
                patch('agentguard.multi_agent.call_model', side_effect=model):
            run = runner.execute()
        self.assertEqual(run['status'], 'degraded')
        self.assertEqual(run['collaboration']['review']['rounds'][0]['source'], 'fallback')
        self.assertEqual(run['collaboration']['review']['final_status'], 'host_verified')
        self.assertTrue(run['findings'])
        self.assertTrue(run['audit']['valid'])
        self.assertLess(clock.value, runner.deadline)

    def test_scheduler_starts_long_dependency_path_before_alphabetical_leaf(self):
        runner = self.runner(mode='demo')
        runner._prepare_input()
        specs = [
            {'id': 'a_leaf', 'role': 'config', 'goal': 'leaf', 'evidence_ids': ['E003'], 'depends_on': []},
            {'id': 'z_parent', 'role': 'log', 'goal': 'parent', 'evidence_ids': ['E001', 'E002'], 'depends_on': []},
            {'id': 'b_child', 'role': 'log', 'goal': 'child', 'evidence_ids': ['E001', 'E002'], 'depends_on': ['z_parent']}]
        for spec in specs:
            runner._register_task(spec, 0, None)
        runner._run_tasks(specs)
        dispatched = [e['data'] for e in runner.r['events'] if e['kind'] == 'scheduler_dispatch']
        self.assertEqual(dispatched[0]['task_id'], 'z_parent')
        self.assertEqual(dispatched[0]['critical_path_length'], 2)
        self.assertEqual(dispatched[0]['ready_task_ids'], ['z_parent', 'a_leaf'])
        self.assertEqual(len(dispatched), 3)

    def test_delta_runner_skipping_planner_still_protects_critic_request(self):
        from tests.test_windows_delta import WindowsDeltaTests
        from tests.test_windows_adaptive import AdaptiveWindowsTests
        from agentguard.windows_delta import prepare, DeltaWindowsRunner
        helper = WindowsDeltaTests('test_late_parent_uses_only_delta_tasks_preserves_source_and_resolves')
        helper.setUp()
        try:
            helper.app.save_source_analysis(helper.b)
            prepared = prepare(helper.app, helper.seed['id'], [helper.b['id']])
            self.assertTrue(prepared['eligible'])
            runner = DeltaWindowsRunner('budget-delta', {'mode': 'api', 'max_calls': 3,
                'max_parallel': 1}, prepared, SETTINGS)
            adapter, roles = AdaptiveWindowsTests(), []
            def model(settings, role, evidence, candidates=None, **kwargs):
                roles.append(role)
                if len(roles) == 1:
                    kwargs['on_attempt']()
                    raise ModelError('temporary error', code='timeout', retryable=True)
                return adapter.model(settings, role, evidence, candidates, **kwargs)
            with patch('agentguard.multi_agent.call_model', side_effect=model):
                run = runner.execute()
            self.assertEqual(roles, ['process', 'correlator', 'critic'])
            self.assertEqual(run['collaboration']['plan']['source'], 'host_live_delta')
            self.assertTrue(runner._review_guard_enabled)
            self.assertEqual(run['metrics']['model_calls'], 3)
            self.assertEqual(run['collaboration']['review']['rounds'][0]['source'], 'model')
            self.assertTrue(run['audit']['valid'], run['audit'])
        finally:
            helper.tearDown()


if __name__ == '__main__':
    unittest.main()
