"""Versioned command-line limits preserve old evidence and admit real telemetry."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from agentguard import windows_case as wc
from agentguard.public_data import load_dataset
from agentguard.security import canonical, digest, verify_bundle
from agentguard.server import Application
from agentguard.windows_context import build_context_case, verify_context_sources
from agentguard.windows_runtime import preview, investigation_case, _continuation
from agentguard.windows_delta import _verified_source
from agentguard.windows_adaptive import AdaptiveWindowsRunner
from tests.test_windows_context import source
from tests.test_windows_incidents import event


class WindowsProjectionPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.legacy = json.loads((Path(__file__).parent/'fixtures'/'windows_projection_v1.json').read_text())
        cls.public = load_dataset('otrf-scheduled-task')
        cls.seed = next(r for r in cls.public['records'] if r['origin']['source_record'] == 179)

    def v2(self, analysis, selected=None):
        return wc.build_case(analysis, selected_ids=selected, model_projection_version=wc.CURRENT_PROJECTION_VERSION)

    def test_frozen_v1_case_and_context_rebuild_byte_for_byte(self):
        old = self.legacy
        primary = wc.build_case(old['sources'][0]['analysis'])
        self.assertEqual(canonical(primary), canonical(old['primary']))
        self.assertEqual(primary['selection']['critical_field_omitted_ids'], ['L000002'])
        context = build_context_case(primary, old['sources'])
        self.assertEqual(canonical(context), canonical(old['context']))
        self.assertTrue(wc.verify_case(old['primary'], old['sources'][0]['analysis'])['valid'])
        self.assertTrue(wc.verify_case(old['context'])['valid'])
        self.assertTrue(verify_context_sources(old['context'], old['sources'])['valid'])

    def test_real_scheduled_task_full_parent_command_is_preserved(self):
        record = self.seed['event']
        command = record['EventData']['ParentCommandLine']
        self.assertEqual(len(command), 5188)
        analysis = source([record])
        original = deepcopy(analysis)
        with self.assertRaises(ValueError):
            wc.build_case(analysis)
        case = self.v2(analysis)
        self.assertEqual(case['model_views'][0]['content']['fields']['ParentCommandLine'], command)
        self.assertEqual(case['evidence'][0]['content']['fields']['ParentCommandLine'], command)
        self.assertEqual(json.loads(case['evidence'][0]['content']['raw']), record)
        self.assertEqual(analysis, original)
        self.assertEqual(case['source']['model_projection_version'], 'windows_model_v2')
        self.assertEqual(case['selection']['max_command_line_chars'], 8192)
        self.assertTrue(wc.verify_case(case, analysis)['valid'])
        self.assertLessEqual(case['selection']['model_view_bytes'], wc.MAX_MODEL_BYTES)

    def test_new_runtime_preview_and_incident_use_v2_without_model_calls(self):
        analysis = source([self.seed['event']])
        with tempfile.TemporaryDirectory() as directory:
            app = Application(directory)
            try:
                app.save_source_analysis(analysis)
                with patch('agentguard.multi_agent.call_model') as model:
                    view = preview(app, analysis['id'], {'adaptive': True, 'context_scope': 'incident'})
                self.assertTrue(view['eligible'], view)
                self.assertEqual(view['source']['model_projection_version'], 'windows_model_v2')
                model.assert_not_called()
                case, incident, _ = investigation_case(analysis)
                self.assertTrue(incident['initial_evidence_ids'])
                self.assertEqual(wc.projection_version(case), wc.CURRENT_PROJECTION_VERSION)
            finally:
                app.integrations.close()

    def test_8192_boundary_is_exact_and_8193_retains_origin_as_omitted(self):
        analysis = source([event(ProcessGuid='{one}', CommandLine='x'*8192),
                           event(ProcessGuid='{two}', ParentCommandLine='y'*8193)])
        before = digest(analysis)
        case = self.v2(analysis)
        self.assertEqual(len(case['model_views'][0]['content']['fields']['CommandLine']), 8192)
        self.assertEqual(case['selection']['critical_field_omitted_ids'], ['L000002'])
        self.assertEqual(case['selection']['selected_record_ids'], ['L000001'])
        self.assertEqual(case['record_manifest'][1]['sha256'], analysis['records'][1]['sha256'])
        self.assertIn('y'*8193, analysis['input_text'])
        self.assertEqual(digest(analysis), before)
        self.assertTrue(wc.verify_case(case, analysis)['valid'])
        with self.assertRaises(ValueError):
            self.v2(analysis, ['L000002'])

    def test_long_full_fields_remain_inside_total_40k_model_budget(self):
        analysis = source([event(second=i, ProcessGuid='{p%s}' % i, CommandLine='x'*8192,
                                 ParentCommandLine='y'*8192) for i in range(8)])
        case = self.v2(analysis)
        self.assertLessEqual(wc._size(case['model_views']), 40*1024)
        self.assertTrue(case['selection']['byte_budget_omitted_ids'])
        self.assertLess(len(case['evidence']), 8)
        for view in case['model_views']:
            self.assertEqual(len(view['content']['fields']['CommandLine']), 8192)
            self.assertEqual(len(view['content']['fields']['ParentCommandLine']), 8192)
        self.assertTrue(wc.verify_case(case, analysis)['valid'])

    def test_context_inherits_policy_and_preserves_complete_long_field(self):
        child = source([event(second=2, ProcessGuid='{child}', ParentProcessGuid='{parent}')])
        parent = source([event(ProcessGuid='{parent}', CommandLine='p'*5188)], 'b'*16)
        sources = [{'analysis': child}, {'analysis': parent}]
        legacy = build_context_case(wc.build_case(child), sources)
        self.assertEqual(legacy['context']['coverage']['added_records'], 0)
        current = build_context_case(self.v2(child), sources)
        self.assertEqual(current['context']['coverage']['added_records'], 1)
        self.assertEqual(current['model_views'][-1]['content']['fields']['CommandLine'], 'p'*5188)
        self.assertEqual(current['model_views'][-1]['projection']['version'], 'windows_context_model_v2')
        self.assertEqual(wc.projection_version(current['source_cases'][0]['case']), wc.CURRENT_PROJECTION_VERSION)
        self.assertTrue(wc.verify_case(current)['valid'])
        self.assertTrue(verify_context_sources(current, sources)['valid'])

    def test_unknown_policy_and_mixed_context_policy_fail_closed(self):
        analysis = source([event(ProcessGuid='{child}', ParentProcessGuid='{parent}', second=2)])
        for version in ('windows_model_v3', None, {}, 2):
            with self.subTest(version=version), self.assertRaises(ValueError):
                wc.build_case(analysis, model_projection_version=version)
        current = self.v2(analysis)
        for edit in ('source', 'view', 'limit'):
            forged = deepcopy(current)
            if edit == 'source':
                forged['source']['model_projection_version'] = 'windows_model_v3'
            elif edit == 'view':
                forged['model_views'][0]['projection']['version'] = 'windows_model_v1'
            else:
                forged['selection']['max_command_line_chars'] = 999999
            forged['case_digest'] = digest({k:v for k,v in forged.items() if k != 'case_digest'})
            self.assertFalse(wc.verify_case(forged)['valid'])
        parent = source([event(ProcessGuid='{parent}')], 'b'*16)
        context = build_context_case(current, [{'analysis': analysis}, {'analysis': parent}])
        context['source_cases'][0]['case'] = wc.build_case(parent, selected_ids=['L000001'])
        context['case_digest'] = digest({k:v for k,v in context.items() if k != 'case_digest'})
        self.assertFalse(wc.verify_case(context)['valid'])

    def test_old_run_continuation_and_delta_source_keep_original_policy(self):
        analysis = source([event(ProcessGuid='{child}', ParentProcessGuid='{missing}', Image='child.exe')])
        # Reproduce an old run from the unversioned v1 build policy.
        case = wc.build_case(analysis)
        from agentguard.windows_incidents import aggregate_incidents
        group = aggregate_incidents(analysis)['incidents'][0]
        incident = {**group, 'initial_evidence_ids': ['E001'], 'pool_record_count': 1,
                    'total_record_count': 1, 'omitted_pool_record_ids': [], 'skipped_higher_ranked_incidents': []}
        run = AdaptiveWindowsRunner('c'*16, {'mode': 'demo'}, case, incident=incident).execute()
        self.assertTrue(verify_bundle(run)['valid'], run['audit'])
        self.assertTrue(any(q['status'] == 'unresolved' for q in run['collaboration']['investigation']['issues']))
        with tempfile.TemporaryDirectory() as directory:
            app = Application(directory)
            try:
                app.save_source_analysis(analysis)
                app.runs[run['id']] = deepcopy(run)
                self.assertEqual(_continuation(app, run['id'])['case'], case)
                self.assertEqual(_verified_source(app, run['id'])[1], case)
                self.assertNotIn('model_projection_version', app.get_run(run['id'])['windows_case']['source'])
            finally:
                app.integrations.close()


if __name__ == '__main__':
    unittest.main()
