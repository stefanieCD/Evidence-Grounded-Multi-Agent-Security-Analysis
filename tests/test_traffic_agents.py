"""Traffic-role acceptance: real scheduling, mocked model only, no credentials."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from agentguard.security import digest, verify_bundle
from agentguard.server import private_write
from agentguard.traffic import TrafficManager
from agentguard.traffic_agents import (TrafficMultiAgentRunner, TrafficToolGate,
    build_context, verify, start, RESULT_KEYS, ORCHESTRATION)

SETTINGS={'base_url':'https://example.invalid/v1','model':'traffic-test'}


def raw_material(count=4):
    rows=[]
    for i in range(count):
        rows.append({'ts':1700000000+i,'uid':'C'+str(i),'id.orig_h':'192.0.2.1',
            'id.orig_p':45000+i,'id.resp_h':'198.51.100.8','id.resp_p':443,
            'proto':'tcp','orig_pkts':6,'resp_pkts':3,'orig_bytes':1200,'resp_bytes':700,
            'server_name':'service'+str(i)+'.example','service':'ssl'})
    return ('\n'.join(json.dumps(r) for r in rows)+'\n').encode()


def reseal(run):
    run['events'][-1]['data']['result_digest']=digest({k:run[k] for k in RESULT_KEYS})
    previous='0'*64
    for e in run['events']:
        e['prev_hash']=previous
        e['hash']=digest({k:v for k,v in e.items() if k!='hash'})
        previous=e['hash']


class TrafficAgentTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.manager=TrafficManager(SimpleNamespace(data_dir=Path(self.temp.name)),private_write)
        self.artifact=self.manager.ingest(raw_material(),'zeek_jsonl','traffic.jsonl')
        self.context=build_context(self.artifact)

    def runner(self,mode='api',**kwargs):
        return TrafficMultiAgentRunner('1234567890abcdef',{'orchestration':ORCHESTRATION,'mode':mode,**kwargs},self.artifact,SETTINGS)

    def response(self,settings,role,evidence,candidates=None,**kwargs):
        kwargs['on_attempt']()
        context=json.loads(kwargs['messages'][0]['content'])
        kind=kwargs.get('response_kind')
        if kind=='plan':
            answer={'reason':'分工核查流量、协议与日志范围','tasks':[
                {'id':r,'role':r,'goal':'核查'+r,'evidence_ids':ids,'depends_on':[]}
                for r,ids in context['required_role_scopes'].items()]}
        elif kind=='review':
            answer={'reason':'逐项核验','decisions':[{'candidate_id':c['id'],'verdict':'accept','reason':'直接引用完整'} for c in candidates], 'rechecks':[]}
        else:
            answer={'findings':[{'claim_id':c['claim_id'],'evidence_ids':c['evidence_ids']} for c in context['claim_catalog']], 'tool_requests':[]}
        return answer,{'input_tokens':20,'output_tokens':10,'input_reported':True,'output_reported':True,'usage_reported':True}

    def test_demo_records_real_observations_and_verifies_independently(self):
        with patch('agentguard.multi_agent.call_model') as model:
            run=self.runner('demo').execute()
        model.assert_not_called()
        self.assertEqual(run['status'],'completed')
        self.assertTrue(verify(run)['valid'],verify(run))
        self.assertTrue(verify_bundle(run)['valid'])
        self.assertEqual(run['metrics']['model_calls'],0)
        self.assertEqual(len(run['collaboration']['tasks']),3)
        self.assertTrue(run['findings'])
        self.assertTrue(all(f['assessment']=='observation' for f in run['findings']))
        self.assertTrue(all(e['kind']!='windows_record' for e in run['evidence']))
        self.assertLess(len(json.dumps(run).encode()),4*1024*1024)

    def test_model_workers_are_concurrent_and_receive_isolated_role_catalogs(self):
        barrier=threading.Barrier(3)
        observed={}
        def model(settings,role,evidence,candidates=None,**kwargs):
            if kwargs.get('response_kind')=='findings':
                context=json.loads(kwargs['messages'][0]['content'])
                observed[role]=context
                barrier.wait(timeout=3)
            return self.response(settings,role,evidence,candidates,**kwargs)
        with patch('agentguard.multi_agent.call_model',side_effect=model):
            run=self.runner().execute()
        self.assertEqual(run['status'],'completed',run['summary'])
        self.assertEqual(run['collaboration']['metrics']['peak_parallel'],3)
        self.assertEqual(run['metrics']['model_calls'],5)
        self.assertEqual(set(observed),{'network','process','correlator'})
        for role,context in observed.items():
            self.assertEqual(set(context['task']['evidence_ids']),set(self.context['scopes'][role]))
            self.assertTrue(all(c['role']==role for c in context['claim_catalog']))
            self.assertNotIn('"source_record":',json.dumps(context))
            self.assertNotIn('"source_records":',json.dumps(context))
            self.assertNotIn('"raw":',json.dumps(context))
        self.assertTrue(verify(run)['valid'],verify(run))

    def test_question_driven_critic_rechecks_original_task_and_reviews_again(self):
        review_count=0
        def model(settings,role,evidence,candidates=None,**kwargs):
            nonlocal review_count
            answer,usage=self.response(settings,role,evidence,candidates,**kwargs)
            if kwargs.get('response_kind')=='review':
                review_count+=1
                if review_count==1:
                    context=json.loads(kwargs['messages'][0]['content'])
                    task=next(t for t in context['tasks'] if t['role']=='network')
                    for decision in answer['decisions']:
                        candidate=next(c for c in candidates if c['id']==decision['candidate_id'])
                        if candidate['task_id']==task['id']:
                            decision.update(verdict='recheck',reason='复查双向计数是否支持会话统计')
                    answer['rechecks']=[{'task_id':task['id'],'role':'network','evidence_ids':task['evidence_ids'], 'reason':'逐流核对双向包数与字节数，避免把协议元数据重复计入流量'}]
            return answer,usage
        with patch('agentguard.multi_agent.call_model',side_effect=model):
            run=self.runner().execute()
        self.assertEqual(review_count,2)
        self.assertEqual(run['collaboration']['metrics']['rechecks'],1)
        self.assertEqual(run['metrics']['model_calls'],7)
        recheck=next(t for t in run['collaboration']['tasks'] if t['round']==1)
        self.assertIn('双向包数',recheck['goal'])
        self.assertEqual(recheck['parent_task_id'],'T001')
        self.assertTrue(any(e['kind']=='agent_message' and e['data'].get('kind')=='recheck_request' for e in run['events']))
        self.assertTrue(verify(run)['valid'],verify(run))

    def test_forged_citations_and_model_prose_do_not_create_findings(self):
        def model(settings,role,evidence,candidates=None,**kwargs):
            answer,usage=self.response(settings,role,evidence,candidates,**kwargs)
            if kwargs.get('response_kind')=='findings' and role=='network':
                answer['findings']=[{'claim_id':'forged-malware','evidence_ids':['flow-imaginary'],'summary':'入侵已证实','severity':'critical'},
                    {'claim_id':self.context['claims'][0]['claim_id'],'evidence_ids':['traffic-context']}]
            return answer,usage
        with patch('agentguard.multi_agent.call_model',side_effect=model):
            run=self.runner().execute()
        self.assertGreaterEqual(len(run['rejected_findings']),2)
        self.assertFalse(any(f.get('claim_id')=='forged-malware' for f in run['findings']))
        self.assertNotIn('入侵已证实',json.dumps(run['findings'],ensure_ascii=False))
        self.assertTrue(verify(run)['valid'],verify(run))

    def test_arbitrary_tools_and_out_of_task_reads_are_denied(self):
        runner=self.runner('demo'); runner._prepare_input()
        task=runner._register_task(runner._deterministic_plan()[0],0,None)
        self.assertFalse(runner._task_tool(task,'shell',{'command':'whoami'})['allowed'])
        self.assertFalse(runner._task_tool(task,'read_flows',{'evidence_ids':['traffic-context']})['allowed'])
        self.assertFalse(runner._task_tool(task,'read_flows',{'role':'correlator'})['allowed'])
        allowed=runner._task_tool(task,'read_flows',{'evidence_ids':task['evidence_ids'][:1]})
        self.assertTrue(allowed['allowed'])
        self.assertEqual(allowed['capabilities']['sources'][0]['kind'],'traffic_record')

    def test_call_budget_is_enforced_before_attempt(self):
        with patch('agentguard.multi_agent.call_model',side_effect=self.response):
            run=self.runner(max_calls=3).execute()
        self.assertEqual(run['metrics']['model_calls'],3)
        self.assertEqual(run['status'],'degraded')
        self.assertTrue(verify(run)['valid'],verify(run))

    def test_cancel_waits_for_inflight_workers_before_sealing(self):
        ready=threading.Barrier(4)
        release=threading.Event()
        def model(settings,role,evidence,candidates=None,**kwargs):
            if kwargs.get('response_kind')=='findings':
                kwargs['on_attempt']()
                ready.wait(timeout=3)
                release.wait(timeout=3)
                context=json.loads(kwargs['messages'][0]['content'])
                return {'findings':[],'tool_requests':[]},{'input_tokens':2,'output_tokens':1}
            return self.response(settings,role,evidence,candidates,**kwargs)
        runner=self.runner(); output=[]
        with patch('agentguard.multi_agent.call_model',side_effect=model):
            thread=threading.Thread(target=lambda:output.append(runner.execute()))
            thread.start(); ready.wait(timeout=3)
            runner.request_cancel()
            self.assertIsNone(runner.r['finished_at'])
            release.set(); thread.join(timeout=5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(output[0]['status'],'cancelled')
        self.assertFalse(any(t['status']=='running' for t in output[0]['collaboration']['tasks']))
        self.assertEqual(output[0]['events'][-1]['kind'],'run_completed')
        self.assertTrue(verify(output[0])['valid'],verify(output[0]))

    def test_audit_rejects_rehashed_claim_or_task_scope_tampering(self):
        run=self.runner('demo').execute()
        changed=deepcopy(run); changed['findings'][0]['summary']='The victim is compromised.'; reseal(changed)
        self.assertFalse(verify(changed)['valid'])
        changed=deepcopy(run); changed['collaboration']['tasks'][0]['evidence_ids'].append('traffic-context'); reseal(changed)
        self.assertFalse(verify(changed)['valid'])
        changed=deepcopy(run); changed['traffic_analysis']['result']['flows'][0]['bytes']+=1; reseal(changed)
        self.assertFalse(verify(changed)['valid'])

    def test_missing_role_scope_causes_visible_planner_fallback(self):
        def model(settings,role,evidence,candidates=None,**kwargs):
            answer,usage=self.response(settings,role,evidence,candidates,**kwargs)
            if kwargs.get('response_kind')=='plan':
                answer['tasks']=[t for t in answer['tasks'] if t['role']!='process']
            return answer,usage
        with patch('agentguard.multi_agent.call_model',side_effect=model):
            run=self.runner().execute()
        self.assertEqual(run['collaboration']['plan']['source'],'fallback')
        self.assertEqual(run['status'],'degraded')
        self.assertEqual(len(run['collaboration']['plan']['tasks']),3)
        self.assertTrue(verify(run)['valid'])

    def test_bounded_selection_discloses_omitted_flows_without_changing_input(self):
        artifact=self.manager.ingest(raw_material(40),'zeek_jsonl','many.jsonl')
        run=TrafficMultiAgentRunner('bbbbbbbbbbbbbbbb',{'mode':'demo'},artifact).execute()
        self.assertEqual(run['coverage']['selected_flows'],24)
        self.assertEqual(run['coverage']['omitted_flows'],16)
        self.assertEqual(len(run['traffic_analysis']['result']['flows']),40)
        self.assertTrue(verify(run)['valid'])

    def test_limits_reject_excessive_budget_calls_and_huge_input(self):
        for kwargs in ({'max_calls':13},{'budget_cny':.51},{'budget_cny':float('nan')},{'deadline_seconds':181}):
            with self.subTest(kwargs=kwargs),self.assertRaises(ValueError): self.runner(**kwargs)
        huge=deepcopy(self.artifact); huge['untrusted_extra']='x'*(1536*1024)
        with self.assertRaises(ValueError): TrafficMultiAgentRunner('bad',{'mode':'demo'},huge)

    def test_missing_metadata_counters_do_not_become_zero_traffic_claims(self):
        row={'ts':1700000000,'id.orig_h':'192.0.2.1','id.orig_p':45000,
             'id.resp_h':'198.51.100.8','id.resp_p':443,'server_name':'example.test','proto':'tcp'}
        artifact=self.manager.ingest(json.dumps(row).encode(),'zeek_jsonl','tls.jsonl')
        run=TrafficMultiAgentRunner('cccccccccccccccc',{'mode':'demo'},artifact).execute()
        connection=next(f for f in run['findings'] if f['rule']=='traffic_connection')
        self.assertIsNone(connection['facts']['packets'])
        self.assertIsNone(connection['facts']['bytes'])
        self.assertIn('未完整提供',connection['summary'])
        self.assertNotIn('0 个包',connection['summary'])
        self.assertTrue(verify(run)['valid'])

    def test_start_is_idempotent_for_same_configuration_and_validates_raw(self):
        class App:
            def __init__(app):
                app.lock=threading.RLock(); app.active=0; app.active_runners={}; app.runs={}; app.settings={}
                app.checkpoint_times={}; app.checkpoint_manifest=set(); app.traffic=self.manager
            def update(app,row,force=False): app.runs[row['id']]=deepcopy(row)
        app=App(); request={'orchestration':ORCHESTRATION,'traffic_analysis_id':self.artifact['id'],'mode':'demo'}
        with patch('agentguard.traffic_agents.threading.Thread') as worker:
            first=start(app,request); second=start(app,request)
        self.assertEqual(first['id'],second['id'])
        self.assertTrue(second['duplicate'])
        self.assertEqual(worker.call_count,1)
        self.assertEqual(app.active,1)
        app.active=0; app.runs[first['id']]['status']='failed'
        with patch('agentguard.traffic_agents.threading.Thread'):
            third=start(app,request)
        self.assertNotEqual(third['id'],first['id'])
        raw=self.manager.root/'raw'/(self.artifact['raw_sha256']+'.bin')
        raw.write_bytes(b'changed')
        with self.assertRaises(ValueError): start(app,request)


if __name__=='__main__': unittest.main()
