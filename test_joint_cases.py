"""Joint evidence and crash recovery integration; synthetic fixtures, zero API fees."""
from copy import deepcopy
import json
import os
import socket
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from agentguard.server import Application, private_write
from agentguard.joint_cases import JointCaseManager
from agentguard.traffic_agents import TrafficMultiAgentRunner, verify, previous_review, start, joint_evidence_keys
from agentguard.security import digest, verify_bundle
from tests.test_windows_case import event


def flow(second=0,port=50100,packets=3):
    stamp='2032-06-03T08:00:%02dZ'%second
    return {'timestamp':stamp,'event_type':'flow','flow_id':port,'src_ip':'10.0.0.4','src_port':port,
        'dest_ip':'198.51.100.7','dest_port':443,'proto':'TCP',
        'flow':{'start':stamp,'end':stamp,'pkts_toserver':packets,'pkts_toclient':2,'bytes_toserver':180,'bytes_toclient':140}}


def host(second=0,port=50100,guid='{7aabc123-1234-5678-90ab-cdef12345678}',**other):
    return event(3,second=second,SourceIp='10.0.0.4',SourcePort=str(port),DestinationIp='198.51.100.7',
        DestinationPort='443',Protocol='tcp',Image='C:\\Windows\\fixture.exe',ProcessGuid=guid,**other)


class JointCasesTests(unittest.TestCase):
    def setUp(self):
        self.env=patch.dict(os.environ,{'AGENTGUARD_API_KEY':'','AGENTGUARD_BASE_URL':'','AGENTGUARD_MODEL':''})
        self.env.start(); self.addCleanup(self.env.stop)
        self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name).resolve()
        self.app=Application(self.root/'store')
        self.manager=JointCaseManager(self.app,private_write)
        self.src=self.app.sources.create({'name':'Synthetic joint validation','kind':'http','format':'windows_event'})
        self.sid=self.src['source']['id']; self.token=self.src['ingest_token']
        self.file=self.root/'eve.json'; self.file.write_text('')
        self.feed=self.app.traffic.create_feed({'path':str(self.file),'format':'suricata_eve'})['id']

    def tearDown(self):
        for name in ('joint_cases','traffic_capture','socket_observer','traffic','live_cases','public_streams','sources','integrations'):
            value=getattr(self.app,name,None)
            if value is not None: value.close()
        self.manager.close()
        end=time.time()+3
        while self.app.active and time.time()<end: time.sleep(.01)
        self.tmp.cleanup()

    def watch(self,**extra):
        value=self.manager.create({'traffic_feed_id':self.feed,'windows_source_ids':[self.sid],
            'network_scope':'fixture-network-A','mode':'demo','max_auto_runs':5,**extra})
        return value['watch']

    def push(self,rows,batch='one',sid=None,token=None):
        return self.app.sources.ingest(sid or self.sid,token or self.token,{'batch_id':batch,'events':rows})

    def packets(self,*rows):
        with self.file.open('a') as f:
            f.write(''.join(json.dumps(r)+'\n' for r in rows))
        return self.app.traffic.poll(self.feed)

    def wait(self,wid,count=1):
        for _ in range(300):
            self.manager.tick()
            w=next(w for w in self.manager.list()['watches'] if w['id']==wid)
            if w['status']=='attention': self.fail(w['last_error'])
            done=[c for c in w['cases'] if c['latest_run_id']]
            if done and sum(c['revision'] for c in w['cases'])>=count and not w['active_run_id']:
                return w
            time.sleep(.01)
        self.fail('joint run failed to complete')

    def test_late_log_creates_scoped_case_and_real_background_review(self):
        w=self.watch(); self.packets(flow())
        self.manager.tick()
        before=self.manager.list()['watches'][0]
        self.assertFalse(before['cases']); self.assertEqual(before['stats']['auto_runs'],0)
        receipt=self.push([host()])
        after=self.wait(w['id'])
        self.assertEqual(len(after['cases']),1)
        case=after['cases'][0]; run=self.app.get_run(case['latest_run_id'])
        self.assertEqual(run['status'],'completed')
        self.assertTrue(verify_bundle(run)['valid'],verify_bundle(run))
        self.assertEqual(run['events'][0]['data']['schema_version'],6)
        self.assertEqual(len(run['collaboration']['tasks']),3)
        self.assertEqual(run['metrics']['model_calls'],0)
        self.assertEqual(case['evidence_sources'][0]['windows_analysis_id'],receipt['analysis_id'])
        self.assertEqual(run['joint_context']['windows_source_ids'],[self.sid])
        self.assertTrue(any(e['kind']=='host_correlation' for e in run['evidence']))

    def test_host_first_then_flow_joins_same_case_and_second_delta_rechecks(self):
        w=self.watch(); self.push([host()]); self.packets(flow())
        first=self.wait(w['id']); case=first['cases'][0]; rid=case['latest_run_id']
        self.push([host(second=20,port=50101)],'two'); self.packets(flow(20,50101))
        second=self.wait(w['id'],2)
        self.assertEqual(len(second['cases']),1)
        c=second['cases'][0]; run=self.app.get_run(c['latest_run_id'])
        self.assertEqual(c['id'],case['id']); self.assertEqual(c['revision'],2)
        self.assertEqual(run['joint_context']['previous_review']['run_id'],rid)
        self.assertEqual(len(run['joint_context']['delta_keys']),2)
        self.assertEqual(run['joint_context']['previous_review'],previous_review(self.app.get_run(rid)))
        self.assertTrue(verify_bundle(run)['valid'],verify_bundle(run))

    def test_duplicate_renamed_batches_and_repoll_do_not_repeat_models(self):
        w=self.watch(); self.push([host()]); self.packets(flow())
        self.wait(w['id']); self.push([host()],'same-new-name'); self.packets(flow())
        for _ in range(4): self.manager.tick()
        after=self.manager.list()['watches'][0]
        self.assertEqual(after['stats']['auto_runs'],1)
        self.assertEqual(len(self.app.runs),1)

    def test_unselected_source_and_wrong_port_never_create_case(self):
        other=self.app.sources.create({'name':'isolated-network','kind':'http','format':'windows_event'})
        self.push([host()],sid=other['source']['id'],token=other['ingest_token'])
        self.push([host(port=50102)])
        self.watch(); self.packets(flow()); self.manager.tick()
        w=self.manager.list()['watches'][0]
        self.assertEqual(w['stats']['auto_runs'],0); self.assertFalse(w['cases'])

    def test_out_of_order_new_connection_joins_existing_process(self):
        w=self.watch(); self.push([host(second=30)]); self.packets(flow(30)); self.wait(w['id'])
        self.push([host(second=10,port=50101)],'late'); self.packets(flow(10,50101))
        after=self.wait(w['id'],2)
        self.assertEqual(len(after['cases']),1)
        run=self.app.get_run(after['cases'][0]['latest_run_id'])
        self.assertTrue(any(f['start_time'].startswith('2032-06-03T08:00:10') for f in run['traffic_analysis']['result']['flows']))

    def test_separate_processes_become_separate_cases(self):
        w=self.watch(); self.push([host(),host(port=50101,guid='{different}')]); self.packets(flow(),flow(port=50101))
        after=self.wait(w['id'],2)
        self.assertEqual(len(after['cases']),2)
        for c in after['cases']:
            run=self.app.get_run(c['latest_run_id'])
            self.assertEqual(len(run['joint_context']['flow_ids']),1)
            self.assertTrue(verify_bundle(run)['valid'])

    def test_completed_restart_preserves_keys_and_does_not_redo(self):
        w=self.watch(); self.push([host()]); self.packets(flow()); self.wait(w['id'])
        restored=JointCaseManager(self.app,private_write); restored.tick()
        self.assertFalse(restored.recovery_notices)
        self.assertEqual(restored.list()['watches'][0]['stats']['auto_runs'],1)
        self.assertEqual(len(self.app.runs),1)

    def test_lost_start_reply_preserves_reservation_and_resume_never_retries(self):
        w=self.watch(); self.push([host()]); self.packets(flow())
        with patch('agentguard.traffic_agents.start',side_effect=RuntimeError('connection lost after submit')) as launch:
            self.manager.tick()
        self.assertEqual(launch.call_count,1)
        stopped=self.manager.list()['watches'][0]
        self.assertEqual(stopped['status'],'attention')
        rid=stopped['reserved_run_id']; self.assertTrue(rid)
        restored=JointCaseManager(self.app,private_write)
        self.assertEqual(restored.list()['watches'][0]['status'],'attention')
        restored.control(w['id'],'resume')
        with patch('agentguard.traffic_agents.start') as repeated:
            restored.tick(); restored.tick()
        repeated.assert_not_called()
        self.assertEqual(restored.list()['watches'][0]['stats']['auto_runs'],1)

    def test_restart_finalizes_finished_run_before_inflight_commit(self):
        w=self.watch(); self.push([host()]); self.packets(flow())
        self.manager.tick()
        rid=self.manager.list()['watches'][0]['reserved_run_id']
        for _ in range(200):
            if self.app.get_run(rid).get('finished_at'): break
            time.sleep(.01)
        restored=JointCaseManager(self.app,private_write)
        after=restored.list()['watches'][0]
        self.assertFalse(after['reserved_run_id'])
        self.assertEqual(after['cases'][0]['latest_run_id'],rid)
        self.assertEqual(after['stats']['auto_runs'],1)

    def test_pause_keeps_new_evidence_and_budget_ceiling_stops_dispatch(self):
        w=self.watch(max_auto_runs=1); self.manager.control(w['id'],'pause')
        self.push([host()]); self.packets(flow()); self.manager.tick()
        self.assertEqual(self.manager.list()['watches'][0]['stats']['auto_runs'],0)
        self.manager.control(w['id'],'resume'); after=self.wait(w['id'])
        self.assertEqual(after['status'],'exhausted')
        self.push([host(second=20,port=50101)],'two'); self.packets(flow(20,50101)); self.manager.tick()
        self.assertEqual(len(self.app.runs),1)
        with self.assertRaisesRegex(ValueError,'次数'): self.manager.control(w['id'],'resume')

    def test_corrupted_checkpoint_is_preserved_and_not_recreated(self):
        self.watch(); original='{"schema_version":1,"watches":{"bad":{}}}'
        self.manager.path.write_text(original)
        restored=JointCaseManager(self.app,private_write)
        self.assertTrue(restored.recovery_notices)
        with self.assertRaises(ValueError): restored.create({'traffic_feed_id':self.feed,'windows_source_ids':[self.sid],'network_scope':'A'})
        self.assertEqual(restored.path.read_text(),original)

    def test_resealed_cross_network_context_is_rejected_by_independent_audit(self):
        w=self.watch(); self.push([host()]); self.packets(flow()); after=self.wait(w['id'])
        run=self.app.get_run(after['cases'][0]['latest_run_id'])
        run['joint_context']['network_scope']='different-network'
        self.assertFalse(verify(run)['valid'])
        with self.assertRaisesRegex(ValueError,'网络'):
            TrafficMultiAgentRunner('1'*16,{'mode':'demo'},run['traffic_analysis'],joint_context=run['joint_context'])

    def test_prior_review_questions_flow_to_all_contexts_and_cannot_be_forged(self):
        w=self.watch(); self.push([host()]); self.packets(flow()); after=self.wait(w['id'])
        first=self.app.get_run(after['cases'][0]['latest_run_id'])
        context=deepcopy(first['joint_context']); context.update(revision=2,delta_keys=first['joint_context']['delta_keys'],previous_review=previous_review(first))
        context['previous_review']['questions']=[{'role':'critic','reason':'核查时钟偏差是否改变关联'}]
        runner=TrafficMultiAgentRunner('1'*16,{'mode':'demo'},first['traffic_analysis'],joint_context=context)
        runner._prepare_input()
        self.assertEqual(runner._planning_context()['joint_case_followup']['previous_review']['questions'],context['previous_review']['questions'])
        self.assertEqual(runner._review_context([],False)['joint_case_followup']['previous_review'],context['previous_review'])
        with self.assertRaisesRegex(ValueError,'复核记录'):
            start(self.app,{'orchestration':'traffic_multi_agent_v1','mode':'demo','traffic_analysis_id':first['traffic_analysis']['id']},run_id='2'*16,joint_context=context)

    def test_existing_windows_case_is_linked_by_original_record_identity(self):
        w=self.watch(); receipt=self.push([host()])
        rid=self.app.start_run({'orchestration':'windows_multi_agent_v1','analysis_id':receipt['analysis_id'],
            'hayabusa_mode':'skip','mode':'demo'})['id']
        for _ in range(300):
            if self.app.get_run(rid).get('finished_at'): break
            time.sleep(.01)
        existing=self.app.get_run(rid)
        self.assertTrue(verify_bundle(existing)['valid'],verify_bundle(existing))
        self.packets(flow()); after=self.wait(w['id'])
        self.assertIn(rid,after['cases'][0]['windows_run_ids'])
        run=self.app.get_run(after['cases'][0]['latest_run_id'])
        self.assertIn(rid,run['joint_context']['windows_run_ids'])

    def test_reserved_identity_is_never_restarted_after_failed_checkpoint(self):
        w=self.watch(); self.push([host()]); self.packets(flow()); after=self.wait(w['id'])
        run=self.app.get_run(after['cases'][0]['latest_run_id'])
        rid=run['id']
        # Use the exact original request encoded in the sealed metadata. A
        # deterministic reservation is terminal even if execution later failed.
        payload={'orchestration':'traffic_multi_agent_v1','traffic_analysis_id':run['traffic_analysis']['id'],
            'mode':run['mode'],'objective':run['objective'],
            **{k:run['execution_limits'][k] for k in ('max_parallel','max_calls','budget_cny','deadline_seconds')}}
        payload.pop('max_tasks',None); payload.pop('max_rechecks',None)
        with self.app.lock:
            self.app.runs[rid]['status']='failed'
        with patch('agentguard.traffic_agents.threading.Thread') as thread:
            result=start(self.app,payload,run_id=rid,joint_context=run['joint_context'])
        self.assertTrue(result['duplicate']); self.assertEqual(result['id'],rid)
        thread.assert_not_called()

    def test_recovery_rejects_altered_request_budget_without_overwriting_state(self):
        self.watch()
        state=json.loads(self.manager.path.read_text())
        watch=next(iter(state['watches'].values()))
        watch['request']['budget_cny']=100
        original=json.dumps(state)
        self.manager.path.write_text(original)
        restored=JointCaseManager(self.app,private_write)
        self.assertTrue(restored.recovery_notices)
        self.assertEqual(restored.path.read_text(),original)

    def test_busy_process_evidence_is_paged_without_silent_dropping(self):
        w=self.watch(); self.push([host(port=50100+i) for i in range(13)])
        self.packets(*(flow(port=50100+i) for i in range(13)))
        after=self.wait(w['id'],2)
        self.assertEqual(len(after['cases']),1)
        self.assertEqual(after['cases'][0]['correlation_count'],13)
        self.assertEqual(after['cases'][0]['pending_revisions'],0)
        runs=[r for r in self.app.runs.values() if r.get('joint_context')]
        self.assertEqual(len(runs),2)
        self.assertEqual(sorted(len(r['joint_context']['correlation_ids']) for r in runs),[1,12])
        self.assertTrue(all(verify_bundle(r)['valid'] for r in runs))

    def test_joint_delta_must_recompute_from_selected_raw_evidence(self):
        w=self.watch(); self.push([host()]); self.packets(flow()); after=self.wait(w['id'])
        run=self.app.get_run(after['cases'][0]['latest_run_id'])
        context=deepcopy(run['joint_context']); context['delta_keys']=['host:'+'f'*64]
        with self.assertRaisesRegex(ValueError,'增量指纹'):
            TrafficMultiAgentRunner('1'*16,{'mode':'demo'},run['traffic_analysis'],joint_context=context)

    def test_typed_pre_call_busy_backpressure_requeues_without_consuming_delta(self):
        from agentguard.traffic_agents import TrafficBusy
        w=self.watch(); self.push([host()]); self.packets(flow())
        with patch('agentguard.traffic_agents.start',side_effect=TrafficBusy('slots full',409)):
            self.manager.tick()
        state=self.manager.list()['watches'][0]
        self.assertEqual(state['status'],'active')
        self.assertEqual(state['stats']['auto_runs'],0)
        self.assertEqual(state['cases'][0]['pending_revisions'],1)
        self.assertEqual(state['cases'][0]['dedup_keys'],0)
        after=self.wait(w['id'])
        self.assertEqual(after['stats']['auto_runs'],1)

    def test_uncommitted_windows_analysis_never_enters_joint_case(self):
        w=self.watch()
        writer=self.app.sources.writer
        def fail_commit(path,value):
            if path.name==self.sid+'.json':
                raise OSError('simulated source receipt persistence failure')
            return writer(path,value)
        with patch.object(self.app.sources,'writer',side_effect=fail_commit):
            with self.assertRaises(OSError): self.push([host()])
        orphan_ids={p.stem for p in (self.app.data_dir/'analyses').glob('*.json')}
        self.assertTrue(orphan_ids)
        self.assertIsNone(self.app.sources.get(self.sid)['last_analysis_id'])
        self.packets(flow()); self.manager.tick()
        before=self.manager.list()['watches'][0]
        self.assertFalse(before['cases']); self.assertEqual(before['stats']['auto_runs'],0)
        receipt=self.push([host()])
        after=self.wait(w['id'])
        source=after['cases'][0]['evidence_sources'][0]['windows_analysis_id']
        self.assertEqual(source,receipt['analysis_id'])
        self.assertNotIn(source,orphan_ids)

    def test_invalid_process_guid_never_joins_different_connections(self):
        w=self.watch(); self.push([host(guid='null'),host(port=50101,guid='null')])
        self.packets(flow(),flow(port=50101))
        after=self.wait(w['id'],2)
        self.assertEqual(len(after['cases']),2)
        self.assertTrue(all(c['revision']==1 for c in after['cases']))

    def test_pause_resume_cannot_clear_reservation_during_start_handoff(self):
        w=self.watch(); self.push([host()]); self.packets(flow())
        def controlled_start(*args,**kwargs):
            self.manager.control(w['id'],'pause')
            with self.assertRaisesRegex(ValueError,'已预留'):
                self.manager.control(w['id'],'resume')
            return start(*args,**kwargs)
        with patch('agentguard.traffic_agents.start',side_effect=controlled_start):
            self.manager.tick()
        after=self.wait(w['id'])
        self.assertEqual(after['status'],'paused')
        self.assertEqual(after['stats']['auto_runs'],1)
        self.assertIsNotNone(after['cases'][0]['latest_run_id'])
        self.manager.control(w['id'],'resume'); self.manager.tick()
        self.assertEqual(len(self.app.runs),1)

    def test_pcap_raw_record_keys_distinguish_same_statistics_and_survive_rebatch(self):
        from agentguard.traffic_engine import dpkt
        from agentguard.traffic_capture import read_pcap_batch
        from tests.test_traffic_capture import pcap_header, packet
        def frame(data):
            tcp=dpkt.tcp.TCP(sport=50100,dport=443,seq=10,flags=dpkt.tcp.TH_ACK,data=data)
            ip=dpkt.ip.IP(src=socket.inet_aton('10.0.0.4'),dst=socket.inet_aton('198.51.100.7'),p=6,data=tcp)
            ip.len=len(ip)
            return bytes(dpkt.ethernet.Ethernet(src=b'\x01'*6,dst=b'\x02'*6,type=0x800,data=ip))
        path=self.root/'same-statistics.pcap'
        path.write_bytes(pcap_header()+packet(frame(b'A'))+packet(frame(b'B')))
        first=read_pcap_batch(str(path),max_packets=1)
        second=read_pcap_batch(str(path),first['cursor'],max_packets=1)
        whole=read_pcap_batch(str(path),max_packets=2)
        def analyze(batch):
            return self.app.traffic.ingest(batch['raw'],'pcap','test.pcap',
                source={'kind':'continuous_pcap','record_map':batch['records']})
        a,b,combined=analyze(first),analyze(second),analyze(whole)
        af,bf=a['result']['flows'][0],b['result']['flows'][0]
        # Payload bytes are intentionally omitted from flow metadata. Before the
        # record-map fix, these different packets collapsed to one aggregate key.
        self.assertEqual({k:v for k,v in af.items() if k!='id'},{k:v for k,v in bf.items() if k!='id'})
        ka=joint_evidence_keys(a,[af],[]); kb=joint_evidence_keys(b,[bf],[])
        self.assertNotEqual(ka,kb)
        self.assertEqual(ka,['flow-record:'+first['records'][0]['record_sha256']])
        self.assertEqual(second['records'][0]['packet_index'],2)
        self.assertEqual(second['records'][0]['analysis_packet'],1)
        self.assertEqual(joint_evidence_keys(combined,combined['result']['flows'],[]),sorted(ka+kb))
        replay=analyze(read_pcap_batch(str(path),max_packets=1))
        self.assertEqual(joint_evidence_keys(replay,replay['result']['flows'],[]),ka)
        reordered=deepcopy(combined)
        reordered['source']['record_map'].reverse()
        first_only={**combined['result']['flows'][0],'source_records':[1]}
        self.assertEqual(joint_evidence_keys(reordered,[first_only],[]),ka)
        # Exercise the real PCAP cursor -> scoped case -> background review
        # path too. The second equal-statistics packet is a new evidence page;
        # retransmitting the same complete record must not trigger a third run.
        record=host(); record['TimeCreated']='2023-11-14T22:13:20.000100Z'
        self.push([record])
        capture=self.app.traffic_capture.create({'mode':'pcap_tail','path':str(path),
            'start_position':'beginning','batch_packets':1,'packet_limit':10})['id']
        watch=self.manager.create({'capture_id':capture,'windows_source_ids':[self.sid],
            'network_scope':'synthetic-packet-fixture','mode':'demo'})['watch']
        self.app.traffic_capture.poll(capture)
        first_case=self.wait(watch['id'])['cases'][0]
        self.app.traffic_capture.poll(capture)
        next_watch=self.wait(watch['id'],2)
        self.assertEqual(len(next_watch['cases']),1)
        self.assertEqual(next_watch['cases'][0]['id'],first_case['id'])
        self.assertEqual(next_watch['cases'][0]['revision'],2)
        with path.open('ab') as output:
            output.write(first['raw'][24:])
        self.app.traffic_capture.poll(capture)
        self.manager.tick(); self.manager.tick()
        self.assertEqual(self.manager.list()['watches'][0]['stats']['auto_runs'],2)

    def test_pcap_record_timestamp_is_part_of_incremental_identity(self):
        from agentguard.traffic_capture import read_pcap_batch
        from tests.test_traffic_capture import pcap_header, packet
        path=self.root/'timestamp-keys.pcap'
        path.write_bytes(pcap_header()+packet(b'equal bytes',seconds=1700000000)+packet(b'equal bytes',seconds=1700000001))
        batch=read_pcap_batch(str(path))
        rows=batch['records']
        self.assertNotEqual(rows[0]['record_sha256'],rows[1]['record_sha256'])
        value={'source':{'record_map':rows}}
        self.assertNotEqual(joint_evidence_keys(value,[{'source_records':[1]}],[]),joint_evidence_keys(value,[{'source_records':[2]}],[]))

    def test_socket_observation_ids_already_preserve_per_observation_identity(self):
        def observation(ident):
            return {'kind':'socket_observation','observation_id':ident,'observed_at':'2032-06-03T08:00:00Z',
                'src_ip':'10.0.0.4','src_port':50100,'dst_ip':'198.51.100.7','dst_port':443,'protocol':'TCP',
                'local_processes':[{'pid':123,'name':'fixture','fd':'10'}]}
        def analyze(rows):
            raw=('\n'.join(json.dumps(r) for r in rows)+'\n').encode()
            return self.app.traffic.ingest(raw,'socket_observation','test-sockets.jsonl',source={'kind':'socket_observation'})
        a=analyze([observation('a'*64)]); b=analyze([observation('b'*64)])
        combined=analyze([observation('a'*64),observation('b'*64)])
        ka=joint_evidence_keys(a,a['result']['flows'],[]); kb=joint_evidence_keys(b,b['result']['flows'],[])
        self.assertNotEqual(ka,kb)
        self.assertEqual(joint_evidence_keys(combined,combined['result']['flows'],[]),sorted(ka+kb))
        self.assertEqual(joint_evidence_keys(analyze([observation('a'*64)]),a['result']['flows'],[]),ka)

    def test_incomplete_packet_source_mapping_fails_closed(self):
        value={'source':{'record_map':[{'analysis_packet':1,'packet_index':9,'record_sha256':'a'*64}]}}
        with self.assertRaisesRegex(ValueError,'未覆盖'):
            joint_evidence_keys(value,[{'source_records':[1,2]}],[])
        value['source']['record_map'].append({'analysis_packet':1,'packet_index':10,'record_sha256':'b'*64})
        with self.assertRaisesRegex(ValueError,'重复'):
            joint_evidence_keys(value,[{'source_records':[1]}],[])

    def test_no_raw_windows_or_packet_payload_in_joint_model_context(self):
        w=self.watch(); self.push([host()]); self.packets(flow()); after=self.wait(w['id'])
        run=self.app.get_run(after['cases'][0]['latest_run_id'])
        runner=TrafficMultiAgentRunner('1'*16,{'mode':'demo'},run['traffic_analysis'],joint_context=run['joint_context'])
        runner._prepare_input()
        context=runner._review_context([],True)
        self.assertNotIn('"raw":',json.dumps(context))
        self.assertNotIn('"source_record":',json.dumps(context))
        self.assertNotIn('"source_records":',json.dumps(context))

if __name__=='__main__': unittest.main()
