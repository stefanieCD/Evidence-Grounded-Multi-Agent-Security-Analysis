"""Actual file, HTTP, restart and tuple/time evidence tests; no model charges."""
import base64
from copy import deepcopy
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.request
from unittest.mock import patch

from agentguard.server import Application, create_server, private_write, verify_artifact
from agentguard.traffic import TrafficManager, verify_analysis, KEYS
from agentguard.traffic_engine import load_sample
from agentguard.batch import AnalysisRunner
from agentguard.security import digest


def eve(timestamp='2026-10-23T08:00:00Z', fid=1, port=443):
    return {'timestamp':timestamp,'event_type':'flow','flow_id':fid,'src_ip':'10.0.0.4','src_port':50100,
            'dest_ip':'198.51.100.7','dest_port':port,'proto':'TCP',
            'flow':{'start':timestamp,'end':timestamp,'pkts_toserver':3,'pkts_toclient':2,'bytes_toserver':180,'bytes_toclient':140}}


def raw(*rows):
    return ('\n'.join(json.dumps(row) for row in rows)+'\n').encode()


class TrafficStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name).resolve()
        self.app=Application(self.root/'store')
        self.manager=self.app.traffic

    def tearDown(self):
        self.manager.close()
        self.app.sources.close()
        self.app.live_cases.close()
        self.app.public_streams.close()
        self.app.integrations.close()
        self.temp.cleanup()

    def host(self, **changes):
        fields={'EventID':3,'SourceIp':'10.0.0.4','SourcePort':'50100','DestinationIp':'198.51.100.7',
                'DestinationPort':'443','Protocol':'tcp','Image':'C:\\Windows\\test.exe','ProcessGuid':'{test}'}
        fields.update(changes.pop('fields',{}))
        row={'product':'windows','service':'sysmon','timestamp':'2026-10-23T08:00:03Z','host':'fixture-host','fields':fields,'message':'Synthetic correlation test'}
        row.update(changes)
        value=AnalysisRunner(digest(row)[:16],{'text':json.dumps(row),'format':'jsonl','filename':'fixture.jsonl'}).execute()
        self.app.save_source_analysis(value)
        return value

    def test_public_packet_input_and_idempotency(self):
        sample=load_sample('dpkt-http')
        value=self.manager.ingest(sample['raw'],'pcap','http.pcap')
        self.assertTrue(verify_artifact(value)['valid'])
        self.assertEqual(43,value['result']['overview']['packet_count'])
        self.assertEqual(value['id'],self.manager.ingest(sample['raw'],'pcap','http.pcap')['id'])
        self.assertEqual(value,self.manager.get(value['id'],validate_raw=True))

    def test_exact_tuple_time_and_immutable_context_revision(self):
        before=self.manager.ingest(raw(eve()),'suricata_eve','eve.json')
        self.assertFalse(before['correlations'])
        source=self.host()
        after=self.manager.refresh(before['id'])
        self.assertEqual(before['id'],after['parent_id'])
        self.assertEqual(source['id'],after['correlations'][0]['analysis_id'])
        self.assertEqual(3,after['correlations'][0]['delta_seconds'])
        self.assertTrue(verify_analysis(after)['valid'])
        self.assertEqual([],self.manager.get(before['id'])['correlations'])

    def test_shared_ip_wrong_port_or_stale_time_never_correlate(self):
        self.host(fields={'SourcePort':'50101'})
        self.host(timestamp='2026-10-23T08:03:00Z')
        value=self.manager.ingest(raw(eve()),'suricata_eve','eve.json')
        self.assertFalse(value['correlations'])

    def test_correlations_accept_reverse_tuple_and_dedup_rolling_logs(self):
        self.host(fields={'SourceIp':'198.51.100.7','SourcePort':'443','DestinationIp':'10.0.0.4','DestinationPort':'50100'})
        value=self.manager.ingest(raw(eve()),'suricata_eve','eve.json')
        self.assertEqual(1,len(value['correlations']))

    def test_resealed_forged_process_field_rejected(self):
        self.host()
        value=self.manager.ingest(raw(eve()),'suricata_eve','eve.json')
        value['correlations'][0]['process_image']='forged.exe'
        value['events'][-1]['data']['result_digest']=digest({k:value[k] for k in KEYS})
        value['events'][-1]['hash']=digest({k:v for k,v in value['events'][-1].items() if k!='hash'})
        self.assertFalse(verify_analysis(value)['valid'])

    def test_raw_corruption_detected_before_agent_consumption(self):
        value=self.manager.ingest(raw(eve()),'suricata_eve','eve.json')
        blob=self.manager.root/'raw'/(value['raw_sha256']+'.bin')
        blob.write_bytes(b'X'*value['raw_bytes'])
        with self.assertRaisesRegex(ValueError,'摘要'):
            self.manager.get(value['id'],validate_raw=True)

    def test_resealed_wrong_log_batch_membership_rejected_before_run(self):
        self.host()
        other=self.host(fields={'SourcePort':'50000'})
        value=self.manager.ingest(raw(eve()),'suricata_eve','eve.json')
        row=value['correlations'][0]
        row.update(analysis_id=other['id'],source_sha256=other['provenance']['input_sha256'],source_seal=other['events'][-1]['hash'])
        value['events'][-1]['data']['result_digest']=digest({k:value[k] for k in KEYS})
        value['events'][-1]['hash']=digest({k:v for k,v in value['events'][-1].items() if k!='hash'})
        private_write(self.manager.root/'analyses'/(value['id']+'.json'),value)
        with self.assertRaisesRegex(ValueError,'不属于'):
            self.manager.get(value['id'],validate_raw=True)

    def test_corrupt_feed_checkpoint_is_preserved_and_recovery_blocked(self):
        original='{"bad":{"status":"active"}}'
        path=self.manager.root/'feeds.json'
        path.write_text(original)
        restored=TrafficManager(self.app,private_write)
        self.assertTrue(restored.list()['recovery_notices'])
        with self.assertRaisesRegex(ValueError,'无法校验'):
            restored.create_feed({'path':str(self.root/'eve.json'),'format':'suricata_eve'})
        self.assertEqual(original,path.read_text())

    def feed(self, content):
        path=self.root/'eve.json'
        path.write_bytes(content)
        f=self.manager.create_feed({'path':str(path),'format':'suricata_eve'})
        return path,f['id']

    def test_continuous_partial_duplicate_out_of_order_and_restart(self):
        row=eve()
        path,fid=self.feed(raw(row)+b'{"timestamp":')
        first=self.manager.poll(fid)
        self.assertEqual(1,first['accepted_records'])
        self.assertGreater(first['pending_bytes'],0)
        # Finish exactly the pending JSON line, add a duplicate and an earlier flow.
        earlier=eve('2026-10-23T07:59:00Z',2)
        with path.open('ab') as f:
            f.write(json.dumps(row).encode()[len(b'{"timestamp":'):]+b'\n'+raw(earlier))
        restored=TrafficManager(self.app,private_write)
        second=restored.poll(fid)
        self.assertEqual(2,second['accepted_records'])
        self.assertEqual(1,second['duplicate_records'])
        self.assertEqual(0,second['pending_bytes'])
        result=restored.get(second['last_analysis_id'])
        self.assertEqual(2,result['result']['overview']['flow_count'])
        self.assertTrue(result['source']['record_map'])
        self.assertEqual(second['last_analysis_id'],restored.poll(fid)['last_analysis_id'])

    def test_missing_file_recovery_no_cursor_advance(self):
        path,fid=self.feed(raw(eve()))
        original=deepcopy(self.manager.feeds[fid]['cursor'])
        relocated=path.with_suffix('.away')
        path.rename(relocated)
        self.assertIsNotNone(self.manager.poll(fid)['error'])
        self.assertEqual(original,self.manager.feeds[fid]['cursor'])
        relocated.rename(path)
        self.assertEqual(1,self.manager.poll(fid)['accepted_records'])

    def test_lost_cursor_commit_replays_same_artifact_and_no_model_call(self):
        path,fid=self.feed(raw(eve()))
        writer=self.manager.write
        def fail_cursor(path,value):
            if Path(path).name=='feeds.json':
                raise OSError('simulated power loss')
            writer(path,value)
        with patch.object(self.manager,'write',side_effect=fail_cursor):
            with self.assertRaises(OSError):
                self.manager.poll(fid)
        self.assertEqual(0,self.manager.feeds[fid]['accepted_records'])
        artifacts=list((self.manager.root/'analyses').glob('*.json'))
        resumed=TrafficManager(self.app,private_write)
        self.assertEqual(artifacts[0].stem,resumed.poll(fid)['last_analysis_id'])
        self.assertEqual(1,len(list((self.manager.root/'analyses').glob('*.json'))))
        self.assertFalse(self.app.runs)

    def test_copy_truncate_dedup_and_coverage_notice(self):
        path,fid=self.feed(raw(eve(),eve(fid=2)))
        self.manager.poll(fid)
        path.write_bytes(raw(eve()))
        result=self.manager.poll(fid)
        self.assertEqual(2,result['accepted_records'])
        self.assertEqual(1,result['duplicate_records'])
        self.assertTrue(any(n.get('coverage_gap_possible') for n in result['notices']))

    def test_pause_and_private_path(self):
        path,fid=self.feed(raw(eve()))
        self.manager.control(fid,'pause')
        self.assertEqual(0,self.manager.poll(fid)['accepted_records'])
        self.manager.control(fid,'resume')
        self.assertEqual(1,self.manager.poll(fid)['accepted_records'])
        with self.assertRaises(ValueError):
            self.manager.create_feed({'path':str(self.root/'store'/'settings.json'),'format':'suricata_eve'})

    def test_relative_application_data_directory_allows_public_feed(self):
        self.app.data_dir=Path(os.path.relpath(self.app.data_dir,Path.cwd()))
        path,fid=self.feed(raw(eve()))
        self.assertEqual(1,self.manager.poll(fid)['accepted_records'])


class TrafficHTTPTests(unittest.TestCase):
    def test_actual_http_upload_sample_list_export_and_csrf(self):
        with tempfile.TemporaryDirectory() as temp:
            server=create_server(temp,0)
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            base='http://127.0.0.1:'+str(server.server_port)
            def call(path,data=None,token=None):
                headers={'Content-Type':'application/json','X-CSRF-Token':token or server.app.token}
                request=urllib.request.Request(base+path,data=json.dumps(data).encode() if data is not None else None,headers=headers)
                with urllib.request.urlopen(request,timeout=20) as response:
                    return json.load(response)
            try:
                with self.assertRaises(urllib.error.HTTPError) as failure:
                    call('/api/traffic/samples/dpkt-http/analyze',{},'wrong')
                self.assertEqual(403,failure.exception.code)
                self.assertEqual(3,len(call('/api/traffic/samples')['samples']))
                value=call('/api/traffic/analyze',{'format':'suricata_eve','filename':'eve.json','content_base64':base64.b64encode(raw(eve())).decode()})
                self.assertTrue(value['audit']['valid'])
                self.assertEqual(1,len(call('/api/traffic')['analyses']))
                exported=call('/api/traffic/analyses/'+value['id']+'/export')
                self.assertTrue(call('/api/verify',{'bundle':exported})['valid'])
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)


if __name__=='__main__':
    unittest.main()
