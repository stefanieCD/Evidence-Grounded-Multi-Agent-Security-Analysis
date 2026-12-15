"""Local HTTP boundary and authentic paired-data acceptance; no paid API."""
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
import urllib.request
from unittest.mock import patch

from agentguard.server import create_server
from agentguard.security import verify_bundle


class PairedAPITests(unittest.TestCase):
    def setUp(self):
        self.env=patch.dict(os.environ,{'AGENTGUARD_API_KEY':'','AGENTGUARD_MODEL':'','AGENTGUARD_BASE_URL':''})
        self.env.start();self.addCleanup(self.env.stop)
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name).resolve()
        self.server=create_server(self.root/'store',0)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.base='http://127.0.0.1:'+str(self.server.server_port)
        self.token=self.get('/api/bootstrap')['csrf_token']

    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join(3);self.tmp.cleanup()

    def get(self,path):
        with urllib.request.urlopen(self.base+path,timeout=5) as response:return json.load(response)

    def post(self,path,data,token=True):
        headers={'Content-Type':'application/json'}
        if token:headers['X-CSRF-Token']=self.token
        request=urllib.request.Request(self.base+path,json.dumps(data).encode(),headers,method='POST')
        with urllib.request.urlopen(request,timeout=10) as response:return json.load(response)

    def test_csrf_and_durable_idempotence_no_secret_export(self):
        args={'dataset_id':'botsv1-wscript-tcp','mode':'demo','batch_interval_seconds':60,'max_auto_runs':2}
        with self.assertRaises(urllib.error.HTTPError) as error:self.post('/api/paired-replays',args,False)
        self.assertEqual(error.exception.code,403)
        a=self.post('/api/paired-replays',args)
        self.assertNotEqual(a['session']['status'],'attention',a)
        b=self.post('/api/paired-replays',args)
        self.assertTrue(b['duplicate']);self.assertEqual(a['session']['id'],b['session']['id'])
        state=self.get('/api/paired-replays');self.assertEqual(len(state['sessions']),1)
        raw=json.dumps(state)
        for secret in ('source_token','ingest_token','api_key'):self.assertNotIn(secret,raw)
        sid=a['session']['id']
        self.assertEqual(self.post('/api/paired-replays/'+sid+'/pause',{})['session']['status'],'paused')
        with self.assertRaises(urllib.error.HTTPError):self.post('/api/paired-replays/'+sid+'/resume',{'reset':True})

    def test_real_original_data_completes_two_revisions_without_paid_calls(self):
        a=self.post('/api/paired-replays',{'dataset_id':'botsv1-wscript-tcp','mode':'demo','batch_interval_seconds':1,'max_auto_runs':3})['session']
        until=time.monotonic()+25
        while time.monotonic()<until:
            s=self.get('/api/paired-replays')['sessions'][0]
            self.assertNotEqual(s['status'],'attention',s.get('last_error'))
            if s['status']=='completed':break
            time.sleep(.1)
        self.assertEqual(s['status'],'completed',s)
        self.assertEqual((s['windows_delivered'],s['traffic_delivered'],s['auto_runs'],s['case_count']),(6,2,2,1))
        watch=next(w for w in self.get('/api/joint-cases')['watches'] if w['id']==a['watch_id'])
        self.assertEqual(watch['cases'][0]['revision'],2)
        run=self.server.app.get_run(watch['cases'][0]['latest_run_id'])
        self.assertTrue(verify_bundle(run)['valid']);self.assertIsNotNone(run['joint_context']['previous_review'])
        self.assertEqual(run['metrics']['model_calls'],0)
        self.assertTrue(all(f['start_time'].startswith('2016-08-24') for f in run['traffic_analysis']['result']['flows']))
        self.assertEqual(run['traffic_analysis']['source']['kind'],'public_paired_capture')
        # Reverse-order retransmission of actual original telemetry must not
        # consume the still available third review slot.
        from agentguard.paired_data import load_dataset
        loaded=load_dataset('botsv1-wscript-tcp')
        private=self.server.app.paired_replays.state['sessions'][s['id']]
        rows=list(reversed(loaded['windows']))
        self.server.app.sources.ingest_public(s['source_id'],private['source_token'],
            {'batch_id':'retransmit-originals-reversed','events':[r['event'] for r in rows]},
            [r['origin'] for r in rows],loaded['metadata'])
        with Path(private['path']).open('a') as stream:
            stream.write(''.join(r['raw']+'\n' for r in reversed(loaded['traffic'])))
        feed=self.server.app.traffic.poll(s['feed_id'])
        for _ in range(3):self.server.app.joint_cases.tick()
        w=next(w for w in self.get('/api/joint-cases')['watches'] if w['id']==a['watch_id'])
        self.assertEqual(w['status'],'active');self.assertEqual(w['stats']['auto_runs'],2)
        self.assertEqual(feed['duplicate_records'],2)
        self.assertEqual(self.server.app.sources.get(s['source_id'])['stats']['duplicate_records'],6)


if __name__=='__main__':unittest.main()
