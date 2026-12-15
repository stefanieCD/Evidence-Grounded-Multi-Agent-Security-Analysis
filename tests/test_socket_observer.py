"""Real current-user TCP observations and transaction failure tests; zero model fees."""
from copy import deepcopy
import json
import socket
import tempfile
import time
import threading
import urllib.request
import urllib.error
import unittest
from pathlib import Path
from unittest.mock import patch
from agentguard.socket_observer import SocketObserverManager, parse_lsof, validate, executable
from agentguard.server import Application, create_server, private_write
from agentguard.security import digest


def observed():
    row={'src_ip':'127.0.0.1','src_port':50120,'dst_ip':'127.0.0.1','dst_port':45001,'protocol':'TCP',
         'local_processes':[{'pid':123,'name':'test fixture','fd':'4'}]}
    key=digest(sorted((('127.0.0.1',50120),('127.0.0.1',45001))))
    return {key:row}


class SocketObserverTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name).resolve()
        self.app=Application(self.root/'store');self.m=self.app.socket_observer
        self.available=patch('agentguard.socket_observer.executable',return_value='/usr/sbin/lsof')
        self.available.start();self.addCleanup(self.available.stop)
    def tearDown(self):
        for name in ('joint_cases','socket_observer','traffic_capture','traffic','sources','live_cases','public_streams','integrations'):
            getattr(self.app,name).close()
        self.tmp.cleanup()
    def create(self,**extra):
        return self.m.create({'mode':'socket_observation','hosts':['127.0.0.1'],'ports':[45001],**extra})['id']
    def test_endpoint_parser_bidirectional_merge_ipv6_and_filters(self):
        raw=b'p123\0cfixture\0\nf4\0PTCP\0n127.0.0.1:50120->127.0.0.1:45001\0TST=ESTABLISHED\0\nf5\0PTCP\0n127.0.0.1:45001->127.0.0.1:50120\0TST=ESTABLISHED\0\nf6\0PTCP\0n[::1]:45001->[::1]:50121\0TST=ESTABLISHED\0\n'
        rows=parse_lsof(raw,['127.0.0.1'],[45001]);self.assertEqual(len(rows),1)
        self.assertEqual(len(next(iter(rows.values()))['local_processes']),2)
        self.assertEqual(len(parse_lsof(raw,['::1'],[45001])),1)
        self.assertFalse(parse_lsof(raw,[],[45002]))
    def test_invalid_config(self):
        for changes in ({'hosts':[],'ports':[]},{'hosts':['localhost']},{'ports':[True]}, {'protocol':'udp'}, {'duration_seconds':601},{'path':'/tmp/other'}):
            with self.assertRaises(ValueError):validate({'mode':'socket_observation','ports':[45001],**changes})
    @patch('agentguard.socket_observer.observe',return_value=(observed(),False))
    def test_repeated_observation_keeps_same_artifact_and_unknown_counts(self,mock):
        ident=self.create();first=self.m.poll(ident);second=self.m.poll(ident)
        self.assertEqual(first['last_analysis_id'],second['last_analysis_id'])
        self.assertEqual(second['observation_count'],1);self.assertEqual(second['duplicate_observations'],1)
        a=self.app.traffic.get(first['last_analysis_id'],validate_raw=True)
        self.assertEqual(a['format'],'socket_observation');self.assertEqual(a['result']['coverage']['unknown_packet_count_records'],1)
        self.assertEqual(a['result']['coverage']['unknown_byte_count_records'],1)
        self.assertIn('local_processes',a['result']['flows'][0]);self.assertNotIn('records',second)
    def test_closed_then_reopened_is_new_observation(self):
        ident=self.create()
        with patch('agentguard.socket_observer.observe',side_effect=[(observed(),False),({},False),(observed(),False)]):
            self.m.poll(ident);self.m.poll(ident);after=self.m.poll(ident)
        self.assertEqual(after['observation_count'],2)
    def test_partial_visibility_does_not_forget_dedup_keys(self):
        ident=self.create()
        with patch('agentguard.socket_observer.observe',side_effect=[(observed(),False),({},True),(observed(),False)]):
            self.m.poll(ident);self.m.poll(ident);after=self.m.poll(ident)
        self.assertEqual(after['observation_count'],1);self.assertTrue(after['notices'])
    def test_create_and_resume_are_idempotent_at_parallel_limit(self):
        ident=self.create();self.create(ports=[45002]);self.assertEqual(self.create(),ident)
        before=deepcopy(self.m.sessions[ident]);self.m.control(ident,'resume')
        self.assertEqual(before,self.m.sessions[ident])
    def test_deadline_and_pause_do_not_observe(self):
        ident=self.create();self.m.sessions[ident]['deadline']=0
        with patch('agentguard.socket_observer.observe') as mock:self.assertEqual(self.m.poll(ident)['status'],'completed');mock.assert_not_called()
        with self.assertRaises(ValueError):self.m.control(ident,'resume')
    @patch('agentguard.socket_observer.observe',return_value=(observed(),False))
    def test_restart_marks_gap_and_requires_explicit_resume(self,mock):
        ident=self.create();self.m.poll(ident)
        loaded=SocketObserverManager(self.app,private_write)
        self.assertEqual(loaded.sessions[ident]['status'],'attention');self.assertEqual(loaded.sessions[ident]['error_code'],'restart_gap')
        loaded.poll(ident);self.assertEqual(mock.call_count,1)
        loaded.control(ident,'resume');loaded.poll(ident);self.assertEqual(mock.call_count,2)
    @patch('agentguard.socket_observer.observe',return_value=(observed(),False))
    def test_lost_final_commit_reuses_frozen_observation_on_restart(self,mock):
        ident=self.create();count=[0]
        def writer(path,value):
            count[0]+=1
            if count[0]==2:raise OSError('lost final state commit')
            private_write(path,value)
        self.m.write=writer
        with self.assertRaises(OSError):self.m.poll(ident)
        artifacts=list((self.app.traffic.root/'analyses').glob('*.json'));self.assertEqual(len(artifacts),1)
        recovered=SocketObserverManager(self.app,private_write);recovered.control(ident,'resume');result=recovered.poll(ident)
        self.assertEqual(result['observation_count'],1);self.assertEqual(mock.call_count,1)
        self.assertEqual(len(list((self.app.traffic.root/'analyses').glob('*.json'))),1)
        self.assertIsNone(recovered.sessions[ident]['pending'])
    @patch('agentguard.socket_observer.observe',return_value=(observed(),False))
    def test_publish_failure_stop_drains_saved_observations(self,mock):
        ident=self.create()
        with patch.object(self.app.traffic,'ingest',side_effect=OSError('disk failure')):
            self.assertEqual(self.m.poll(ident)['status'],'attention')
        self.assertTrue(self.m.sessions[ident]['pending'])
        stopped=self.m.control(ident,'stop');self.assertEqual(stopped['observation_count'],1)
        self.assertEqual(stopped['status'],'completed');self.assertIsNotNone(stopped['last_analysis_id'])
    def test_damaged_checkpoint_preserved_and_disabled(self):
        ident=self.create();bad=deepcopy(self.m.sessions);bad[ident]['poll_count']='not a counter';private_write(self.m.path,bad)
        before=self.m.path.read_bytes();loaded=SocketObserverManager(self.app,private_write)
        self.assertTrue(loaded.recovery_notices);self.assertEqual(before,self.m.path.read_bytes())
        with self.assertRaises(Exception):loaded.create({'mode':'socket_observation','ports':[45001]})
    @unittest.skipUnless(executable(),'current-user lsof not available')
    def test_real_local_tcp_connection_observed_and_deduplicated(self):
        listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(1)
        client=socket.create_connection(listener.getsockname());peer,_=listener.accept()
        try:
            client.sendall(b'AgentGuard local observation validation');self.assertTrue(peer.recv(100))
            ident=self.create(ports=[listener.getsockname()[1]])
            first=self.m.poll(ident);second=self.m.poll(ident)
            self.assertEqual(first['status'],'running',first.get('error'))
            self.assertEqual(first['observation_count'],1);self.assertEqual(second['last_analysis_id'],first['last_analysis_id'])
            self.assertTrue(self.app.traffic.get(first['last_analysis_id'],validate_raw=True)['audit']['valid'])
        finally:client.close();peer.close();listener.close()


class LiveCaptureHttpTests(unittest.TestCase):
    def test_routes_csrf_and_resource_downloads(self):
        with tempfile.TemporaryDirectory() as tmp:
            server=create_server(Path(tmp)/'store',0);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            base='http://127.0.0.1:'+str(server.server_port)
            try:
                def read(path):
                    with urllib.request.urlopen(base+path) as r:return r.read()
                bootstrap=json.loads(read('/api/bootstrap'))
                captures=json.loads(read('/api/traffic/captures'));self.assertIn('socket_observation_available',captures['capabilities'])
                self.assertIn('watches',json.loads(read('/api/joint-cases')))
                self.assertIn(b'Wireshark',read('/api/collectors/windows-traffic.ps1'))
                self.assertIn(b'AgentJointCases',read('/static/joint-cases.js'))
                body=json.dumps({'mode':'socket_observation','ports':[45001]}).encode()
                req=urllib.request.Request(base+'/api/traffic/captures',data=body,headers={'Content-Type':'application/json'})
                with self.assertRaises(urllib.error.HTTPError) as e:urllib.request.urlopen(req)
                self.assertEqual(e.exception.code,403)
                req.add_header('X-CSRF-Token',bootstrap['csrf_token'])
                with patch('agentguard.socket_observer.executable',return_value='/usr/sbin/lsof'):
                    with urllib.request.urlopen(req) as r:created=json.load(r)
                stop=urllib.request.Request(base+'/api/traffic/captures/'+created['id']+'/stop',data=b'{}',headers={'Content-Type':'application/json','X-CSRF-Token':bootstrap['csrf_token']})
                with urllib.request.urlopen(stop) as r:self.assertEqual(json.load(r)['status'],'completed')
            finally:server.shutdown();server.server_close();thread.join(2)

if __name__=='__main__':unittest.main()
