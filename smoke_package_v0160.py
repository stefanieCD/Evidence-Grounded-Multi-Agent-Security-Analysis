"""Actual v0.16 zipapp acceptance: bounded capture, joint cases, zero API fees.

Uses an unchanged public dpkt PCAP for packet acquisition, plus separately
labelled synthetic tuple/time fixtures for host/flow case mechanics. Never
claims that those fixtures were captured on a physical Windows host. The child
server blocks every outbound connection and contains no real credentials.
"""
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile

import smoke_package_v0120 as baseline

ROOT=Path(__file__).resolve().parents[1]
APP=ROOT/'output/协证卫士_v0.16.0.pyz'
REPORT=ROOT/'output/v0.16.0/package-realtime-validation.json'


def synthetic_packet(port=50100,second=0):
    """Clearly synthetic functional fixture; addresses are documentation space."""
    import datetime
    stamp=int(datetime.datetime(2032,6,3,8,0,second,tzinfo=datetime.timezone.utc).timestamp())
    ethernet=bytes.fromhex('00112233445566778899aabb0800')
    ipv4=struct.pack('!BBHHHBBH4s4s',0x45,0,40,1,0,64,6,0,socket.inet_aton('10.0.0.4'),socket.inet_aton('198.51.100.7'))
    tcp=struct.pack('!HHIIHHHH',port,443,1,1,0x5010,4096,0,0)
    raw=ethernet+ipv4+tcp
    return struct.pack('<IIII',stamp,0,len(raw),len(raw))+raw


def host_event(port=50100,second=0):
    return {'EventID':3,'Provider_Name':'Microsoft-Windows-Sysmon','Channel':'Microsoft-Windows-Sysmon/Operational',
            'Computer':'synthetic-package-fixture','TimeCreated':'2032-06-03T08:00:%02dZ'%second,'EventRecordID':10+second,
            'EventData':{'SourceIp':'10.0.0.4','SourcePort':str(port),'DestinationIp':'198.51.100.7',
                         'DestinationPort':'443','Protocol':'tcp','Image':'C:\\Fixture\\connection.exe',
                         'ProcessGuid':'{7aabc123-1234-5678-90ab-cdef12345678}'}}


def main():
    baseline.APP=APP
    baseline.EXPECTED_VERSION='0.16.0'
    baseline.REPORT=ROOT/'output/v0.16.0/package-validation.json'
    baseline.main()
    checks=[]
    def check(name,condition):
        if not condition:raise AssertionError(name)
        checks.append(name)
    with zipfile.ZipFile(APP) as archive:
        names=set(archive.namelist())
        expected=('traffic_capture.py','socket_observer.py','joint_cases.py','traffic.py','traffic_agents.py',
                  'static/joint-cases.js','static/joint-cases.css','collectors/windows-traffic.ps1',
                  'third_party/dpkt/LICENSE','public_traffic/manifest.json')
        check('new_capture_case_ui_and_windows_resources_packaged',all('agentguard/'+n in names for n in expected))
        check('private_capture_and_credentials_excluded',not any('.data/' in n or 'traffic-captures/' in n or n.endswith('settings.json') for n in names))
        manifest=json.loads(archive.read('agentguard/public_traffic/manifest.json'))
        meta=next(x for x in manifest['samples'] if x['id']=='dpkt-http')
        public_raw=archive.read('agentguard/public_traffic/'+meta['path'])
        check('public_pcap_original_sha256',hashlib.sha256(public_raw).hexdigest()==meta['sha256'])
    with tempfile.TemporaryDirectory(prefix='agentguard-v0160-') as temp:
        root=Path(temp).resolve()
        data=root/'store';data.mkdir()
        errors=root/'server-stderr.log';network_log=root/'blocked-network.jsonl'
        public_path=root/'public-http.pcap';public_path.write_bytes(public_raw[:24])
        fixture_path=root/'synthetic-joint.pcap'
        fixture_header=b'\xd4\xc3\xb2\xa1'+struct.pack('<HHIIII',2,4,0,0,256,1)
        fixture_path.write_bytes(fixture_header)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
        base='http://127.0.0.1:'+str(port)
        environment={k:v for k,v in os.environ.items() if not k.startswith('AGENTGUARD_')}
        environment['PACKAGE_SMOKE_NETWORK_LOG']=str(network_log)
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        process=None;boot=None
        def get(path,raw=False):
            with opener.open(base+path,timeout=30) as response:
                return response.read() if raw else json.load(response)
        def post(path,body,token=None):
            headers={'Content-Type':'application/json'}
            if token is None:headers['X-CSRF-Token']=boot['csrf_token']
            else:headers['Authorization']='Bearer '+token
            request=urllib.request.Request(base+path,json.dumps(body).encode(),headers,method='POST')
            with opener.open(request,timeout=45) as response:return json.load(response)
        def stop():
            nonlocal process
            if process is not None:
                process.terminate()
                try:process.wait(timeout=6)
                except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
                process=None
        def start():
            nonlocal process,boot
            with errors.open('ab') as log:
                process=subprocess.Popen([sys.executable,'-c',baseline.GUARDED_LAUNCH,str(APP),
                    '--port',str(port),'--data-dir',str(data),'--no-browser'],cwd=root,env=environment,
                    stdout=subprocess.DEVNULL,stderr=log)
            deadline=time.monotonic()+25
            while time.monotonic()<deadline:
                try:boot=get('/api/bootstrap');return
                except OSError:
                    if process.poll() is not None:raise RuntimeError('Packaged server startup failed') from None
                    time.sleep(.1)
            raise TimeoutError('Packaged startup timed out')
        def capture(identifier):
            return next(s for s in get('/api/traffic/captures')['sessions'] if s['id']==identifier)
        def poll(identifier):return post('/api/traffic/captures/'+identifier+'/poll',{})
        def watch(identifier):return next(w for w in get('/api/joint-cases')['watches'] if w['id']==identifier)
        def wait_revision(identifier,revision):
            deadline=time.monotonic()+40
            while time.monotonic()<deadline:
                value=watch(identifier)
                if value['status']=='attention':raise AssertionError(value['last_error'])
                if len(value['cases'])==1 and value['cases'][0]['revision']>=revision and value['cases'][0].get('latest_run_id') and not value['active_run_id']:
                    return value
                time.sleep(.15)
            raise TimeoutError('Packaged joint review did not complete')
        try:
            start()
            check('realtime_package_version',boot['version']=='0.16.0')
            check('fresh_realtime_server_has_no_api_key',not boot['settings']['has_key'])
            capabilities=get('/api/traffic/captures')['capabilities']
            check('capture_capability_route',all(k in capabilities for k in ('native','pcap_tail','interfaces')))
            check('joint_case_route',get('/api/joint-cases')['watches']==[])
            js=get('/static/joint-cases.js',raw=True).decode()
            css=get('/static/joint-cases.css',raw=True).decode()
            check('realtime_ui_served_from_zip',len(js)>1000 and len(css)>100)
            helper=get('/api/collectors/windows-traffic.ps1',raw=True).decode()
            check('windows_capture_script_downloadable','tshark' in helper and 'InterfaceIndex' in helper and 'UseShellExecute = $false' in helper)
            public=post('/api/traffic/captures',{'mode':'pcap_tail','path':str(public_path),'start_position':'beginning',
                                               'batch_packets':8,'poll_seconds':1,'duration_seconds':600})
            public_id=public['id'];poll(public_id)
            with public_path.open('ab') as handle:handle.write(public_raw[24:47])
            partial=poll(public_id)
            check('half_packet_not_committed',partial['accepted_packets']==0 and partial['pending_bytes']==23)
            with public_path.open('ab') as handle:handle.write(public_raw[47:234])
            first=poll(public_id)
            check('complete_public_packets_committed',first['accepted_packets']>0 and first['pending_bytes']>0)
            before=first['accepted_packets']
            stop();start()
            resumed=poll(public_id)
            check('capture_cursor_survives_process_restart',resumed['accepted_packets']==before)
            with public_path.open('ab') as handle:handle.write(public_raw[234:])
            for _ in range(20):
                result=poll(public_id)
                if result['accepted_packets']==43:break
            check('all_43_original_packets_accepted',result['accepted_packets']==43 and result['pending_bytes']==0)
            count=result['analysis_count']
            check('duplicate_poll_has_no_new_artifact',poll(public_id)['analysis_count']==count)
            artifacts=[a for a in get('/api/traffic')['analyses'] if a['source'].get('capture_id')==public_id]
            maps=[]
            for item in artifacts:
                artifact=get('/api/traffic/analyses/'+item['id'])
                check('public_packet_batch_audited_'+item['id'],post('/api/verify',{'bundle':artifact})['valid'])
                maps.extend(artifact['source']['record_map'])
            check('original_packet_indices_contiguous',sorted(r['packet_index'] for r in maps)==list(range(1,44)))
            post('/api/traffic/captures/'+public_id+'/pause',{})
            check('capture_pause_api',capture(public_id)['status']=='paused')

            # Independent mechanics fixture, explicitly separate from public data.
            created=post('/api/sources',{'kind':'http','format':'windows_event','name':'Synthetic package-only Windows fixture'})
            source_id=created['source']['id'];bearer=created['ingest_token']
            fixture=post('/api/traffic/captures',{'mode':'pcap_tail','path':str(fixture_path),'start_position':'beginning',
                                                'batch_packets':10,'poll_seconds':1,'duration_seconds':600})
            fixture_id=fixture['id']
            bound=post('/api/joint-cases',{'capture_id':fixture_id,'windows_source_ids':[source_id],
                'network_scope':'synthetic-package-fixture-not-real-host','mode':'demo','max_auto_runs':3})['watch']
            wid=bound['id']
            with fixture_path.open('ab') as handle:handle.write(synthetic_packet())
            poll(fixture_id)
            time.sleep(2.2)
            check('no_case_without_host_evidence',watch(wid)['cases']==[])
            def push(batch,event):
                return post('/api/sources/'+source_id+'/ingest',{'batch_id':batch,'events':[event]},token=bearer)
            push('synthetic-first',host_event())
            first=wait_revision(wid,1);case=first['cases'][0];first_id=case['latest_run_id']
            first_run=get('/api/runs/'+first_id)
            check('late_windows_evidence_creates_one_case',len(first['cases'])==1 and first['stats']['auto_runs']==1)
            check('first_joint_review_sealed_offline',first_run['audit']['valid'] and first_run['metrics']['model_calls']==0)
            with fixture_path.open('ab') as handle:handle.write(synthetic_packet(50101,20))
            poll(fixture_id)
            push('synthetic-second',host_event(50101,20))
            second=wait_revision(wid,2);current=second['cases'][0];second_id=current['latest_run_id']
            run=get('/api/runs/'+second_id)
            check('new_flow_and_log_reuse_same_case',current['id']==case['id'] and current['revision']==2)
            check('followup_keeps_previous_review',run['joint_context']['previous_review']['run_id']==first_id)
            check('followup_has_real_new_evidence_keys',bool(run['joint_context']['delta_keys']))
            check('second_joint_review_zero_paid_calls',run['metrics']['model_calls']==0 and second['stats']['model_calls']==0)
            check('joint_export_verifies',post('/api/verify',{'bundle':get('/api/runs/'+second_id+'/export')})['valid'])
            retry=push('synthetic-second',host_event(50101,20))
            renamed=push('synthetic-second-renamed',host_event(50101,20))
            poll(fixture_id);time.sleep(2.2)
            check('retries_do_not_duplicate_case_or_dispatch',retry['duplicate'] and renamed['analysis_id'] is None and watch(wid)['stats']['auto_runs']==2)
            post('/api/joint-cases/'+wid+'/pause',{})
            check('joint_pause_api',watch(wid)['status']=='paused')
            post('/api/joint-cases/'+wid+'/resume',{})
            stop();start();time.sleep(2.2)
            restored=watch(wid)
            check('joint_restart_preserves_case_and_dedup',restored['stats']['auto_runs']==2 and len(restored['cases'])==1 and restored['cases'][0]['latest_run_id']==second_id)
            check('joint_run_restores_valid_seal',get('/api/runs/'+second_id)['audit']['valid'])
            check('no_secret_in_capture_or_joint_status',bearer not in json.dumps({'capture':get('/api/traffic/captures'),'joint':restored}))
            check('no_outbound_connection_attempts',not network_log.exists() or not network_log.read_text().strip())
            result={'public_pcap_packets':43,'public_pcap_batches':count,'synthetic_joint_cases':len(restored['cases']),
                    'synthetic_joint_revisions':restored['cases'][0]['revision'],'model_calls':0,
                    'native_packet_capture_attempted':False,'windows_physical_host_claimed':False}
        finally:stop()
    report={'passed':True,'checks':checks,'result':result,'package_sha256':hashlib.sha256(APP.read_bytes()).hexdigest(),
            'public_capture_sha256':meta['sha256'],
            'scope':'Actual packaged HTTP service; unchanged public PCAP incremental parsing, restart and dedup; separately labelled synthetic host/flow fixtures for joint case mechanics. No live NIC/Windows host claim; no credentials, model calls or outbound networking.'}
    REPORT.parent.mkdir(parents=True,exist_ok=True)
    REPORT.write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps(report,ensure_ascii=False))


if __name__=='__main__':main()
