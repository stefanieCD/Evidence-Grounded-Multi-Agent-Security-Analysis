"""Isolated real BOTS paired-log acceptance; no model calls or external network.

--source exercises the working tree. Default runs the actual v0.17 zipapp and
its baseline package checks. Original public sensor times and endpoints remain
unchanged. This is historical log ingestion, not a live Windows host claim.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile

import smoke_package_v0120 as baseline

ROOT=Path(__file__).resolve().parents[1]
APP=ROOT/'output/协证卫士_v0.17.0.pyz'
SOURCE_LAUNCH=baseline.GUARDED_LAUNCH.replace("runpy.run_path(archive, run_name='__main__')", "sys.path.insert(0, archive)\nrunpy.run_module('agentguard', run_name='__main__')")


def run(source=False):
    checks=[]
    def check(name,condition):
        if not condition:raise AssertionError(name)
        checks.append(name)
    if not source:
        baseline.APP=APP;baseline.EXPECTED_VERSION='0.17.0';baseline.REPORT=ROOT/'output/v0.17.0/package-validation.json';baseline.main()
        with zipfile.ZipFile(APP) as archive:
            names=set(archive.namelist())
            check('paired_sources_loader_and_replay_packaged',all('agentguard/'+p in names for p in ('paired_data.py','paired_replays.py','public_paired/manifest.json','public_paired/metadata/Splunk-BOTS-CC0.txt','static/joint-cases.js','static/joint-cases.css')))
            check('private_sources_and_credentials_excluded',not any('/.data/' in n or n.endswith('settings.json') or 'botsv1.stream-tcp.json.gz' in n for n in names))
            for p in ('paired_data.py','paired_replays.py','traffic_engine.py','joint_cases.py'):
                check('packaged_source_parity_'+p,archive.read('agentguard/'+p)==(ROOT/'agentguard'/p).read_bytes())
    with tempfile.TemporaryDirectory(prefix='agentguard-v017-paired-') as tmp:
        root=Path(tmp).resolve();data=root/'store';data.mkdir();errors=root/'server-stderr.log';network_log=root/'blocked-network.jsonl'
        environment={k:v for k,v in os.environ.items() if not k.startswith('AGENTGUARD_')}
        environment['PACKAGE_SMOKE_NETWORK_LOG']=str(network_log)
        with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
        base='http://127.0.0.1:'+str(port);opener=urllib.request.build_opener(urllib.request.ProxyHandler({}));process=None;boot=None
        def get(path,raw=False):
            with opener.open(base+path,timeout=30) as response:return response.read() if raw else json.load(response)
        def post(path,body):
            req=urllib.request.Request(base+path,json.dumps(body).encode(),{'Content-Type':'application/json','X-CSRF-Token':boot['csrf_token']},method='POST')
            with opener.open(req,timeout=45) as response:return json.load(response)
        def stop():
            nonlocal process
            if process is not None:
                process.terminate()
                try:process.wait(timeout=8)
                except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
                process=None
        def start():
            nonlocal process,boot
            with errors.open('ab') as log:
                process=subprocess.Popen([sys.executable,'-c',SOURCE_LAUNCH if source else baseline.GUARDED_LAUNCH,str(ROOT if source else APP),'--port',str(port),'--data-dir',str(data),'--no-browser'],cwd=root,env=environment,stdout=subprocess.DEVNULL,stderr=log)
            end=time.monotonic()+25
            while time.monotonic()<end:
                try:boot=get('/api/bootstrap');return
                except OSError:
                    if process.poll() is not None:raise RuntimeError('Isolated server startup failed: '+errors.read_text()[-1200:]) from None
                    time.sleep(.1)
            raise TimeoutError('Isolated server startup timed out')
        def session(sid):return next(s for s in get('/api/paired-replays')['sessions'] if s['id']==sid)
        def watch(wid):return next(w for w in get('/api/joint-cases')['watches'] if w['id']==wid)
        def until(getter,predicate,timeout=55):
            end=time.monotonic()+timeout;last=None
            while time.monotonic()<end:
                last=getter()
                if last.get('status')=='attention':raise AssertionError('Unexpected attention: '+str(last.get('last_error')))
                if predicate(last):return last
                time.sleep(.15)
            raise TimeoutError('Condition not reached: '+json.dumps(last,ensure_ascii=False)[:1000])
        try:
            start()
            check('isolated_server_without_credentials',not boot['settings']['has_key'])
            listing=get('/api/paired-replays');catalog={r['id']:r for r in listing['datasets']}
            check('two_real_paired_datasets_available',set(catalog)=={'botsv1-wscript-tcp','botsv1-explorer-tcp'})
            check('source_dates_retained_and_public_replay_labelled',all(r['paired_capture'] and r['original_event_time']['start'].startswith('2016-') for r in catalog.values()))
            check('paired_live_ui_served',b'/api/paired-replays' in get('/static/joint-cases.js',raw=True))
            payload={'dataset_id':'botsv1-wscript-tcp','mode':'demo','batch_interval_seconds':3,'max_auto_runs':2}
            response=post('/api/paired-replays',payload);s=response['session'];sid=s['id'];wid=s['watch_id']
            check('new_session_resources_created',not response['duplicate'] and s['resources_ready'] and bool(wid))
            repeated=post('/api/paired-replays',payload)
            check('duplicate_create_keeps_identity',repeated['duplicate'] and repeated['session']['id']==sid)
            arrived=until(lambda:session(sid),lambda x:x['traffic_delivered']==1 and x['windows_delivered']==0)
            post('/api/paired-replays/'+sid+'/pause',{})
            paused=session(sid)
            check('network_arrives_before_host_no_false_case',paused['windows_delivered']==0 and watch(wid)['cases']==[])
            check('pause_preserves_first_sensor_cursor',paused['status']=='paused' and paused['cursor']==1)
            stop();start()
            restored=session(sid)
            check('paused_delivery_survives_process_restart',restored['id']==sid and restored['cursor']==1 and restored['status']=='paused')
            post('/api/paired-replays/'+sid+'/resume',{})
            first=until(lambda:watch(wid),lambda x:len(x['cases'])==1 and x['cases'][0]['revision']==1 and bool(x['cases'][0].get('latest_run_id')) and not x.get('reserved_run_id'))
            case_id=first['cases'][0]['id'];first_run_id=first['cases'][0]['latest_run_id']
            first_run=get('/api/runs/'+first_run_id)
            check('first_late_host_arrival_automatically_reviewed',first_run['audit']['valid'] and first_run['metrics']['model_calls']==0)
            finished=until(lambda:session(sid),lambda x:x['status']=='completed')
            final=watch(wid);case=final['cases'][0];last_run_id=case['latest_run_id'];last=get('/api/runs/'+last_run_id)
            check('same_real_process_remains_one_case',len(final['cases'])==1 and case['id']==case_id)
            check('exactly_two_rounds_no_early_extra_dispatch',final['stats']['auto_runs']==2 and case['revision']==2)
            check('all_real_selected_source_records_delivered',finished['windows_delivered']==6 and finished['traffic_delivered']==2 and finished['cursor']==4)
            check('second_review_keeps_previous_result',last['joint_context']['previous_review']['run_id']==first_run_id)
            check('new_evidence_triggers_followup',bool(last['joint_context']['delta_keys']))
            check('complete_demo_has_zero_model_calls',finished['model_calls']==0 and last['metrics']['model_calls']==0)
            check('both_review_exports_verify',all(post('/api/verify',{'bundle':get('/api/runs/'+rid+'/export')})['valid'] for rid in (first_run_id,last_run_id)))
            artifact=get('/api/traffic/analyses/'+case['last_analysis_id'])
            check('independent_stream_source_provenance_retained',artifact['source']['kind']=='public_paired_capture' and len(artifact['source']['public_record_map'])==2)
            check('flow_packet_byte_totals_unchanged',artifact['result']['overview']['packet_count']==361 and artifact['result']['overview']['byte_count']==263518)
            check('original_2016_flow_times_unchanged',all(f['start_time'].startswith('2016-08-24') for f in artifact['result']['flows']))
            check('source_hash_and_byte_coordinates_retained',all(r['origin']['source_byte_end']>r['origin']['source_byte_start'] and len(r['origin']['original_record_sha256'])==64 for r in artifact['source']['public_record_map']))
            check('traffic_artifact_verifies',post('/api/verify',{'bundle':artifact})['valid'])
            check('public_session_does_not_leak_source_token','source_token' not in json.dumps(get('/api/paired-replays')))
            post('/api/paired-replays',payload);post('/api/paired-replays/'+sid+'/resume',{})
            time.sleep(2)
            check('completed_session_not_replayed_on_repeat_request',watch(wid)['stats']['auto_runs']==2)
            stop();start();time.sleep(2)
            restored=session(sid);final=watch(wid)
            check('completed_restart_preserves_cursor_and_case',restored['status']=='completed' and restored['cursor']==4 and final['stats']['auto_runs']==2 and final['cases'][0]['latest_run_id']==last_run_id)
            check('review_seal_restores_after_restart',get('/api/runs/'+last_run_id)['audit']['valid'])
            # A separate normal-connection scenario guards against one-case overfitting.
            other=post('/api/paired-replays',{'dataset_id':'botsv1-explorer-tcp','mode':'demo','batch_interval_seconds':1,'max_auto_runs':3})['session']
            ordinary=until(lambda:session(other['id']),lambda x:x['status']=='completed')
            ordinary_watch=watch(other['watch_id']);ordinary_case=ordinary_watch['cases'][0]
            ordinary_run=get('/api/runs/'+ordinary_case['latest_run_id'])
            ordinary_artifact=get('/api/traffic/analyses/'+ordinary_case['last_analysis_id'])
            check('independent_normal_connection_scenario_three_rounds',len(ordinary_watch['cases'])==1 and ordinary_case['revision']==3 and ordinary_watch['stats']['auto_runs']==3)
            check('normal_scenario_all_nine_pairs_delivered',ordinary['windows_delivered']==9 and ordinary['traffic_delivered']==9)
            check('normal_scenario_sensor_totals_preserved',ordinary_artifact['result']['overview']['packet_count']==288 and ordinary_artifact['result']['overview']['byte_count']==61757)
            check('normal_networking_not_automatically_malicious',ordinary_artifact['result']['indicators']==[])
            check('normal_scenario_valid_review_without_model_fees',ordinary_run['audit']['valid'] and ordinary['model_calls']==0)
            check('no_outbound_connection_attempts',not network_log.exists() or not network_log.read_text().strip())
            result={'version':boot['version'],'real_dataset':'botsv1-wscript-tcp','windows_events':6,'independent_stream_records':2,'cases':len(final['cases']),'revisions':2,'model_calls':0,'source_original_time':catalog['botsv1-wscript-tcp']['original_event_time'],'physical_windows_host_claimed':False,'time_or_endpoint_rewriting':False,'runs':[first_run_id,last_run_id],'normal_connection_scenario':{'dataset':'botsv1-explorer-tcp','windows_events':9,'independent_stream_records':9,'cases':1,'revisions':3,'model_calls':0}}
        finally:stop()
    return {'passed':True,'checks':checks,'result':result,'package_sha256':None if source else hashlib.sha256(APP.read_bytes()).hexdigest(),'scope':'Isolated actual HTTP service; unchanged independent BOTS Sysmon/Stream excerpts, network-first delivery, pause/restart/resume, two automatic same-case reviews, sealed provenance. No model/API/outbound network or live Windows host claim.'}


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--source',action='store_true');parser.add_argument('--report',type=Path);args=parser.parse_args()
    report=run(args.source);path=args.report or ROOT/'output/v0.17.0'/('source-paired-validation.json' if args.source else 'package-paired-validation.json');path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(report,ensure_ascii=False,indent=2));print(json.dumps(report,ensure_ascii=False))

if __name__=='__main__':main()
