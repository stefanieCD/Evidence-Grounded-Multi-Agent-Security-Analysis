"""Two real-model rounds on isolated SYNTHETIC paired evidence.
Run with the desktop server stopped: shares its cumulative budget ledger.
No Windows host, packet capture, or independent paired public dataset is implied.
"""
import argparse
import json
from pathlib import Path
import sys
import socket
import tempfile
import time
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from agentguard.server import Application
from agentguard.security import verify_bundle
from tests.test_joint_cases import flow,host


def close(app):
    for name in ('joint_cases','socket_observer','traffic_capture','traffic','sources','live_cases','public_streams','integrations'):
        getattr(app,name).close()


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--data-dir',required=True);parser.add_argument('--output',required=True)
    args=parser.parse_args()
    with socket.socket() as probe:
        probe.settimeout(1)
        if probe.connect_ex(('127.0.0.1',8765))==0:
            raise SystemExit('Stop the local desktop server before this isolated paid smoke test; it shares the cumulative budget ledger.')
    out=Path(args.output);out.mkdir(parents=True,exist_ok=True)
    owner=Application(Path(args.data_dir));before=owner.integrations.budget()
    report={'data_kind':'explicit synthetic Sysmon and EVE fixtures in isolated temporary store',
            'actual_model_api':True,'actual_windows_host':False,'actual_packet_capture':False,
            'budget_before':before,'runs':[],'checks':{}}
    try:
        with tempfile.TemporaryDirectory(prefix='agentguard-joint-api-') as tmp:
            root=Path(tmp).resolve();app=Application(root/'store');app.settings=dict(owner.settings)
            app.integrations.close();app.integrations=owner.integrations
            try:
                created=app.sources.create({'name':'SYNTHETIC paired validation only','kind':'http','format':'windows_event'})
                sid,token=created['source']['id'],created['ingest_token']
                path=root/'paired-eve.jsonl';path.write_text('')
                feed=app.traffic.create_feed({'path':str(path),'format':'suricata_eve'})['id']
                watch=app.joint_cases.create({'traffic_feed_id':feed,'windows_source_ids':[sid],
                    'network_scope':'isolated synthetic validation network','mode':'api','max_auto_runs':2,
                    'budget_cny':.5,'max_calls':12,'max_parallel':3,'deadline_seconds':150})['watch']
                for index in range(2):
                    second,port=index*20,50100+index
                    # First traffic, then delayed Windows record: the manager must rescan.
                    with path.open('a') as f:f.write(json.dumps(flow(second,port))+'\n')
                    app.traffic.poll(feed);app.joint_cases.tick()
                    event=host(second,port,guid='{7aabc123-1234-5678-90ab-cdef12345678}')
                    app.sources.ingest(sid,token,{'batch_id':'paired-'+str(index),'events':[event]})
                    deadline=time.monotonic()+185
                    while time.monotonic()<deadline:
                        app.joint_cases.tick();w=app.joint_cases.list()['watches'][0]
                        if w['status']=='attention':raise AssertionError(w['last_error'])
                        if w['cases'] and w['cases'][0]['revision']==index+1 and w['cases'][0]['latest_run_id'] and not w['active_run_id']:break
                        time.sleep(.5)
                    else:raise AssertionError('joint model round did not settle')
                    case=w['cases'][0];run=app.get_run(case['latest_run_id']);audit=verify_bundle(run)
                    if not audit['valid']:raise AssertionError(audit)
                    if run['metrics']['model_calls']<=0:raise AssertionError('no real model call')
                    (out/('round-'+str(index+1)+'.json')).write_text(json.dumps(run,ensure_ascii=False,indent=2))
                    report['runs'].append({'id':run['id'],'status':run['status'],'schema_version':run['events'][0]['data']['schema_version'],
                         'model_calls':run['metrics']['model_calls'],'audit_valid':audit['valid'],'collaboration_metrics':run['collaboration']['metrics'],
                         'case_id':case['id'],'revision':case['revision'],'previous_review':run['joint_context']['previous_review']})
                    print(json.dumps(report['runs'][-1],ensure_ascii=False),flush=True)
                total=len(app.runs)
                app.sources.ingest(sid,token,{'batch_id':'paired-retry','events':[event]})
                app.traffic.poll(feed)
                for _ in range(3):app.joint_cases.tick()
                report['checks']={'same_case_two_rounds':len(w['cases'])==1 and w['cases'][0]['revision']==2,
                    'previous_review_in_round_two':report['runs'][1]['previous_review'] is not None,
                    'duplicates_no_new_run':len(app.runs)==total,'all_audits_valid':all(r['audit_valid'] for r in report['runs'])}
            finally:
                end=time.monotonic()+20
                while app.active and time.monotonic()<end:time.sleep(.2)
                close(app)
    finally:
        report['budget_after']=owner.integrations.budget();close(owner)
        (out/'validation.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
    if not all(report['checks'].values()):raise SystemExit('validation failed')

if __name__=='__main__':main()
