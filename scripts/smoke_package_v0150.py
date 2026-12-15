"""Run the actual zipapp with bundled public packets, offline and no secrets."""
from pathlib import Path
import json
import subprocess
import sys
import zipfile
import smoke_package_v0120 as acceptance


if __name__ == '__main__':
    root = Path(__file__).resolve().parents[1]
    app = root / 'output/协证卫士_v0.15.0.pyz'
    acceptance.APP = app
    acceptance.REPORT = root / 'output/v0.15.0/package-validation.json'
    acceptance.EXPECTED_VERSION = '0.15.0'
    acceptance.main()
    with zipfile.ZipFile(app) as archive:
        names=archive.namelist()
        for name in ('traffic.py','traffic_engine.py','traffic_agents.py','static/traffic.js',
                     'static/traffic.css','public_traffic/manifest.json','third_party/dpkt/LICENSE'):
            assert 'agentguard/'+name in names,name
        assert not any('.traffic-inputs' in n or '.data/' in n or 'eve-small.log' in n for n in names)
    code=r'''
import sys,json,tempfile
from pathlib import Path
sys.path.insert(0,sys.argv[1])
def deny(event,args):
 if event=='socket.connect':raise AssertionError('offline test attempted network')
sys.addaudithook(deny)
from agentguard.traffic_engine import sample_catalog,load_sample
from agentguard.traffic_agents import TrafficMultiAgentRunner,verify
from agentguard.server import Application
from agentguard.public_data import catalog,load_dataset
report={'source':'actual_zipapp_resources','packets':[],'log_datasets':[]}
for meta in catalog()['datasets']:
 data=load_dataset(meta['id']);assert len(data['records'])==meta['event_count']
 report['log_datasets'].append(meta['id'])
with tempfile.TemporaryDirectory() as temp:
 app=Application(Path(temp))
 for meta in sample_catalog()['samples']:
  sample=load_sample(meta['id'])
  analysis=app.traffic.ingest(sample['raw'],meta['format'],meta['filename'],source={'kind':'public_capture',**meta})
  run=TrafficMultiAgentRunner('a'*16,{'mode':'demo'},app.traffic.get(analysis['id'],validate_raw=True)).execute()
  audit=verify(run)
  assert audit['valid'],audit
  assert run['status']=='completed',run['summary']
  assert run['metrics']['model_calls']==0
  report['packets'].append({'id':meta['id'],'overview':analysis['result']['overview'],'run_status':run['status'],'audit':audit['valid']})
 app.traffic.close();app.sources.close();app.live_cases.close();app.public_streams.close();app.integrations.close()
print(json.dumps(report,ensure_ascii=False,indent=2))
'''
    result=subprocess.run([sys.executable,'-c',code,str(app)],cwd='/tmp',text=True,capture_output=True,check=True)
    (root/'output/v0.15.0/package-traffic-validation.json').write_text(result.stdout,encoding='utf-8')
    print(result.stdout.strip())
