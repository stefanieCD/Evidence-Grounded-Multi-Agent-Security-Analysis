"""Verify the actual v0.18 executable, public captures and paired HTTP workflow."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import zipfile

import smoke_package_v0120 as baseline
import smoke_package_v0170 as paired

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT/'output/协证卫士_v0.18.0.pyz'
OUT = ROOT/'output/v0.18.0'


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    baseline.APP = APP
    baseline.EXPECTED_VERSION = '0.18.0'
    baseline.REPORT = OUT/'package-validation.json'
    baseline.main()
    # Exercise the paired workflow using this exact archive, while avoiding the
    # earlier release wrapper's hardcoded version and duplicate baseline checks.
    paired.APP = APP
    original = baseline.main
    baseline.main = lambda: None
    try:
        paired_report = paired.run(source=False)
    finally:
        baseline.main = original
    (OUT/'package-paired-validation.json').write_text(json.dumps(paired_report, ensure_ascii=False, indent=2))
    script = '''
import sys,json
sys.path.insert(0,sys.argv[1])
from agentguard.public_data import catalog,load_dataset
from agentguard import __version__
rows=[]
for row in catalog()['datasets']:
 data=load_dataset(row['id'])
 assert len(data['records'])==row['event_count']
 rows.append({'id':row['id'],'selected':row['event_count'],'original':row['source_event_count']})
assert __version__=='0.18.0' and len(rows)==6 and sum(r['selected'] for r in rows)==416
print(json.dumps({'version':__version__,'datasets':rows,'passed':True,'source':'actual_zipapp_resources'}))
'''
    result = subprocess.run([sys.executable, '-c', script, str(APP)], cwd='/tmp', text=True, capture_output=True, check=True)
    (OUT/'package-public-data.json').write_text(result.stdout)
    with zipfile.ZipFile(APP) as archive:
        paths = sorted(p for p in (ROOT/'agentguard').rglob('*') if p.is_file() and '__pycache__' not in p.parts and p.name != '.DS_Store')
        for path in paths:
            assert archive.read('agentguard/'+path.relative_to(ROOT/'agentguard').as_posix()) == path.read_bytes(), str(path)
        names = archive.namelist()
        assert not any('/.data/' in name or 'settings.json' in name or '.data-paired-inputs' in name for name in names)
    (OUT/'package-source-parity.json').write_text(json.dumps({'passed': True, 'files_checked': len(paths), 'sha256': hashlib.sha256(APP.read_bytes()).hexdigest()}, indent=2))
    print(json.dumps({'paired_checks': len(paired_report['checks']), 'public_datasets': 6, 'source_parity': len(paths), 'passed': True}))


if __name__ == '__main__':
    main()
