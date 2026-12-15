"""Zipapp acceptance plus pinned public dataset loading inside the archive."""
from pathlib import Path
import json
import subprocess
import sys
import zipfile
import smoke_package_v0120 as acceptance


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    app = root / "output/协证卫士_v0.14.0.pyz"
    acceptance.APP = app
    acceptance.REPORT = root / "output/v0.14.0/package-validation.json"
    acceptance.EXPECTED_VERSION = "0.14.0"
    acceptance.main()
    with zipfile.ZipFile(app) as archive:
        for name in ("public_data.py", "public_streams.py", "static/public-streams.js",
                     "static/public-streams.css", "public_datasets/manifest.json"):
            assert "agentguard/" + name in archive.namelist(), name
    code = """
import sys,json
sys.path.insert(0,sys.argv[1])
from agentguard.public_data import catalog,load_dataset
from agentguard import __version__
rows=[]
for row in catalog()['datasets']:
 data=load_dataset(row['id'])
 assert len(data['records'])==row['event_count']
 rows.append({'id':row['id'],'selected':row['event_count'],'original':row['source_event_count']})
assert len(rows)==4 and sum(r['selected'] for r in rows)==336
print(json.dumps({'version':__version__,'datasets':rows,'source':'actual_zipapp_resources'},ensure_ascii=False))
"""
    result = subprocess.run([sys.executable, "-c", code, str(app)], cwd="/tmp", text=True,
                            capture_output=True, check=True)
    (root / "output/v0.14.0/package-public-data.json").write_text(result.stdout, encoding="utf-8")
    print(result.stdout.strip())
