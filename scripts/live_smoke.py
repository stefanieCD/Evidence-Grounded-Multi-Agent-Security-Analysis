"""One real three-role integration run, with the same persisted experiment budget."""
import json
import sys
import uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from agentguard.engine import Runner
from evaluation.budget import BudgetLedger, save_json
settings=json.loads((ROOT / '.data/settings.json').read_text())
ledger=BudgetLedger(ROOT / 'output/live-v0.2',limit=20)
settings['_call_observer']=ledger
run=Runner(uuid.uuid4().hex[:16],{'scenario':'baseline','mode':'api','policy':'full'},settings).execute()
save_json(ROOT / 'output/live-v0.2/smoke-run.json',run)
save_json(ROOT / '.data/runs' / (run['id']+'.json'),run)
print(json.dumps({'run_id':run['id'],'status':run['status'],'metrics':run['metrics'],'rules':[f['rule'] for f in run['findings']],'audit_valid':run['audit']['valid'],'budget':ledger.totals()},ensure_ascii=False),flush=True)
