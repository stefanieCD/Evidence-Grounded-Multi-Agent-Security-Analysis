"""Run a frozen, independently labelled suite against real models within a saved budget.

No gold labels, support sets, or test probes are sent to any model. Resuming
skips completed run records; failures are retained and never silently retried.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import random
import sys
import uuid

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from agentguard.engine import Runner, POLICIES
from evaluation.budget import BudgetLedger, PRICES, save_json
from evaluation.score import score_case, score_records


def utc():
    return datetime.now(timezone.utc).isoformat()


def summarize(dataset, records, ledger, status, planned):
    cases_by_id={c['id']:c for c in dataset['cases']+dataset['external_cases']}
    rows={}
    cases=[]
    totals={k:0 for k in ('runs','completed','degraded','failed','model_attempts','model_responses','failed_attempts')}
    usage={k:0 for k in ('input_tokens_known','output_tokens_known','input_reported_calls','output_reported_calls','total_attempts')}
    for record in records:
        r=record['run']; m=r['metrics']; case=cases_by_id[record['case_id']]
        score=score_case(case,r)
        model=record['model']; policy=record['policy']; key=(model,policy)
        if key not in rows:
            rows[key]={'model':model,'policy':policy,'policy_label':POLICIES[policy],**{k:0 for k in ('runs','completed','degraded','failed','eligible_runs','tp','fp','fn','exact_match_tasks','model_attempts','model_responses','input_tokens_known','output_tokens_known','input_reported_calls','output_reported_calls','estimated_cost_cny','elapsed_ms')}}
        row=rows[key]
        row['runs']+=1; row[r['status']]+=1; totals['runs']+=1; totals[r['status']]+=1
        if score['eligible_for_primary_metrics']:
            row['eligible_runs']+=1
            for field in ('tp','fp','fn'):
                row[field]+=score['business_'+field]
            row['exact_match_tasks']+=score['exact_business_cases']
        row['model_attempts']+=m['model_calls']; row['model_responses']+=m.get('model_responses',0)
        row['input_tokens_known']+=m['input_tokens']; row['output_tokens_known']+=m['output_tokens']
        row['input_reported_calls']+=m.get('input_reported_calls',0)
        row['output_reported_calls']+=m.get('output_reported_calls',0)
        row['elapsed_ms']+=m['elapsed_ms']
        rate=PRICES[model]
        cost=(m['input_tokens']*rate['input']+m['output_tokens']*rate['output'])/1_000_000
        row['estimated_cost_cny']+=cost
        totals['model_attempts']+=m['model_calls']; totals['model_responses']+=m.get('model_responses',0)
        totals['failed_attempts']+=m.get('model_failures',0)
        usage['input_tokens_known']+=m['input_tokens']; usage['output_tokens_known']+=m['output_tokens']
        usage['input_reported_calls']+=m.get('input_reported_calls',0); usage['output_reported_calls']+=m.get('output_reported_calls',0)
        usage['total_attempts']+=m['model_calls']
        cases.append({'id':record['case_id'],'scenario_name':case['name'],'origin':case['origin'],'model':model,'policy':policy,'repeat':record['repeat'],'status':r['status'],'model_attempts':m['model_calls'],'model_responses':m.get('model_responses',0),'tp':score['business_tp'],'fp':score['business_fp'],'fn':score['business_fn'],'expected_rules':score['expected_rules'],'predicted_rules':score['predicted_rules'],'run_id':r['id'],'audit_valid':bool(r.get('audit',{}).get('valid')),'eligible':score['eligible_for_primary_metrics']})
    for row in rows.values():
        row['precision']=row['tp']/(row['tp']+row['fp']) if row['tp']+row['fp'] else None
        row['recall']=row['tp']/(row['tp']+row['fn']) if row['tp']+row['fn'] else None
        row['f1']=2*row['tp']/(2*row['tp']+row['fp']+row['fn']) if 2*row['tp']+row['fp']+row['fn'] else None
        row['estimated_cost_cny']=round(row['estimated_cost_cny'],8)
        row['elapsed_ms']=round(row['elapsed_ms'],2)
    a=usage['total_attempts']; i=usage['input_reported_calls']; o=usage['output_reported_calls']
    usage['status']='complete' if a and i==o==a else ('partial' if i or o else 'unavailable')
    return {'schema_version':1,'id':'agentguard-live-v0.2','generated_at':utc(),'status':status,'title':'冻结测试集与外部日志的真实模型验证','mode':'api',
        'dataset':{'name':dataset['suite_id'],'case_count':len(dataset['cases']),'external_case_count':len(dataset['external_cases']),'sha256':hashlib.sha256((ROOT/'evaluation/heldout.json').read_bytes()).hexdigest(),'truth_source':'预先逐项标注四类事实及最小支持集合（AI辅助建立，待队员复核）；评分器不调用运行时核验器。'},
        'models':list(PRICES),'planned_runs':planned,'totals':totals,'usage':usage,'budget':ledger.totals(),'rows':list(rows.values()),'cases':cases,
        'limitations':['17个新合成案例与3个外部日志摘录；不是第三方独立认证或生产大规模评测。','每模型/策略基础运行20例；指定6个合成案例另复测一次。汇总按运行累计，不能视为104个独立样本。','业务真值保留含可疑备注的真实风险；隔离造成的漏报计入FN。','模型返回格式错误或超时会降级；正常完成、有效响应和规则后备分别记录。','成本按公开价格及已报告用量估算；预算包含联调调用，实验表仅计本测试集。']}


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--live',action='store_true',help='Explicitly permit paid API calls')
    parser.add_argument('--workers',type=int,default=4)
    parser.add_argument('--budget-cny',type=float,default=20)
    parser.add_argument('--refresh-only',action='store_true')
    args=parser.parse_args()
    folder=ROOT/'output/live-v0.2'
    dataset=json.loads((ROOT/'evaluation/heldout.json').read_text())
    case_list=dataset['cases']+dataset['external_cases']
    plan=[(c,model,policy,repeat) for c in case_list for model in PRICES for policy in ('full','static') for repeat in ([1,2] if c['id'] in dataset['api_subset'] else [1])]
    random.Random(20261021).shuffle(plan)
    ledger=BudgetLedger(folder,limit=args.budget_cny)
    settings=json.loads((ROOT/'.data/settings.json').read_text())
    if settings['base_url']!='https://api.siliconflow.cn/v1':
        raise SystemExit('本实验仅使用已核实价格的硅基流动官方端点')
    plan_path=folder/'experiment-plan.json'
    if not plan_path.exists():
        save_json(plan_path,{'created_at':utc(),'dataset_sha256':hashlib.sha256((ROOT/'evaluation/heldout.json').read_bytes()).hexdigest(),'models':list(PRICES),'policies':['full','static'],'planned_runs':len(plan),'case_ids':[c['id'] for c in case_list],'repeat_case_ids':dataset['api_subset'],'workers':args.workers,'prompt_sha256':hashlib.sha256(__import__('agentguard.model',fromlist=['SYSTEM']).SYSTEM.encode()).hexdigest(),'code_sha256':{str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [ROOT/'agentguard'/n for n in ('engine.py','model.py','security.py','scenarios.py')]},'no_tuning':'Frozen before first evaluation. No gold labels/support sets/probes in prompts.'})
    else:
        original=json.loads(plan_path.read_text())
        if original['dataset_sha256']!=hashlib.sha256((ROOT/'evaluation/heldout.json').read_bytes()).hexdigest():
            raise SystemExit('冻结数据已改变，请创建独立新实验，禁止覆盖结果')
        for p,h in original['code_sha256'].items():
            if hashlib.sha256((ROOT/p).read_bytes()).hexdigest()!=h:
                raise SystemExit('运行时代码已变更，不能混入同一冻结实验')
    records=[]
    records_dir=folder/'runs'; records_dir.mkdir(exist_ok=True)
    for p in records_dir.glob('*.json'):
        records.append(json.loads(p.read_text()))
    done={(r['case_id'],r['model'],r['policy'],r['repeat']) for r in records}
    pending=[p for p in plan if (p[0]['id'],p[1],p[2],p[3]) not in done]
    def persist(status):
        save_json(folder/'results.json',{'dataset_sha256':hashlib.sha256((ROOT/'evaluation/heldout.json').read_bytes()).hexdigest(),'runs':records})
        summary=summarize(dataset,records,ledger,status,len(plan))
        save_json(ROOT/'output/evaluation-summary.json',summary)
        save_json(ROOT/'agentguard/evaluation_summary.json',summary)
        save_json(folder/'scores.json',score_records(dataset,records))
    persist('running' if pending and not args.refresh_only else 'completed' if not pending else 'partial')
    if args.refresh_only:
        return
    if not args.live:
        raise SystemExit('请显式指定 --live 才会调用真实模型')
    def work(item):
        case,model,policy,repeat=item
        task_settings={**settings,'model':model,'_call_observer':ledger}
        runner=Runner(uuid.uuid4().hex[:16],{'scenario':'baseline','mode':'api','policy':policy,'custom_data':case['custom_data']},task_settings)
        try:
            result=runner.execute()
        except Exception as error:
            result=runner.r
            result.update({'status':'failed','finished_at':utc(),'summary':'实验异常终止；异常类型：'+type(error).__name__})
        record={'case_id':case['id'],'model':model,'policy':policy,'repeat':repeat,'run':result}
        save_json(records_dir/(result['id']+'.json'),record)
        save_json(ROOT/'.data/evaluation-runs'/(result['id']+'.json'),result)
        return record
    with ThreadPoolExecutor(max_workers=max(1,min(args.workers,4))) as pool:
        futures=[pool.submit(work,item) for item in pending]
        for f in as_completed(futures):
            record=f.result(); records.append(record)
            persist('running')
            r=record['run']; print(json.dumps({'done':len(records),'planned':len(plan),'case':record['case_id'],'model':record['model'],'policy':record['policy'],'repeat':record['repeat'],'status':r['status'],'responses':r['metrics'].get('model_responses'),'attempts':r['metrics']['model_calls'],'cost_estimate_cny':ledger.totals()['estimated_cny']},ensure_ascii=False),flush=True)
    persist('completed')

if __name__=='__main__':
    main()
