/* Read-only acceptance of actual public stream runs; never changes a saved run. */
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {chromium}=require(process.env.AGENTGUARD_PLAYWRIGHT||'playwright-core');
const base=process.env.AGENTGUARD_BASE_URL||'http://127.0.0.1:8765',output=process.env.AGENTGUARD_UI_OUTPUT||path.join(__dirname,'../output/v0.18.0/frontend-final');
assert(['127.0.0.1','localhost','[::1]'].includes(new URL(base).hostname));
(async()=>{const b=await chromium.launch({headless:true,...(process.env.AGENTGUARD_CHROME?{executablePath:process.env.AGENTGUARD_CHROME}:{})}),p=await b.newPage({viewport:{width:1512,height:982}}),errors=[],blocked=[];let checks=0;const check=(label,value)=>{assert(value,label);checks++;};
 try{fs.mkdirSync(output,{recursive:true});p.on('pageerror',e=>errors.push(e.message));await p.route('**/*',r=>{const req=r.request(),u=new URL(req.url());if(!['GET','HEAD'].includes(req.method())||u.origin!==new URL(base).origin){blocked.push({method:req.method(),path:u.pathname});return r.abort();}return r.continue();});
  await p.goto(base+'/#workspace');await p.waitForFunction(()=>document.querySelector('.ag-collaboration-map')?.dataset.runId);
  const catalog=await p.evaluate(()=>fetch('/api/public-streams').then(r=>r.json())),sessions=catalog.sessions.filter(s=>['otrf-scheduled-task','otrf-registry-run-key'].includes(s.dataset_id));
  check('Both expanded real source sessions are present',sessions.length===2);
  const latestIds=sessions.flatMap(s=>[s.active_run_id,s.latest_run_id]).filter(Boolean);
  await p.waitForFunction(ids=>ids.includes(document.querySelector('.ag-collaboration-map')?.dataset.runId),latestIds);
  await p.waitForTimeout(3000);
  const defaultRun=await p.locator('.ag-collaboration-map').getAttribute('data-run-id');check('New workbench keeps the newest real stream instead of old paired history',latestIds.includes(defaultRun));
  check('Loop state is prominent before the graph',await p.locator('#graph-loop-summary').evaluate(n=>n.getBoundingClientRect().top<document.querySelector('.ag-graph-viewport').getBoundingClientRect().top));
  await p.screenshot({path:path.join(output,'default-workbench.png')});
  const reports=[];
  for(const session of sessions){const id=session.active_run_id||session.latest_run_id;await p.locator('#collaboration-history').selectOption(id);await p.waitForFunction(id=>document.querySelector('.ag-collaboration-map')?.dataset.runId===id,id);
   const run=await p.evaluate(id=>fetch('/api/runs/'+id).then(r=>r.json()),id);check(`${session.dataset_id}: source run remains audit-valid`,run.audit?.valid===true);
   const panel=p.locator('#graph-dispatch-panel');if(!await panel.evaluate(n=>n.open))await panel.locator('summary').click();
   const prior=run.collaboration?.investigation?.live_delta?.prior_issues?.filter(i=>i.status==='unresolved')||[];
   if(prior.length){check(`${session.dataset_id}: old unresolved issues remain independently visible`,await p.locator('[data-historical-issue]').count()===prior.length);check(`${session.dataset_id}: source-run navigation retained`,await p.locator('#graph-historical-issues button').count()>=1);check(`${session.dataset_id}: history not disguised as new requests`,(await p.locator('#graph-historical-issues').innerText()).includes('不计作本轮新增 Agent 请求'));}
   if(session.dataset_id==='otrf-scheduled-task'){check('Scheduled-task delta does not claim the whole case resolved',await p.locator('#graph-loop-summary').getAttribute('data-closed')==='false'&&await p.locator('[data-historical-status="unresolved"]').count()===2);const current=run.collaboration?.investigation?.issues||[];check('Resolved process-activity question cannot erase different parent/network questions',current.some(i=>i.kind==='process_activity'&&i.status==='resolved')&&(await p.locator('#graph-historical-issues').innerText()).includes('父进程来源')&&(await p.locator('#graph-historical-issues').innerText()).includes('网络上下文'));}
   await p.locator('.ag-collaboration-map').screenshot({path:path.join(output,session.dataset_id+'-collaboration.png')});
   await p.setViewportSize({width:390,height:844});check(`${session.dataset_id}: mobile avoids page overflow`,await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));await p.locator('#graph-loop-summary').scrollIntoViewIfNeeded();await p.screenshot({path:path.join(output,session.dataset_id+'-mobile.png')});await p.setViewportSize({width:1512,height:982});
   reports.push({dataset_id:session.dataset_id,run_id:id,prior_issue_count:prior.length,visible_pending_history:await p.locator('[data-historical-status="unresolved"]').count(),run_status:run.status});
  }
  check('No mutation or external request was sent',blocked.length===0);check('No browser execution errors',errors.length===0);
  const result={status:'passed',checks,default_run:defaultRun,runs:reports,errors,blocked,scope:'Actual saved public telemetry and UI, GET/HEAD only; no new delivery or model request'};fs.writeFileSync(path.join(output,'actual-ui-qa.json'),JSON.stringify(result,null,2));console.log(JSON.stringify(result));
 }finally{await b.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
