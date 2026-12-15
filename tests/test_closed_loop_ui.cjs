// Isolated browser acceptance. No application backend or model requests.
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {chromium}=require(process.env.AGENTGUARD_PLAYWRIGHT||'playwright-core');
const {run}=require('./fixtures/closed-loop-run.cjs');
const root=path.resolve(__dirname,'..');
(async()=>{
 const browser=await chromium.launch({headless:true,...(process.env.AGENTGUARD_CHROME?{executablePath:process.env.AGENTGUARD_CHROME}:{})});
 const page=await browser.newPage({viewport:{width:1512,height:982}}),errors=[];let checks=0;
 const check=(label,value)=>{assert(value,label);checks++;};
 page.on('pageerror',e=>errors.push(e.message));
 await page.route('**/*',route=>route.abort());
 const render=async(seq,fixture=run)=>page.evaluate(({seq,fixture})=>{window.actionsSeen=[];window.AgentCollaborationGraph.render(document.querySelector('#graph'),window.AgentCollaborationModel.build(fixture,{follow:false,selectedEvent:seq-1}),{selectNode:id=>window.actionsSeen.push({kind:'node',id}),event:seq=>window.actionsSeen.push({kind:'event',seq}),run:id=>window.actionsSeen.push({kind:'run',id})});},{seq,fixture});
 try{
  await page.setContent('<!doctype html><html lang="zh-CN"><meta name="viewport" content="width=device-width"><body><main class="page active" style="display:block;padding:20px;max-width:1240px;margin:auto"><div id="graph"></div></main></body></html>');
  for(const file of ['style.css','collaboration-graph.css'])await page.addStyleTag({content:fs.readFileSync(path.join(root,'agentguard/static',file),'utf8')});
  for(const file of ['collaboration-model.js','collaboration-graph.js'])await page.addScriptTag({content:fs.readFileSync(path.join(root,'agentguard/static',file),'utf8')});
  await render(1);
  check('No future dispatch cards at initial input',await page.locator('[data-dispatch-task]').count()===0);
  check('Loop overview directly precedes diagram',await page.locator('#graph-loop-summary').evaluate(e=>e.compareDocumentPosition(document.querySelector('.ag-graph-viewport'))&Node.DOCUMENT_POSITION_FOLLOWING));
  check('Closure is not assumed at input',await page.locator('#graph-loop-summary').getAttribute('data-closed')==='false');
  await render(5);
  check('Actual parallel count is explicit',(await page.locator('[data-loop-stage="analysis"]').innerText()).includes('2 执行 · 1 等待'));
  await page.locator('#graph-dispatch-panel > summary').click();
  check('Waiting task shows named dependency state',(await page.locator('[data-dispatch-task="T003"]').innerText()).includes('等待依赖')&&(await page.locator('[data-dispatch-task="T003"]').innerText()).includes('T001（执行中）'));
  check('Task scope is visible',(await page.locator('[data-dispatch-task="T003"]').innerText()).includes('证据范围 E001 / E002'));
  check('Budget reservation appears only after actual host event',(await page.locator('[data-decision-kind="review_budget_reserved"]').innerText()).includes('保留 1 次调用、30 秒'));
  await page.getByRole('button',{name:'T003 · 关联分析',exact:true}).click();
  check('Dispatch row targets exact graph node',(await page.evaluate(()=>window.actionsSeen.at(-1))).id==='task:T003');
  await render(8);
  check('Panel keeps user-expanded state across live projection updates',await page.locator('#graph-dispatch-panel').evaluate(e=>e.open));
  check('Backoff remains explicit',(await page.locator('#graph-model-health').innerText()).includes('退避等待'));
  check('No fake retry count during wait',(await page.locator('#graph-model-health').innerText()).includes('1 次实际请求'));
  await render(14);
  check('Dependency-ready task not mislabeled executing',await page.locator('[data-dispatch-task="T003"]').getAttribute('data-queue-status')==='ready');
  await render(20);
  check('Fair supplemental selection is visible',(await page.locator('[data-decision-kind="followup_scheduled"]').innerText()).includes('尚未追加核查'));
  await page.locator('[data-decision-kind="followup_scheduled"] button').click();
  check('Decision evidence jumps to exact event',(await page.evaluate(()=>window.actionsSeen.at(-1))).seq===20);
  await render(21);
  check('Evidence received not equal closed',await page.locator('#graph-loop-summary').getAttribute('data-closed')==='false'&&(await page.locator('[data-loop-stage="evidence"]').innerText()).includes('1 次已授权'));
  await render(26);
  check('Review structural repair never implies question resolution',(await page.locator('[data-decision-kind="review_repair_outcome"]').innerText()).includes('不表示分歧已解决')&&await page.locator('[data-pending-id="issue:Q001"]').count()===1);
  await render(29);
  check('Sealed but unresolved condition is prominent',(await page.locator('#graph-loop-summary').innerText()).includes('本轮已结束 · 仍需关注'));
  check('Pending question preserves actual reviewer reason',(await page.locator('[data-pending-id="issue:Q001"]').innerText()).includes('仍缺少直接来源解释'));
  check('History stays still',await page.locator('.ag-graph-particle').count()===0);
  const malicious=structuredClone(run);malicious.events[1].data.tasks[0].goal='<img src=x onerror="window.leaked=true">';await render(5,malicious);
  check('Untrusted goal stays literal text',await page.locator('.ag-dispatch-goal img').count()===0&&!await page.evaluate(()=>window.leaked)&&(await page.locator('[data-dispatch-task="T001"]').innerText()).includes('<img src=x'));
  const fallback=structuredClone(run);fallback.events[12].data.execution_source='deterministic_fallback';await render(14,fallback);
  check('Fallback completion is amber with explicit provenance',await page.locator('[data-dispatch-task="T001"]').getAttribute('data-queue-status')==='degraded'&&(await page.locator('[data-pending-kind="fallback"]').innerText()).includes('本地降级'));
  const reused=structuredClone(run);reused.events[20].data.investigation.evidence_requests=[{id:'ER001',issue_id:'Q001',status:'received',evidence_ids:[],reused_evidence_ids:['E001'],reused_provenance:{evidence_origins:{E001:{analysis_id:'original-batch',record_id:'R001'}}}}];
  reused.events[20].data.investigation.coverage.new_records=0;await render(21,reused);
  check('Initial cross-question reuse is shown without fake new records',(await page.locator('[data-loop-stage="evidence"]').innerText()).includes('复用 1 条证据')&&(await page.locator('.ag-issue-host-facts').innerText()).includes('本轮没有新增原始记录')&&!(await page.locator('.ag-issue-host-facts').innerText()).includes('匹配 0 条新增'));
  check('Reused evidence keeps visible original batch and record',(await page.locator('.ag-source-handoff').innerText()).includes('original-batch / R001')&&(await page.locator('.ag-source-handoff').innerText()).includes('E001 · 复用'));
  const anchors={source_run_id:'source-history',source_run_digest:'a'.repeat(64),source_event_anchor:'b'.repeat(64),source_case_digest:'c'.repeat(64)},prior={source_issue_id:'Q-old',source_run_id:'source-history',kind:'parent_process',anchor_ids:['E001'],status:'unresolved',review:{source:'host_relation',reason:'未收录对应记录'}};
  const historyFixture={...run,audit:{valid:true},collaboration:{investigation:{live_delta:{...anchors,prior_issues:[prior]}}},events:[
   {seq:1,kind:'input_manifest',actor:'supervisor',data:{}},
   {seq:2,kind:'investigation_started',actor:'supervisor',data:{investigation:{live_delta:anchors,issues:[]}}},
   {seq:3,kind:'live_delta_started',actor:'supervisor',data:{investigation:{live_delta:anchors,issues:[]}}},
   {seq:4,kind:'issue_resolved',actor:'critic',data:{investigation:{live_delta:anchors,issues:[{id:'Q-current',kind:'parent_process',anchor_ids:['E999'],status:'resolved',review:{source:'model',reason:'其他锚点已核对'}}]}}},
   {seq:5,kind:'issue_resolved',actor:'critic',data:{investigation:{live_delta:anchors,issues:[{id:'Q-current',kind:'parent_process',anchor_ids:['E001'],status:'resolved',review:{source:'host_relation',reason:'本地关系已核对'}}]}}}
  ]};
  await render(2,historyFixture);check('Historical cards never appear before legacy source anchor',await page.locator('[data-historical-issue]').count()===0);
  await render(3,historyFixture);check('Historical issue is separate from a current Agent request',await page.locator('[data-issue-id]').count()===0&&await page.locator('[data-historical-status="unresolved"]').count()===1&&(await page.locator('#graph-historical-issues').innerText()).includes('不计作本轮新增 Agent 请求'));
  await page.getByRole('button',{name:'来源运行 source-history ↗',exact:true}).click();check('Historical source link opens original run',(await page.evaluate(()=>window.actionsSeen.at(-1))).id==='source-history');
  await render(4,historyFixture);check('Different current anchor leaves historical problem pending',await page.locator('[data-historical-status="unresolved"]').count()===1);
  await render(5,historyFixture);check('Exact matching resolution preserves local review attribution',await page.locator('[data-historical-status="addressed"]').count()===1&&(await page.locator('#graph-historical-issues').innerText()).includes('本轮核验记录：本地关系已核对')&&!(await page.locator('#graph-historical-issues').innerText()).includes('本轮模型复核'));
  await render(29);
  const ratios=await page.locator('.ag-loop-heading>span,.ag-loop-stage>small,.ag-dispatch-goal,.ag-dispatch-basis,.ag-loop-pending-item>p,.ag-dispatch-decision>p').evaluateAll(nodes=>{
   const lum=rgb=>rgb.map(v=>v/255).map(v=>v<=.04045?v/12.92:((v+.055)/1.055)**2.4).reduce((s,v,i)=>s+v*[.2126,.7152,.0722][i],0),bg=lum([41,70,86]);
   return nodes.map(n=>(lum(getComputedStyle(n).color.match(/[\d.]+/g).slice(0,3).map(Number))+.05)/(bg+.05));
  });
  check('New dark-panel text meets conservative 4.5 contrast',ratios.length>8&&ratios.every(n=>n>=4.5));
  await page.waitForFunction(()=>[...document.querySelectorAll('[data-graph-node]')].every(n=>n.getBoundingClientRect().bottom<=document.querySelector('.ag-graph-viewport').getBoundingClientRect().bottom+1));
  if(process.env.AGENTGUARD_UI_OUTPUT){fs.mkdirSync(process.env.AGENTGUARD_UI_OUTPUT,{recursive:true});await page.screenshot({path:path.join(process.env.AGENTGUARD_UI_OUTPUT,'closed-loop-details.png'),fullPage:true});}
  await page.setViewportSize({width:390,height:844});
  check('Mobile overview fits viewport',await page.locator('#graph-loop-summary').evaluate(e=>{const r=e.getBoundingClientRect();return r.left>=0&&r.right<=innerWidth;}));
  check('Mobile pending panel avoids horizontal overflow',await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  check('All DOM updates finish without exception',errors.length===0);
  console.log(JSON.stringify({status:'passed',checks,scope:'Isolated loop overview, dispatch queue and pending issues; all requests blocked'}));
 }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
