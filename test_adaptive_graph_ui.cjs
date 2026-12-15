// Isolated DOM acceptance: no application backend mutations or model calls.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require(process.env.AGENTGUARD_PLAYWRIGHT || 'playwright-core');
const root=path.resolve(__dirname,'..');
const base={schema_version:1,incident:{id:'INC-ui-fixture',title:'进程与网络上下文核查（隔离测试夹具）',host:'TEST-HOST',record_count:8},initial_evidence_ids:['E001'],issues:[],evidence_requests:[],coverage:{pool_records:8,initial_records:1,disclosed_records:1,new_records:0,withheld_records:7,total_source_records:500}};
const issue={id:'Q001',kind:'parent_process',source:'host_gap',status:'investigating',question:'父进程记录是否能够解释子进程的启动来源？',anchor_ids:['E001'],task_ids:[],evidence_ids:[]};
const request={id:'ER001',issue_id:'Q001',status:'received',anchor_ids:['E001'],evidence_ids:['E002'],record_ids:['L000002'],reason:'同主机 ProcessGuid 关联上下文'};
const endorsedIssue={...issue,requested_by:['host','model'],model_reason:'需要父进程创建记录核对启动来源；<img src=x onerror="window.badEvidence=true"> 是不可信日志文本。'};
const snapshot={...base,issues:[endorsedIssue],evidence_requests:[request],coverage:{...base.coverage,disclosed_records:2,new_records:1,withheld_records:6}};
const events=[
  {seq:1,kind:'investigation_started',actor:'supervisor',data:{investigation:base}},
  {seq:2,kind:'issue_opened',actor:'critic',data:{...issue,investigation:{...base,issues:[issue]}}},
  {seq:3,kind:'evidence_received',actor:'supervisor',data:{...request,investigation:snapshot}},
  {seq:4,kind:'agent_message',actor:'critic',data:{kind:'recheck_request',from:'critic',to:'process:S001',task_id:'S001',issue_id:'Q001',evidence_ids:['E001','E002'],reason:issue.question}},
  {seq:5,kind:'agent_message',actor:'supervisor',data:{kind:'evidence_handoff',from:'supervisor',to:'process:S001',task_id:'S001',issue_id:'Q001',evidence_ids:['E002'],reason:'同主机关联材料补充授权'}},
  {seq:6,kind:'task_started',actor:'process',data:{task_id:'S001'}},
  {seq:7,kind:'task_finished',actor:'process',data:{task_id:'S001',status:'completed',candidate_count:0}},
  {seq:8,kind:'issue_unresolved',actor:'critic',data:{investigation:{...snapshot,issues:[{...endorsedIssue,status:'unresolved',task_ids:['S001'],review:{source:'model',status:'unresolved',reason:'仅有进程关联，仍缺少启动来源的直接证据。'}}]}}}
];
const resolvedIssue={id:'Q002',kind:'process_activity',source:'model',requested_by:['model'],status:'resolved',question:'这个进程在本次证据池内还有哪些直接活动？',anchor_ids:['E001'],evidence_ids:['E003','E004'],task_ids:[],review:{source:'model',status:'resolved',reason:'已覆盖该进程所有直接活动。'}};
events.push({seq:9,kind:'issue_resolved',actor:'critic',data:{investigation:{...events[7].data.investigation,issues:[...events[7].data.investigation.issues,resolvedIssue],evidence_requests:[request,{id:'ER002',issue_id:'Q002',status:'received',evidence_ids:['E003','E004']}],coverage:{...snapshot.coverage,disclosed_records:4,new_records:3,withheld_records:4}}}});
const run={id:'ui-fixture',orchestration:'windows_multi_agent_v1',mode:'api',status:'completed',finished_at:'2026-10-22T00:00:00Z',events};
(async()=>{
  const browser=await chromium.launch({headless:true,...(process.env.AGENTGUARD_CHROME?{executablePath:process.env.AGENTGUARD_CHROME}:{})});
  const page=await browser.newPage({viewport:{width:1200,height:1000}}),errors=[];
  page.on('pageerror',error=>errors.push(error.message));
  let checks=0;const check=(label,condition)=>{assert(condition,label);checks++;};
  const render=async seq=>page.evaluate(({run,seq})=>{window.testSelections=[];const model=window.AgentCollaborationModel.build(run,{follow:false,selectedEvent:seq-1});window.AgentCollaborationGraph.render(document.querySelector('#graph'),model,{selectNode:id=>window.testSelections.push({kind:'node',id}),evidence:id=>window.testSelections.push({kind:'evidence',id})});},{run,seq});
  try{
    await page.setContent('<!doctype html><html lang="zh-CN"><meta name="viewport" content="width=device-width"><body><main class="page active" style="display:block;padding:20px;max-width:1140px;margin:auto"><div id="graph"></div></main></body></html>');
    for(const filename of ['style.css','collaboration-graph.css'])await page.addStyleTag({content:fs.readFileSync(path.join(root,'agentguard/static',filename),'utf8')});
    for(const filename of ['collaboration-model.js','collaboration-graph.js'])await page.addScriptTag({content:fs.readFileSync(path.join(root,'agentguard/static',filename),'utf8')});
    await render(1);
    check('Case and initial/pool counts are visible before questions',await page.locator('#graph-incident').isVisible()&&(await page.locator('#graph-incident').innerText()).includes('初始授权'));
    check('No future question cards before issue event',await page.locator('[data-issue-id]').count()===0);
    await render(2);
    check('A host-only issue never implies a model request',(await page.locator('[data-issue-id="Q001"] .ag-issue-heading').innerText()).includes('本地缺口检查')&&!(await page.locator('[data-issue-id="Q001"]').innerText()).includes('模型请求补证')&&await page.locator('.ag-issue-proposal').count()===0);
    await render(3);
    check('Actual model endorsement retains both discovery and request provenance',(await page.locator('[data-issue-id="Q001"] .ag-issue-heading').innerText()).includes('本地发现 · 模型请求补证'));
    check('Model proposal reason is rendered as text without HTML execution',(await page.locator('.ag-issue-proposal').innerText()).includes('<img src=x')&&await page.locator('.ag-issue-proposal img').count()===0&&!await page.evaluate(()=>window.badEvidence));
    check('Granted evidence links appear with request result',await page.getByRole('button',{name:'E002',exact:true}).count()===1);
    check('Evidence grant does not claim a resolved question',await page.locator('[data-issue-id="Q001"]').getAttribute('data-issue-status')!=='resolved');
    await page.getByRole('button',{name:'E002',exact:true}).click();
    check('Evidence link opens its exact reference',JSON.stringify(await page.evaluate(()=>window.testSelections))===JSON.stringify([{kind:'evidence',id:'E002'}]));
    await render(5);
    check('Reviewer and host have distinct supplementary edges',await page.locator('[data-graph-edge="recheck:S001"]').count()===1&&await page.locator('[data-graph-edge="evidence:S001"]').count()===1);
    check('Supplementary task is visible and labeled',await page.locator('[data-task-id="S001"]').count()===1&&(await page.locator('[data-task-id="S001"]').innerText()).includes('Agent S001'));
    await render(8);
    check('Unresolved outcome remains explicit in the card',await page.locator('[data-issue-id="Q001"]').getAttribute('data-issue-status')==='unresolved'&&(await page.locator('[data-issue-id="Q001"]').innerText()).includes('仍缺少'));
    check('Summary counts unresolved separately from resolved',(await page.locator('.ag-investigation-progress').innerText())==='0 已核对 · 1 待确认 · 0 处理中');
    check('Unresolved issue displays host evidence independently of model opinion',(await page.locator('[data-issue-id="Q001"] .ag-issue-host-facts').innerText()).includes('本次证据池内匹配 1 条新增记录（不代表全部活动）'));
    check('A received relation plus unresolved review remains explicitly disputed',(await page.locator('[data-issue-id="Q001"] .ag-issue-disagreement').innerText()).includes('关系匹配已有证据；模型复核仍存在分歧或不足，保留待确认'));
    check('Reviewer text is labeled raw model opinion',(await page.locator('[data-issue-id="Q001"] .ag-issue-answer').innerText())==='模型原始意见：仅有进程关联，仍缺少启动来源的直接证据。');
    const ratios=await page.locator('.ag-graph-subtitle,.ag-issue-question,.ag-issue-proposal,.ag-issue-answer,.ag-issue-host-facts,.ag-issue-disagreement,.ag-issue-step small,.ag-investigation-note').evaluateAll(nodes=>{
      const luminance=rgb=>rgb.map(value=>value/255).map(value=>value<=.04045?value/12.92:((value+.055)/1.055)**2.4).reduce((sum,value,index)=>sum+value*[.2126,.7152,.0722][index],0);
      const backdrop=luminance([41,70,86]); // conservative lightest dark-card backdrop
      return nodes.map(node=>(luminance(getComputedStyle(node).color.match(/[\d.]+/g).slice(0,3).map(Number))+.05)/(backdrop+.05));
    });
    check('Light page typography cannot reduce dark-panel body contrast below 4.5',ratios.length>4&&ratios.every(ratio=>ratio>=4.5));
    await page.getByRole('button',{name:'S001 核查任务 ↗',exact:true}).click();
    check('Question task link targets the corresponding agent',(await page.evaluate(()=>window.testSelections.at(-1))).id==='task:S001');
    check('Paused history has no transfer particles',await page.locator('.ag-graph-particle').count()===0);
    await render(9);
    check('Resolved status is preserved without promoting model completeness claim',await page.locator('[data-issue-id="Q002"]').getAttribute('data-issue-status')==='resolved'&&(await page.locator('[data-issue-id="Q002"] .ag-issue-answer').innerText())==='模型原始意见：已覆盖该进程所有直接活动。');
    check('Resolved issue still states the bounded host evidence count',(await page.locator('[data-issue-id="Q002"] .ag-issue-host-facts').innerText()).includes('匹配 2 条新增记录（不代表全部活动）')&&await page.locator('[data-issue-id="Q002"] .ag-issue-disagreement').count()===0);
    check('Pure model proposals retain model-only provenance',(await page.locator('[data-issue-id="Q002"] .ag-issue-heading').innerText()).includes('模型提出')&&!(await page.locator('[data-issue-id="Q002"] .ag-issue-heading').innerText()).includes('本地发现'));
    await page.setViewportSize({width:390,height:844});
    check('Mobile issue card fits the viewport',await page.locator('[data-issue-id="Q001"]').evaluate(node=>{const r=node.getBoundingClientRect();return r.left>=0&&r.right<=window.innerWidth;}));
    check('Mobile page avoids document horizontal overflow',await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth));
    check('DOM rendering has no uncaught errors',errors.length===0);
    console.log(JSON.stringify({status:'passed',checks,scope:'Isolated adaptive DOM fixture; no network or model calls'}));
  }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
