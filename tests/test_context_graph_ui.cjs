// Compact initial origin map and later summary snapshots; all data is an isolated fixture.
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {build}=require('../agentguard/static/collaboration-model.js');
const {chromium}=require(process.env.AGENTGUARD_PLAYWRIGHT||'playwright-core');
const origin={E001:{analysis_id:'batch-a',record_id:'L000001',scope:'primary'},E002:{analysis_id:'batch-b',record_id:'L000039',scope:'cross_batch'}};
const context={window_seconds:300,source_summaries:[{analysis_id:'batch-a',filename:'主批次.xml',selected_records:0},{analysis_id:'batch-b',filename:'上下文 <img src=x onerror="window.injected=true">.xml',selected_records:1}],coverage:{added_records:1,duplicate_records:4}};
const base={schema_version:2,context,incident:{id:'INC-fixture',title:'跨来源夹具',host:'HOST-A'},initial_evidence_ids:['E001'],issues:[],evidence_requests:[],coverage:{pool_records:2,initial_records:1,disclosed_records:1,withheld_records:1,new_records:0}};
const request={id:'ER001',issue_id:'Q001',status:'received',evidence_ids:['E002'],evidence_origins:{E002:origin.E002}};
const events=[{seq:1,kind:'investigation_started',actor:'supervisor',data:{context:{...context,evidence_origins:origin},investigation:base}},
  {seq:2,kind:'evidence_requested',actor:'supervisor',data:{investigation:{...base,evidence_requests:[{...request,status:'requested',evidence_ids:[],evidence_origins:{}}]}}},
  {seq:3,kind:'evidence_received',actor:'supervisor',data:{...request,investigation:{...base,evidence_requests:[request],coverage:{...base.coverage,disclosed_records:2,withheld_records:0,new_records:1,cross_batch_records:1}}}},
  {seq:4,kind:'agent_message',actor:'supervisor',data:{kind:'evidence_handoff',from:'supervisor',to:'process:S001',task_id:'S001',issue_id:'Q001',evidence_ids:['E002'],reason:'跨批次父进程记录'}},
  {seq:5,kind:'model_call',actor:'process',data:{task_id:'S001',model:'Qwen/Qwen3.5-35B-A3B',model_selection:{mode:'dispatcher',reason:'进程分析按本地策略选择',source:'host_policy',role:'process',stage:'analysis'}}}];
const run={id:'context-ui-fixture',mode:'api',status:'completed',finished_at:'2026-10-22T00:00:00Z',orchestration:'windows_multi_agent_v1',events,collaboration:{investigation:{context:{evidence_origins:{FUTURE:{analysis_id:'future-batch'}}}}}};
(async()=>{let checks=0;const check=(label,value)=>{assert(value,label);checks++;};
  check('Later summary snapshots retain the initial event origin map',build(run,{follow:false,selectedEvent:1}).investigation.context.evidence_origins.E002.analysis_id==='batch-b');
  check('Requested context is not treated as granted',build(run,{follow:false,selectedEvent:1}).investigation.disclosed_evidence_ids.join(',')==='E001');
  check('Final case metadata cannot leak future origins',!build(run,{follow:false,selectedEvent:1}).investigation.context.evidence_origins.FUTURE);
  const browser=await chromium.launch({headless:true,...(process.env.AGENTGUARD_CHROME?{executablePath:process.env.AGENTGUARD_CHROME}:{})}),page=await browser.newPage({viewport:{width:1200,height:1000}}),errors=[];page.on('pageerror',error=>errors.push(error.message));
  try{await page.setContent('<html><meta name="viewport" content="width=device-width"><body><main class="page active" style="display:block;margin:auto;max-width:1100px;padding:20px"><div id="graph"></div></main></body></html>');
    for(const file of ['style.css','collaboration-graph.css'])await page.addStyleTag({content:fs.readFileSync(path.join(__dirname,'../agentguard/static',file),'utf8')});for(const file of ['collaboration-model.js','collaboration-graph.js'])await page.addScriptTag({content:fs.readFileSync(path.join(__dirname,'../agentguard/static',file),'utf8')});
    const render=async seq=>page.evaluate(({run,seq})=>{window.selections=[];window.AgentCollaborationGraph.render(document.querySelector('#graph'),window.AgentCollaborationModel.build(run,{follow:false,selectedEvent:seq-1}),{evidence:id=>window.selections.push(id)});},{run,seq});
    await render(1);check('Source nodes clearly separate candidate pool from actual grants',(await page.locator('[data-source-batch="batch-b"]').innerText()).includes('已授权 0 条')&&await page.locator('.ag-source-handoff').count()===0);
    check('Primary source count includes original records despite zero additional rows',(await page.locator('[data-source-batch="batch-a"]').innerText()).includes('入池 1 条'));
    check('Source filenames remain untrusted text',await page.locator('#graph-context-sources img').count()===0&&(await page.locator('#graph-context-sources').innerText()).includes('<img src=x')&&!await page.evaluate(()=>window.injected));
    await render(2);check('Request-only snapshot cannot create a grant handoff',await page.locator('.ag-source-handoff').count()===0&&(await page.locator('[data-source-batch="batch-b"]').innerText()).includes('已授权 0 条'));
    await render(3);check('Received source handoff identifies original batch and record',(await page.locator('[data-source-request="ER001"]').innerText()).includes('batch-b / L000039 · 跨批次')&&(await page.locator('[data-source-batch="batch-b"]').innerText()).includes('已授权 1 条'));
    await page.getByRole('button',{name:'E002 ↗',exact:true}).click();check('Cross-source grant opens the exact evidence reference',JSON.stringify(await page.evaluate(()=>window.selections))==='["E002"]');
    await render(4);check('Source grant connects to the actual supplementary worker',await page.locator('[data-graph-edge="evidence:S001"]').count()===1&&await page.locator('[data-task-id="S001"]').count()===1);
    check('Task node has no model badge before its actual request',await page.locator('[data-task-id="S001"] .ag-node-model').count()===0);
    await render(5);check('Actual node shows model identity and scheduling reason',(await page.locator('[data-task-id="S001"] .ag-node-model').innerText()).includes('Qwen3.5-35B-A3B')&&(await page.locator('[data-task-id="S001"] .ag-node-model').getAttribute('title')).includes('进程分析按本地策略选择'));
    await page.setViewportSize({width:390,height:844});check('Source flow fits mobile without document overflow',await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth));check('Fixture has no JavaScript errors',errors.length===0);
    console.log(JSON.stringify({status:'passed',checks,scope:'Cross-batch event-projection and DOM fixtures; no network'}));
  }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
