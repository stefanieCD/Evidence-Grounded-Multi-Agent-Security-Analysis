/* Isolated browser contracts: public-data delivery and error recovery, no API fees. */
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {chromium}=require(process.env.AGENTGUARD_PLAYWRIGHT||'playwright-core');
const projection=require('../agentguard/static/collaboration-model.js'),joint=require('../agentguard/static/joint-cases.js');
let checks=0;const check=(title,value)=>{assert(value,title);checks++;};
const invocation={invocation_id:'I0001',agent_id:'network:T1',phase:'analysis',task_id:'T1',model:'Qwen/test',attempt:1,max_attempts:2};
const rows=[
 {kind:'input_manifest',actor:'intake',data:{evidence_digests:{e1:'abc'}}},
 {kind:'plan_validated',actor:'planner',data:{source:'model',tasks:[{id:'T1',role:'network',evidence_ids:['e1'],goal:'检查同场景网络证据'}]}},
 {kind:'task_started',actor:'network',data:{task_id:'T1'}},
 {kind:'model_call',actor:'network',data:{...invocation}},
 {kind:'model_error',actor:'network',data:{...invocation,code:'timeout'}},
 {kind:'retry_scheduled',actor:'supervisor',target:'network',data:{...invocation,delay_seconds:1.5,next_model:'Qwen/test'}},
 {kind:'retry_wait',actor:'supervisor',target:'network',data:{...invocation,remaining_delay_seconds:1}},
 {kind:'retry_started',actor:'network',data:{...invocation,attempt:2}},
 {kind:'model_call',actor:'network',data:{...invocation,attempt:2}},
 {kind:'model_response',actor:'network',data:{...invocation,attempt:2}},
 {kind:'retry_recovered',actor:'network',data:{...invocation,attempt:2,previous_error_codes:['timeout']}},
 {kind:'task_finished',actor:'network',data:{task_id:'T1',status:'completed',candidate_count:1}},
 {kind:'run_completed',actor:'reporter',data:{status:'completed'}}
].map((e,i)=>({...e,seq:i+1,timestamp:`2026-10-23T10:00:${String(i).padStart(2,'0')}Z`}));
const run={id:'recovery-run',mode:'api',status:'completed',finished_at:'2026-10-23T10:00:20Z',audit:{valid:true},events:rows};
(async()=>{
 check('A public replay step is not inferred from missing counters',joint.replayProgress({}).determinate===false);
 check('Committed network receipt is visible while pairing barrier holds dispatch',joint.stages({stats:{}},null,{status:'active',stage:'waiting_windows',traffic_delivered:1})[0].status==='done'&&joint.stages({stats:{}},null,{status:'active',stage:'waiting_windows',traffic_delivered:1})[1].status==='pending'&&joint.stages({stats:{}},null,{status:'active',stage:'waiting_windows',traffic_delivered:1})[3].detail.includes('不提前'));
 check('Actual input cursor is retained without fake interpolation',joint.replayProgress({cursor:2,total_batches:6}).label==='已提交 2 / 6 步');
 const backoff=projection.build(run,{follow:false,selectedEvent:6});
 check('Replay hides a future successful retry',backoff.modelHealth.recoveredCalls===0&&backoff.modelHealth.httpAttempts===1);
 check('Visible wait is separate from the actual second request',backoff.modelHealth.invocations[0].status==='backoff'&&backoff.nodes.find(n=>n.taskId==='T1').statusLabel==='退避等待');
 const started=projection.build(run,{follow:false,selectedEvent:7});check('Retry-start does not double count model_call',started.modelHealth.httpAttempts===1&&started.modelHealth.invocations[0].status==='retrying');
 const done=projection.build(run);check('Recovered request preserves original timeout',done.modelHealth.recoveredCalls===1&&done.modelHealth.attemptErrors===1&&done.modelHealth.httpAttempts===2);
 check('A successful model retry is not local fallback',done.modelHealth.localFallbacks===0&&done.nodes.find(n=>n.taskId==='T1').status==='completed');
 const failed=projection.modelHealth([...rows.slice(0,7),{seq:8,actor:'network',kind:'model_unavailable',data:{...invocation,code:'timeout',retry_stop_reason:'phase_deadline',outcome:'deadline'}},{seq:9,actor:'network',kind:'recovered',data:{task_id:'T1'}}],true);
 check('Deadline and local fallback do not inflate model recoveries',failed.recoveredCalls===0&&failed.unrecoveredCalls===1&&failed.localFallbacks===1);
 check('Ended in-flight requests do not stay falsely live',projection.modelHealth(rows.slice(0,7),true).invocations[0].status==='ended_unresolved');
 check('Legacy errors without new instrumentation do not invent a logical request',projection.modelHealth([{kind:'model_error',actor:'network',data:{code:'timeout'}}]).logicalCalls===0);
 const browser=await chromium.launch({headless:true,...(process.env.AGENTGUARD_CHROME?{executablePath:process.env.AGENTGUARD_CHROME}:{})}),page=await browser.newPage({viewport:{width:1400,height:1200}}),errors=[];page.on('pageerror',e=>errors.push(e.message));
 try{
  await page.setContent('<html><meta name="viewport" content="width=device-width"><body><main style="max-width:1100px;padding:20px;margin:auto"><section id="joint-case-cockpit" class="jc-cockpit"></section><div id="graph"></div></main></body></html>');
  for(const file of ['style.css','joint-cases.css','collaboration-graph.css'])await page.addStyleTag({content:fs.readFileSync(path.join(__dirname,'../agentguard/static',file),'utf8')});
  for(const file of ['joint-cases.js','collaboration-model.js','collaboration-graph.js'])await page.addScriptTag({content:fs.readFileSync(path.join(__dirname,'../agentguard/static',file),'utf8')});
  await page.evaluate(({run})=>{
   window.requests=[];window.openedRuns=[];window.currentRun=null;window.following=true;window.fixtureRun=run;
   window.dataset={id:'verified-fixture',title:'公开同场景数据 <img src=x onerror="window.pwned=1">',description:'同一实验记录的 Sysmon 与 PCAP',provenance:{source_url:'https://example.org/original',original_time_range:'2021-08-03T10:00:00Z / 2021-08-03T10:05:00Z',sha256:'a'.repeat(64),pairing:'original source describes same host and exercise'},counts:{windows:25,traffic:90},limitations:['公开历史数据，非生产环境代表性结论']};
   window.fixtures={datasets:[window.dataset],sessions:[],watches:[]};
   window.api=async(url,method='GET',payload)=>{window.requests.push({url,method,payload});
    if(url==='/api/paired-replays'&&method==='GET')return{datasets:window.fixtures.datasets,sessions:window.fixtures.sessions};
    if(url==='/api/joint-cases'&&method==='GET')return{watches:window.fixtures.watches};
    if(url==='/api/sources')return{sources:[]};if(url==='/api/traffic')return{feeds:[]};if(url==='/api/traffic/captures')return{sessions:[]};if(url==='/api/collaboration')return{api_available:true};
    if(url==='/api/paired-replays'&&method==='POST'){await new Promise(r=>setTimeout(r,30));const session={id:'session-1',dataset_id:payload.dataset_id,watch_id:'watch-1',mode:payload.mode,status:'active',stage:'waiting_review',cursor:1,total_batches:4,windows_delivered:8,traffic_delivered:30,traffic_unit:'packets',model_calls:7,duplicate_records:2,last_delivery_at:'2026-10-23T10:01:00Z'},watch={id:'watch-1',network_scope:'公开原场景网络',status:'processing',active_run_id:'recovery-run',mode:payload.mode,max_auto_runs:payload.max_auto_runs,stats:{scanned_artifacts:1,matched_records:1,new_evidence:2,model_calls:2,auto_runs:1},cases:[{id:'case-1',latest_run_id:'recovery-run',flow_count:1,correlation_count:1,host:'original-host',status:'running'}]};window.fixtures.sessions=[session];window.fixtures.watches=[watch];return{session,watch};}
    if(url==='/api/paired-replays/session-1/pause'||url==='/api/paired-replays/session-1/resume'){window.fixtures.sessions[0].status=url.endsWith('/pause')?'paused':'active';return{session:window.fixtures.sessions[0]};}
    throw new Error(`Unexpected fixture URL ${url}`);
   };
   window.joint=AgentJointCases.setup({api:window.api,getRun:()=>window.currentRun,isFollowing:()=>window.following,onRun:async id=>{window.openedRuns.push(id);window.currentRun={...window.fixtureRun,id};}});window.joint.setActive(true);
  },{run});
  await page.waitForSelector('#paired-replay-dataset');
  check('Dataset startup is at the top before the manual watch picker',await page.evaluate(()=>document.querySelector('#paired-replay-panel').compareDocumentPosition(document.querySelector('.jc-toolbar'))&Node.DOCUMENT_POSITION_FOLLOWING));
  check('Initial refresh is read-only and never starts a model',await page.evaluate(()=>window.requests.every(r=>r.method==='GET')));
  check('Untrusted dataset title is plain text',await page.evaluate(()=>!window.pwned&&document.querySelector('#paired-replay-panel img')===null));
  check('The page states historical data versus live delivery',(await page.locator('#paired-replay-panel').innerText()).includes('历史原始数据 · 当前持续投递'));
  await page.locator('.jp-provenance>summary').click();check('Original timestamps remain original',(await page.locator('.jp-provenance').innerText()).includes('2021-08-03'));
  check('Original source remains inspectable',await page.locator('.jp-provenance a').getAttribute('href')==='https://example.org/original');
  await page.locator('#paired-replay-mode').selectOption('api');await page.locator('#paired-replay-start').dblclick();await page.waitForFunction(()=>window.fixtures.sessions.length===1&&window.openedRuns.length>0);
  check('Repeated action creates one session and one bounded request',await page.evaluate(()=>window.requests.filter(r=>r.url==='/api/paired-replays'&&r.method==='POST').length===1));
  check('Creation uses shared bounded API contract',await page.evaluate(()=>{const p=window.requests.find(r=>r.method==='POST').payload;return p.dataset_id==='verified-fixture'&&p.mode==='api'&&p.batch_interval_seconds===5&&p.max_auto_runs===3&&p.budget_cny===.5;}));
  check('The exact new watch is selected and real run opened',await page.locator('#joint-case-watch').inputValue()==='watch-1'&&await page.evaluate(()=>window.openedRuns.includes('recovery-run')));
  check('Paired model total includes current in-flight backend calls',await page.locator('.jc-metric').last().innerText().then(t=>t.includes('模型请求（含当前运行）')&&t.includes('7')));
  check('Actual packet counters are labelled packets',(await page.locator('.jp-counts').innerText()).includes('网络数据包\n30'));
  check('Waiting on review is not converted to completion',(await page.locator('.jp-session').innerText()).includes('等待本轮复核')&&(await page.locator('.jp-stage-copy').innerText()).includes('后续步骤不会提前显示为完成'));
  await page.locator('#paired-replay-start').click();check('Viewing existing scenario does not post again',await page.evaluate(()=>window.requests.filter(r=>r.url==='/api/paired-replays'&&r.method==='POST').length===1));
  await page.locator('.jp-session').getByRole('button',{name:'暂停投递',exact:true}).click();check('Pause commits through real control API',await page.locator('.jp-session').getByRole('button',{name:'恢复投递',exact:true}).count()===1);
  check('Paused current stage does not claim review is executing',(await page.locator('.jp-session .jc-section-title').innerText()).includes('投递已暂停')&&!(await page.locator('.jp-stage-copy').innerText()).includes('正在等待真实协作'));await page.locator('.jp-session').getByRole('button',{name:'恢复投递',exact:true}).click();check('Resume commits through real control API',await page.locator('.jp-session').getByRole('button',{name:'暂停投递',exact:true}).count()===1);
  await page.evaluate(async()=>{Object.assign(window.fixtures.sessions[0],{status:'completed',stage:'completed',cursor:4,traffic_unit:'records'});await window.joint.refresh();});
  check('Metadata counts do not masquerade as packet counts',!(await page.locator('.jp-counts').innerText()).includes('网络数据包')&&(await page.locator('.jp-counts').innerText()).includes('网络记录'));
  check('Completed delivery still defers to actual review result',(await page.locator('.jp-stage-copy').innerText()).includes('是否存在降级'));
  await page.evaluate(async()=>{Object.assign(window.fixtures.sessions[0],{status:'attention',stage:'attention',can_resume:false,last_error:'先前投递未获确认；不会创建新请求'});await window.joint.refresh();});check('Non-resumable error keeps reason and blocks resume',await page.locator('.jp-session').getByRole('button',{name:'恢复投递',exact:true}).isDisabled()&&(await page.locator('.jp-session').innerText()).includes('先前投递未获确认'));
  await page.evaluate(()=>{window.joint.setActive(false);AgentCollaborationGraph.render(document.getElementById('graph'),AgentCollaborationModel.build(window.fixtureRun,{follow:false,selectedEvent:6}),{});});
  check('Graph shows backoff from real event',await page.locator('[data-graph-node="task:T1"]').getAttribute('data-model-health')==='backoff');
  check('Future recovery stays hidden in graph playback',(await page.locator('#graph-model-health').innerText()).includes('0 次重试恢复')&&!(await page.locator('.ag-health-card').innerText()).includes('模型重试恢复'));
  check('Backoff never claims second request already started',(await page.locator('.ag-health-card').innerText()).includes('1 次实际请求'));
  await page.evaluate(()=>AgentCollaborationGraph.render(document.getElementById('graph'),AgentCollaborationModel.build(window.fixtureRun),{}));
  check('Recovered graph shows exact requests and preserved error',(await page.locator('#graph-model-health').innerText()).includes('2 次实际请求 · 1 次重试恢复')&&(await page.locator('.ag-health-errors').innerText()).includes('timeout'));
  check('Recovered graph node remains completed',await page.locator('[data-graph-node="task:T1"]').getAttribute('data-status')==='completed');
  await page.locator('.ag-health-history>summary').click();check('Model handling chain preserves original event ordering',(await page.locator('.ag-health-history').innerText()).includes('#5 · 请求异常 · timeout'));
  await page.evaluate(()=>{const source=window.fixtureRun,events=[...source.events.slice(0,7),{seq:8,kind:'model_unavailable',actor:'network',data:{...source.events[3].data,code:'timeout',retry_stop_reason:'phase_deadline_exceeded',outcome:'deadline'}},{seq:9,kind:'recovered',actor:'network',data:{task_id:'T1'}},{seq:10,kind:'task_finished',actor:'network',data:{task_id:'T1',status:'completed'}},{seq:11,kind:'run_completed',actor:'reporter',data:{status:'degraded'}}];AgentCollaborationGraph.render(document.getElementById('graph'),AgentCollaborationModel.build({...source,status:'degraded',events}),{});});
  check('Unrecovered deadline stays visible alongside local fallback',(await page.locator('#graph-model-health').innerText()).includes('0 次重试恢复 · 1 次未恢复')&&(await page.locator('.ag-health-fallback').innerText()).includes('本地规则恢复'));
  check('Degraded worker does not become successful on local fallback',await page.locator('[data-graph-node="task:T1"]').getAttribute('data-status')==='degraded');
  check('Phase timeout has a human-readable stop reason',(await page.locator('.ag-health-state-copy').innerText()).includes('本次调用的阶段时限耗尽'));
  await page.setViewportSize({width:390,height:844});check('Compact screen has no document overflow',await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  if(process.env.AGENTGUARD_UI_OUTPUT){fs.mkdirSync(process.env.AGENTGUARD_UI_OUTPUT,{recursive:true});await page.setViewportSize({width:1400,height:1200});await page.screenshot({path:path.join(process.env.AGENTGUARD_UI_OUTPUT,'paired-replay-fixture.png'),fullPage:true});}
  await page.evaluate(async()=>{window.joint.setActive(false);window.fixtures.sessions=[{id:'initial-old',dataset_id:'verified-fixture',watch_id:'old-watch',status:'completed',mode:'api',created_at:'2026-10-22T00:00:00Z'},{id:'initial-latest',dataset_id:'verified-fixture',watch_id:'latest-watch',status:'active',mode:'api',created_at:'2026-10-23T00:00:00Z'}];window.fixtures.watches=[{id:'old-watch',status:'active',stats:{},cases:[]},{id:'latest-watch',status:'active',stats:{},cases:[]}];window.currentRun=null;window.joint=AgentJointCases.setup({api:window.api,getRun:()=>window.currentRun,isFollowing:()=>true,onRun:async()=>{}});await window.joint.refresh();});check('Initial workbench selects latest public paired watch',await page.locator('#joint-case-watch').inputValue()==='latest-watch');await page.locator('#joint-case-watch').selectOption('old-watch');await page.evaluate(async()=>{window.fixtures.sessions.push({id:'arrived-later',dataset_id:'verified-fixture',watch_id:'newest-watch',status:'active',created_at:'2026-10-24T00:00:00Z'});window.fixtures.watches.push({id:'newest-watch',status:'active',stats:{},cases:[]});await window.joint.refresh();});check('Later background arrivals never override manual watch selection',await page.locator('#joint-case-watch').inputValue()==='old-watch');
  await page.evaluate(async()=>{window.joint.setActive(false);window.fixtures.sessions=[{id:'follow-session',dataset_id:'verified-fixture',watch_id:'follow-watch',status:'active',mode:'api',created_at:'2026-10-23T00:00:00Z'}];window.fixtures.watches=[{id:'follow-watch',status:'processing',stats:{},active_run_id:'follow-first',cases:[{latest_run_id:'follow-first'}]}];window.currentRun=null;window.followOpened=[];window.joint=AgentJointCases.setup({api:window.api,getRun:()=>window.currentRun,isFollowing:()=>true,onRun:async id=>{window.followOpened.push(id);window.currentRun={...window.fixtureRun,id};}});window.joint.setActive(true);});await page.waitForFunction(()=>window.currentRun?.id==='follow-first');
  await page.evaluate(async()=>{window.fixtures.watches[0].active_run_id='follow-second';window.fixtures.watches[0].cases.push({latest_run_id:'follow-second'});await window.joint.refresh();});check('Current paired lineage follows its actual next round',await page.evaluate(()=>window.currentRun?.id==='follow-second'));
  await page.evaluate(async()=>{window.currentRun={...window.fixtureRun,id:'manually-selected-other-run'};window.fixtures.watches[0].active_run_id='follow-third';window.fixtures.watches[0].cases.push({latest_run_id:'follow-third'});await window.joint.refresh();});check('Manual run outside selected lineage is never stolen by the next paired round',await page.evaluate(()=>window.currentRun?.id==='manually-selected-other-run'&&!window.followOpened.includes('follow-third')));await page.evaluate(async()=>{window.currentRun={...window.fixtureRun,id:'follow-second'};window.joint.suspendFollow();await window.joint.refresh();});check('Explicit saved-run selection disables lineage following too',await page.evaluate(()=>window.currentRun.id==='follow-second')&&!(await page.locator('#joint-case-follow').isChecked()));await page.evaluate(async()=>{await window.joint.selectWatch('follow-watch');});check('Explicit watch reselection resumes its latest real run',await page.evaluate(()=>window.currentRun.id==='follow-third')&&await page.locator('#joint-case-follow').isChecked());await page.evaluate(()=>window.joint.setActive(false));
  check('No JavaScript exceptions',errors.length===0);console.log(JSON.stringify({status:'passed',checks,scope:'Isolated fixture UI and event projection; no external API calls, original-data claims, or captures'}));
 }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
