// Read-only UI acceptance for the graph, using saved public runs and GET fixtures.
// This script does not create tasks or call models. Set AGENTGUARD_PLAYWRIGHT,
// AGENTGUARD_CHROME, AGENTGUARD_BASE_URL and AGENTGUARD_QA_OUTPUT if needed.
const fs = require('fs');
const path = require('path');
const assert = require('assert');
const {chromium} = require(process.env.AGENTGUARD_PLAYWRIGHT || 'playwright-core');
const project = path.resolve(__dirname, '..');
const out = path.resolve(process.env.AGENTGUARD_QA_OUTPUT || path.join(project, 'output/v0.8.1/frontend-qa'));
const base = process.env.AGENTGUARD_BASE_URL || 'http://127.0.0.1:8765';
const ids = {sysmon:'213b5e8fc83d4294', security:'1e6704f18a0b4f7f', single:'f60480a402ce48c2'};
const saved = Object.fromEntries(Object.entries(ids).map(([key,id]) => [key, JSON.parse(fs.readFileSync(path.join(project, `output/v0.8.0/live-run-${id}.json`), 'utf8'))]));
saved.auth=JSON.parse(fs.readFileSync(path.join(project,'output/v0.7.0/live-run-90b53f195205478e.json'),'utf8'));
const clone = value => JSON.parse(JSON.stringify(value));
function progressSnapshot(run, seq){
  const next=clone(run),visible=next.events.filter(event=>event.seq<=seq),stamp=Date.parse(visible.at(-1).timestamp);
  next.events=visible;next.status='running';next.finished_at=null;next.summary='浏览器轮询夹具：截断已保存日志，不是新执行。';next.findings=[];next.rejected_findings=[];
  next.collaboration.tasks=next.collaboration.tasks.filter(task=>Date.parse(task.created_at)<=stamp).map(task=>{
    const started=visible.some(event=>event.kind==='task_started'&&event.data?.task_id===task.id);
    const finished=visible.some(event=>event.kind==='task_finished'&&event.data?.task_id===task.id);
    return {...task,status:finished?task.status:started?'running':'queued',started_at:started?task.started_at:null,finished_at:finished?task.finished_at:null,candidate_ids:finished?task.candidate_ids:[],fallback:finished?task.fallback:false};
  });
  const done=new Set(next.collaboration.tasks.filter(task=>task.finished_at).map(task=>task.id));
  next.collaboration.candidates=next.collaboration.candidates.filter(candidate=>done.has(candidate.task_id));
  next.collaboration.messages=next.collaboration.messages.filter(message=>message.event_seq<=seq);
  next.collaboration.review={rounds:[],batches:[],final_status:'pending'};
  return next;
}
fs.mkdirSync(out, {recursive:true});

(async () => {
  const report = {status:'running', scope:'Saved real logs and isolated browser GET fixtures; no backend mutations or model requests', checks:[], views:[], errors:[], blocked_mutations:[], external_requests:[]};
  const browser = await chromium.launch({headless:true, ...(process.env.AGENTGUARD_CHROME ? {executablePath:process.env.AGENTGUARD_CHROME} : {})});
  const page = await browser.newPage({viewport:{width:1440,height:1000}});
  page.on('pageerror', error => report.errors.push(error.message));
  const bootstrap = await fetch(base + '/api/bootstrap').then(response => response.json());
  const classicSummary=(bootstrap.runs||[]).find(run=>!['multi_agent_v1','windows_multi_agent_v1'].includes(run.orchestration));
  const classic=classicSummary?await fetch(base+'/api/runs/'+classicSummary.id).then(response=>response.json()):null;
  let fixture = null,showEmpty=false;
  const check = (name, condition) => {assert(condition, name); report.checks.push(name);};
  const graph = page.locator('#collaboration-graph');
  const tasks = () => graph.locator('[data-graph-node][data-task-id]');
  const task = id => graph.locator(`[data-graph-node][data-task-id="${id}"]`);
  const edge = kind => {
    const graphKind={task_assignment:'assign',candidate_submission:'handoff',recheck_request:'recheck'}[kind]||kind;
    const idScope=kind==='task_assignment'?'[data-graph-edge^="assign:"]':'[data-graph-edge]';
    return graph.locator(`${idScope}[data-kind="${graphKind}"][data-occurred="true"]`);
  };
  const statuses = () => tasks().evaluateAll(nodes => Object.fromEntries(nodes.map(node => [node.dataset.taskId,node.dataset.status])));
  const seek = async seq => {
    await page.locator('#graph-seek').evaluate((input, index) => {input.value=String(index);input.dispatchEvent(new Event('input',{bubbles:true}));}, seq - 1);
    await page.waitForFunction(index => Number(document.querySelector('#graph-seek').value) === index, seq - 1);
  };
  const choose = async id => {
    await page.locator('#collaboration-history').selectOption(id);
    await page.waitForFunction(runId => document.querySelector('#collaboration-history').value === runId, id);
    await page.waitForTimeout(120);
  };
  // Short stroke/hover transitions are not transfers. Only a transfer particle
  // or an indefinitely running SVG animation represents ongoing collaboration.
  const movingEdges = async () => await graph.locator('.ag-graph-particle:visible').count() + await graph.locator('svg').evaluateAll(nodes => nodes.flatMap(node => node.getAnimations({subtree:true})).filter(animation=>animation.playState==='running'&&animation.effect?.getTiming().iterations===Infinity).length);
  await page.route('**/*', async route => {
    const request = route.request(), url = new URL(request.url());
    const reply = body => route.fulfill({status:200,contentType:'application/json',body:JSON.stringify(body)});
    if(url.origin !== base){report.external_requests.push(request.url());return route.abort();}
    if(request.method() !== 'GET'){report.blocked_mutations.push({method:request.method(),url:request.url()});return route.abort();}
    const runs = showEmpty?[]:[fixture || saved.sysmon,saved.security,saved.single,saved.auth,...(classic?[classic]:[])];
    if(url.pathname === '/api/bootstrap')return reply({...bootstrap,runs});
    if(url.pathname === '/api/runs')return reply(runs);
    const run = runs.find(item => url.pathname === '/api/runs/' + item.id);
    if(run)return reply(run);
    return route.continue();
  });
  try {
    await page.goto(base + '/#workspace');
    await graph.waitFor({state:'visible'});
    await page.waitForFunction(() => document.querySelectorAll('#collaboration-graph [data-graph-node][data-task-id]').length===4);
    check('Saved Sysmon has exactly four actual task nodes', await tasks().count() === 4);
    check('Completed tasks retain individual task identities', JSON.stringify(Object.keys(await statuses()).sort()) === JSON.stringify(['T001','T002','T003','T004']));
    check('Completed saved run has no continuously moving graph edges', await movingEdges() === 0);
    check('Finished degraded run retains degraded label', /降级/.test(await graph.innerText()));
    check('Local host processing is explicitly identified', /本地|宿主/.test(await graph.innerText()));
    const bounds = await graph.boundingBox();
    const dashboardBounds = await page.locator('#workflow-dashboard').boundingBox();
    check('Collaboration graph is prominent above workflow detail', bounds.y < 380 && bounds.y < dashboardBounds.y);
    await task('T002').click();
    check('Clicking a task opens its own graph detail', (await page.locator('#graph-selection').innerText()).includes('T002'));
    await task('T002').focus();await page.keyboard.press('Enter');
    check('Keyboard task selection preserves node focus', await page.evaluate(()=>document.activeElement?.dataset.taskId==='T002'));
    await page.locator('#graph-details').click();
    check('Graph task detail opens the corresponding original task inspector',(await page.locator('.workflow-task-inspector').innerText()).includes('T002'));
    await seek(1);
    check('Replay first event hides all future tasks', await tasks().count() === 0);
    check('Replay first event hides future assignment handoffs', await edge('task_assignment').count() === 0);
    check('Replay is clearly labelled as a recorded sequence', /回放/.test(await page.locator('#graph-mode').innerText()));
    await seek(8);
    check('Validated plan shows four waiting tasks', await tasks().count()===4 && Object.values(await statuses()).every(status=>status==='waiting'));
    check('Plan does not imply assignment messages already occurred', await edge('task_assignment').count() === 0);
    await seek(15);
    check('Observed parallel step has exactly three running tasks and one waiting task', JSON.stringify(await statuses())===JSON.stringify({T001:'running',T002:'running',T003:'running',T004:'waiting'}));
    check('Recorded assignments connect every actual initial task', await edge('task_assignment').count() === 4);
    check('Parallel step does not expose future candidate handoffs', await edge('candidate_submission').count() === 0);
    await graph.screenshot({path:path.join(out,'graph-sysmon-parallel.png')});
    await page.locator('#graph-next').click();
    check('Next control advances one recorded event', Number(await page.locator('#graph-seek').inputValue()) === 15);
    await page.locator('#graph-prev').click();
    check('Previous control returns one recorded event', Number(await page.locator('#graph-seek').inputValue()) === 14);
    await seek(33);
    check('First completed task hands its actual candidates to review', await task('T003').getAttribute('data-status')==='completed' && await edge('candidate_submission').count()===1);
    await graph.locator('[data-graph-edge="handoff:T003"]').focus();await page.keyboard.press('Enter');
    check('Keyboard handoff selection opens its recorded event and candidate count',/33/.test(await page.locator('#graph-selection').innerText())&&/1 项候选/.test(await page.locator('#graph-selection').innerText()));
    await seek(34);
    const switched = await statuses();
    check('Scheduler starts T004 after T003 ends without exceeding peak three', switched.T003==='completed' && switched.T004==='running' && Object.values(switched).filter(value=>value==='running').length===3);
    await page.locator('#graph-play').click();
    const atPlay = Number(await page.locator('#graph-seek').inputValue());
    await page.waitForFunction(index=>Number(document.querySelector('#graph-seek').value)>index,atPlay);
    await page.locator('#graph-play').click();
    const paused = Number(await page.locator('#graph-seek').inputValue());
    await page.waitForTimeout(1000);
    check('Replay play/pause advances then preserves the recorded cursor', Number(await page.locator('#graph-seek').inputValue())===paused);
    await page.locator('#graph-latest').click();
    check('Latest control restores complete saved tasks', Object.values(await statuses()).every(value=>value==='completed'));
    check('Restored complete snapshot stops edge animation', await movingEdges()===0);

    await choose(ids.security);
    check('Security run shows four initial tasks plus one actual recheck', await tasks().count()===5);
    await seek(65);
    check('Recheck task is not exposed before request event', await task('R001').count()===0 && await edge('recheck_request').count()===0);
    await seek(66);
    check('Review request creates actual recheck node and return edge', await task('R001').getAttribute('data-status')==='waiting' && await edge('recheck_request').count()===1);
    await seek(67);
    check('Recheck only becomes running at its recorded start', await task('R001').getAttribute('data-status')==='running');
    await seek(76);
    check('Completed recheck discloses local fallback and empty output', await task('R001').getAttribute('data-status')==='degraded' && /本地/.test(await task('R001').innerText()));
    await task('R001').click();
    await graph.screenshot({path:path.join(out,'graph-security-recheck.png')});
    await page.locator('#graph-latest').click();
    check('Historical recheck edges remain non-animated', await movingEdges()===0);
    await choose(ids.single);
    check('Single-task run does not invent parallel workers', await tasks().count()===1);
    await graph.screenshot({path:path.join(out,'graph-single-task.png')});
    await choose(saved.auth.id);
    check('Existing authentication and configuration workflow renders its actual four tasks',await tasks().count()===4);
    check('Authentication graph keeps both task types',(await tasks().allTextContents()).some(text=>text.includes('日志'))&&(await tasks().allTextContents()).some(text=>text.includes('配置')));

    await choose(ids.sysmon);
    await page.setViewportSize({width:1280,height:720});
    await page.evaluate(()=>scrollTo({top:0,behavior:'instant'}));await page.waitForTimeout(100);
    const firstScreen = await graph.locator('[data-graph-node]').evaluateAll(nodes=>nodes.map(node=>({id:node.dataset.graphNode,bottom:node.getBoundingClientRect().bottom,top:node.getBoundingClientRect().top})));
    check('1280×720 first screen shows every principal node including four workers and audit output',firstScreen.length>=9&&firstScreen.every(node=>node.top>=0&&node.bottom<=720));
    await page.screenshot({path:path.join(out,'graph-workspace-1280x720.png'),fullPage:false});
    for(const width of [1440,1280,390]){
      await page.setViewportSize({width,height:width===390?844:1000});
      await page.evaluate(()=>scrollTo({top:0,behavior:'instant'}));
      await page.waitForTimeout(100);
      const scrollWidth=await page.evaluate(()=>document.documentElement.scrollWidth);
      check(`Graph workbench fits ${width}px viewport`,scrollWidth<=width);
      report.views.push({width,scrollWidth});
      await page.screenshot({path:path.join(out,`graph-workspace-${width}.png`),fullPage:false});
      await graph.screenshot({path:path.join(out,`graph-panel-${width}.png`)});
    }
    await page.setViewportSize({width:1440,height:1000});
    await page.emulateMedia({reducedMotion:'reduce'});
    await seek(14);await page.locator('#graph-play').click();await page.waitForTimeout(950);
    check('Reduced-motion preference suppresses graph edge animation',await movingEdges()===0);
    await page.locator('#graph-play').click();await page.emulateMedia({reducedMotion:'no-preference'});
    await page.locator('#graph-latest').click();

    // Same-millisecond messages must still respect the selected audit sequence.
    fixture=clone(saved.sysmon);
    fixture.events.find(event=>event.seq===9).timestamp=fixture.events.find(event=>event.seq===8).timestamp;
    fixture.collaboration.messages[0].created_at=fixture.events.find(event=>event.seq===8).timestamp;
    await choose(ids.sysmon);await seek(8);
    check('Same-timestamp later assignment does not leak across event sequence boundary',await edge('task_assignment').count()===0);
    fixture=progressSnapshot(saved.sysmon,15);
    await choose(ids.sysmon);
    await page.waitForFunction(()=>document.querySelector('#collaboration-graph [data-task-id="T003"]')?.dataset.status==='running');
    check('Running GET fixture presents the three observed active workers',Object.values(await statuses()).filter(status=>status==='running').length===3);
    check('Running GET fixture is distinguished from historical replay',/实时|执行中|跟随/.test(await page.locator('#graph-mode').innerText()));
    fixture=progressSnapshot(saved.sysmon,34);
    await page.waitForFunction(()=>document.querySelector('#collaboration-graph [data-task-id="T004"]')?.dataset.status==='running');
    check('Normal GET polling advances graph from T003 completion to T004 execution',(await statuses()).T003==='completed');
    fixture=null;
    await page.waitForFunction(()=>[...document.querySelectorAll('#collaboration-graph [data-graph-node][data-task-id]')].every(node=>node.dataset.status==='completed'));
    check('Poll completion stops edge animation and returns recorded final state',await movingEdges()===0);

    fixture=progressSnapshot(saved.sysmon,1);
    fixture.status='preparing';fixture.events=[];fixture.windows_case=null;
    fixture.preparation={status:'preparing',stages:[{stage:'hayabusa_running',message:'浏览器夹具：本地引擎准备中',created_at:saved.sysmon.created_at}]};
    fixture.collaboration.tasks=[];fixture.collaboration.plan=null;fixture.collaboration.messages=[];fixture.collaboration.candidates=[];
    await choose(ids.sysmon);
    check('Preparing input has no fabricated running agent tasks',await tasks().count()===0);
    assert(classic,'One saved classic run is required for the visibility regression');
    await choose(classic.id);
    check('Saved classic workflow hides new graph and retains original topology',await graph.isHidden()&&await page.locator('#topology').isVisible());
    fixture=null;showEmpty=true;await page.reload();await graph.waitFor({state:'visible'});
    check('New installation shows an explicit architecture preview',/预览|尚未运行/.test(await page.locator('#graph-mode').innerText()));
    check('Architecture preview creates no recorded task instances',await tasks().count()===0);
    check('Empty preview cannot start recorded replay',await page.locator('#graph-play').isDisabled()&&await page.locator('#graph-seek').isDisabled());
    check('No browser runtime errors',report.errors.length===0);
    check('No backend changes or model calls were attempted',report.blocked_mutations.length===0);
    check('Graph does not load external trackers or assets',report.external_requests.length===0);
    report.status='passed';
  } catch(error){
    report.failure=error.stack;
    await page.screenshot({path:path.join(out,'graph-failure.png'),fullPage:false}).catch(()=>{});
    throw error;
  } finally {
    fs.writeFileSync(path.join(out,'graph-browser-qa.json'),JSON.stringify(report,null,2));
    await browser.close();
  }
  console.log(JSON.stringify({status:report.status,checks:report.checks.length,views:report.views,errors:report.errors,mutations:report.blocked_mutations}));
})().catch(error=>{console.error(error.stack);process.exitCode=1;});
