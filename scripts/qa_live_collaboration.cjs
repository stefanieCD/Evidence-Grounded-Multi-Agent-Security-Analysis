// GET-only UI regression for live cooperation visibility. Never starts a task.
// Run with AGENTGUARD_PLAYWRIGHT / AGENTGUARD_CHROME if not on PATH.
const fs = require('fs');
const path = require('path');
const assert = require('assert');
const {chromium} = require(process.env.AGENTGUARD_PLAYWRIGHT || 'playwright-core');
const root = path.resolve(__dirname, '..');
const base = process.env.AGENTGUARD_BASE_URL || 'http://127.0.0.1:8765';
const out = path.resolve(process.env.AGENTGUARD_QA_OUTPUT || path.join(root, 'output/v0.8.2/frontend-qa'));
const saved = JSON.parse(fs.readFileSync(path.join(root, 'output/v0.8.0/live-run-213b5e8fc83d4294.json'), 'utf8'));
const clone = value => JSON.parse(JSON.stringify(value));

function progress(seq) {
  const run = clone(saved);
  run.events = run.events.filter(event => event.seq <= seq);
  run.status = 'running'; run.finished_at = null;
  run.summary = 'GET-only browser fixture from saved public event records; not a fresh model experiment.';
  run.findings = []; run.rejected_findings = [];
  const seen = new Set(run.events.flatMap(event => event.kind === 'plan_validated' ? (event.data?.tasks || []).map(task => task.id) : event.data?.task_id ? [event.data.task_id] : []));
  run.collaboration.tasks = run.collaboration.tasks.filter(task => seen.has(task.id)).map(task => {
    const start = run.events.find(event => event.kind === 'task_started' && event.data?.task_id === task.id);
    const finish = run.events.findLast(event => event.kind === 'task_finished' && event.data?.task_id === task.id);
    return {...task, status: finish ? task.status : start ? 'running' : 'queued', started_at: start?.timestamp || null,
      finished_at: finish?.timestamp || null, candidate_ids: finish ? task.candidate_ids : [], fallback: finish ? task.fallback : false};
  });
  const done = new Set(run.collaboration.tasks.filter(task => task.finished_at).map(task => task.id));
  run.collaboration.messages = run.collaboration.messages.filter(message => message.event_seq <= seq);
  run.collaboration.candidates = run.collaboration.candidates.filter(candidate => done.has(candidate.task_id));
  run.collaboration.review = {rounds:[], batches:[], final_status:'pending'};
  return run;
}

(async () => {
  fs.mkdirSync(out, {recursive:true});
  const report = {status:'running', scope:'Read-only GET fixtures, saved public Sysmon events; no actual model execution', checks:[], errors:[], mutations:[], external_requests:[], screenshots:[]};
  const boot = await fetch(base + '/api/bootstrap').then(response => response.json());
  const demoSummary = boot.runs.find(run => run.mode === 'demo' && run.orchestration === 'multi_agent_v1');
  assert(demoSummary, 'A genuine saved offline run is required');
  const demo = await fetch(base + '/api/runs/' + demoSummary.id).then(response => response.json());
  let fixture = progress(2);
  const browser = await chromium.launch({headless:true, ...(process.env.AGENTGUARD_CHROME ? {executablePath:process.env.AGENTGUARD_CHROME} : {})});
  const page = await browser.newPage({viewport:{width:1280,height:720}});
  page.on('pageerror', error => report.errors.push(error.message));
  let reads = 0;
  await page.route('**/*', async route => {
    const request = route.request(), url = new URL(request.url());
    if (url.origin !== base) {report.external_requests.push(request.url()); return route.abort();}
    if (request.method() !== 'GET') {report.mutations.push(request.url()); return route.abort();}
    const reply = body => route.fulfill({status:200,contentType:'application/json',body:JSON.stringify(body)});
    if (url.pathname === '/api/bootstrap') return reply({...boot,runs:[fixture,demo]});
    if (url.pathname === '/api/runs') return reply([fixture,demo]);
    if (url.pathname === '/api/runs/' + saved.id) {reads++; return reply(fixture);}
    if (url.pathname === '/api/runs/' + demo.id) return reply(demo);
    return route.continue();
  });
  const graph = page.locator('#collaboration-graph');
  const task = id => graph.locator(`[data-graph-node="task:${id}"]`);
  const particles = () => graph.locator('.ag-graph-particle:visible');
  const check = (name, condition) => {assert(condition, name); report.checks.push(name);};
  const choose = async id => {
    await page.locator('#collaboration-history').selectOption(id);
    await page.waitForFunction(value => document.querySelector('#collaboration-graph').dataset.runId === value, id);
    await page.waitForTimeout(100);
  };
  const seek = async seq => {
    await page.locator('#graph-seek').evaluate((input,index) => {input.value=String(index);input.dispatchEvent(new Event('input',{bubbles:true}));},seq-1);
  };
  const shot = async name => {await page.screenshot({path:path.join(out,name),fullPage:false});report.screenshots.push(name);};
  try {
    await page.goto(base + '/#workspace');
    await graph.waitFor({state:'visible'});
    await page.waitForFunction(() => document.querySelector('#collaboration-graph')?.dataset.mode === 'live');
    check('Planner-only execution counts one active Agent even with zero analysis tasks', (await graph.locator('.ag-graph-metrics > span').first().innerText()).replace(/\s/g,'') === '1个Agent执行中' && await graph.locator('[data-graph-node][data-task-id]').count() === 0 && await graph.locator('[data-graph-node="planner"]').getAttribute('data-status') === 'running');
    check('Peak metric explicitly measures analysis-task parallelism', (await graph.locator('.ag-graph-metrics > span').nth(1).innerText()).includes('分析并行峰值'));
    await shot('live-planner-only.png');
    fixture = progress(8);
    await page.waitForFunction(() => document.querySelector('#graph-current-event')?.textContent.includes('#8'));
    check('Fresh live fixture stays in live mode', await graph.getAttribute('data-mode') === 'live');
    check('Live playback control cannot switch execution into historical replay', await page.locator('#graph-play').isDisabled());
    check('Live playback control clearly says following current execution', /实时|跟随/.test(await page.locator('#graph-play').getAttribute('aria-label')));
    check('Input and local host are not labelled as model agents', !(await graph.locator('[data-graph-node="intake"]').innerText()).includes('Agent') && !(await graph.locator('[data-graph-node="host"]').innerText()).includes('Agent'));
    check('Planner and reviewer have visible Agent identities', /Agent/i.test(await graph.locator('[data-graph-node="planner"]').innerText()) && /Agent/i.test(await graph.locator('[data-graph-node="critic"]').innerText()));
    check('Live previous/next/seek controls cannot accidentally enter replay', await page.locator('#graph-prev').isDisabled() && await page.locator('#graph-next').isDisabled() && await page.locator('#graph-seek').isDisabled());
    check('Recent handoff panel does not invent initial messages', await page.locator('#graph-recent-handoffs [data-handoff-seq]').count() === 0);
    check('Before assignment no real transfer is claimed', await graph.locator('[data-graph-edge^="assign:"][data-occurred="true"]').count() === 0);
    const priorReads = reads;
    fixture = progress(21);
    await page.waitForFunction(() => document.querySelector('#graph-current-event')?.textContent.includes('#21'));
    check('Normal GET polling observes the next run snapshot', reads > priorReads);
    check('Three actual independent tasks become visibly active', await graph.locator('[data-graph-node][data-task-id][data-status="running"]').count() === 3);
    check('Parallel worker stage counts three active Agents', (await graph.locator('.ag-graph-metrics > span').first().innerText()).replace(/\s/g,'') === '3个Agent执行中');
    check('Fourth planned task still waits', await task('T004').getAttribute('data-status') === 'waiting');
    check('All workers visibly carry their actual Agent task identities', (await graph.locator('[data-graph-node][data-task-id]').allTextContents()).every(text => /Agent/i.test(text) && /T00[1-4]/.test(text)));
    check('Fresh batch of assignment records is visible even when the latest event is model_call', await graph.locator('[data-graph-edge^="assign:"][data-occurred="true"]').count() === 4 && /#21/.test(await page.locator('#graph-current-event').innerText()));
    check('Recent handoff panel retains the last three actual assignments in order', JSON.stringify(await page.locator('#graph-recent-handoffs [data-handoff-seq]').evaluateAll(nodes => nodes.map(node => Number(node.dataset.handoffSeq)))) === JSON.stringify([12,11,10]));
    check('Actual assignment entries identify sender and recipient Agents', (await page.locator('#graph-recent-handoffs').innerText()).includes('Agent') && /已发生/.test(await page.locator('#graph-recent-handoffs').innerText()));
    await page.waitForFunction(() => document.querySelectorAll('#collaboration-graph .ag-graph-particle').length >= 3);
    check('Observed assignment events pulse despite a later model-call event in the same poll', await particles().count() >= 3);
    const motion = await graph.locator('[data-graph-edge="assign:T001"] animateMotion').elementHandle();
    assert(motion, 'Active assignment motion element exists');
    const readsAtPulse = reads;
    await page.waitForTimeout(800);
    const currentMotion = await graph.locator('[data-graph-edge="assign:T001"] animateMotion').elementHandle();
    check('Ongoing GET polling does not recreate or restart an unchanged transfer animation', reads > readsAtPulse && !!currentMotion && await motion.evaluate((old,current) => old === current, currentMotion));
    await shot('live-three-agent-parallel.png');
    await page.waitForTimeout(2600);
    check('Recent-transfer pulse expires without inventing continuous traffic', await particles().count() === 0);
    check('Pulse expiry does not change the live task states', await task('T001').getAttribute('data-status') === 'running');

    fixture = progress(33);
    await page.waitForFunction(() => document.querySelector('#graph-current-event')?.textContent.includes('#33'));
    check('Actual candidate submission produces its own observed handoff', await graph.locator('[data-graph-edge="handoff:T003"][data-occurred="true"]').count() === 1);
    check('Only the completed worker leaves active analysis', await task('T003').getAttribute('data-status') === 'completed' && await task('T001').getAttribute('data-status') === 'running');
    check('Recent transfer feed retains the actual candidate event and its sending Agent', await page.locator('#graph-recent-handoffs [data-handoff-seq="33"]').count() === 1 && /T003/.test(await page.locator('#graph-recent-handoffs').innerText()));
    await page.locator('#graph-recent-handoffs [data-handoff-seq="33"]').click();
    check('Inspecting a live transfer preserves follow mode and shows its event provenance', await graph.getAttribute('data-mode') === 'live' && /33/.test(await page.locator('#graph-selection').innerText()));
    await shot('live-candidate-handoff.png');
    fixture = progress(57);
    await page.waitForFunction(() => document.querySelector('#graph-current-event')?.textContent.includes('#57'));
    check('Reviewer-only execution counts one active Agent after all analysis tasks finish', (await graph.locator('.ag-graph-metrics > span').first().innerText()).replace(/\s/g,'') === '1个Agent执行中' && await graph.locator('[data-graph-node="critic"]').getAttribute('data-status') === 'running' && await graph.locator('[data-graph-node][data-task-id][data-status="running"]').count() === 0);
    await shot('live-reviewer-only.png');
    fixture = clone(saved);
    await page.waitForFunction(() => document.querySelector('#collaboration-graph')?.dataset.mode === 'history');
    check('Finished run has no active Agents', (await graph.locator('.ag-graph-metrics > span').first().innerText()).replace(/\s/g,'') === '0个Agent执行中');
    check('Finishing a live run immediately stops transfer animation', await particles().count() === 0);
    check('Finished run can be replayed only after returning to historical results', await page.locator('#graph-play').isEnabled());
    check('Completed mixed review stays explicitly disclosed', /模型.*本地|本地.*模型/.test(await graph.locator('[data-graph-node="critic"]').innerText()));
    await shot('live-finished-review.png');

    // Give the next assignment exactly the same timestamp as planning. Sequence
    // filtering, not timestamp rounding, must still keep the message hidden.
    fixture = clone(saved);
    fixture.events.find(event => event.seq === 9).timestamp = fixture.events.find(event => event.seq === 8).timestamp;
    fixture.collaboration.messages[0].created_at = fixture.events.find(event => event.seq === 8).timestamp;
    await choose(saved.id); await seek(8);
    check('Same-millisecond future assignment is not visible during replay', await graph.locator('[data-graph-edge^="assign:"][data-occurred="true"]').count() === 0);
    check('Replay recent-transfer feed cannot leak same-timestamp future messages', await page.locator('#graph-recent-handoffs [data-handoff-seq]').count() === 0);
    check('Paused historical replay has no live transfer pulses', await particles().count() === 0);
    await choose(demo.id);
    check('Real saved offline demo is clearly labelled as non-model execution', /离线|非模型/.test(await page.locator('#collaboration-mode').innerText()));
    check('Offline task cards never claim actual API requests', !(await graph.innerText()).includes('实际 API') && !(await graph.innerText()).includes('API 0/'));
    fixture = clone(saved); await choose(saved.id);
    for (const width of [1280,390]) {
      await page.setViewportSize({width,height:width === 390 ? 844 : 720});
      if (width === 1280) {
        await page.evaluate(() => scrollTo({top:0,behavior:'instant'}));
        check('1280×720 first screen still shows all principal nodes with transfer panel', await graph.locator('[data-graph-node]').evaluateAll(nodes => nodes.length >= 9 && nodes.every(node => {const r=node.getBoundingClientRect();return r.top>=0&&r.bottom<=720;})));
      }
      check(`New transfer panel fits the ${width}px page`, await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    }
    check('No browser runtime errors', report.errors.length === 0);
    check('No modifying requests or model calls attempted', report.mutations.length === 0);
    check('No external assets or third-party requests', report.external_requests.length === 0);
    report.status = 'passed';
  } catch(error) {
    report.failure = error.stack;
    await page.screenshot({path:path.join(out,'live-collaboration-failure.png'),fullPage:false}).catch(()=>{});
    throw error;
  } finally {
    fs.writeFileSync(path.join(out,'live-collaboration-qa.json'), JSON.stringify(report,null,2));
    await browser.close();
  }
  console.log(JSON.stringify({status:report.status,checks:report.checks.length,errors:report.errors,mutations:report.mutations,external_requests:report.external_requests}));
})().catch(error => {console.error(error.stack);process.exitCode=1;});
