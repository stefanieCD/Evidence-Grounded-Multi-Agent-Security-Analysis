// Pure event-projection tests: no server, model requests or private settings.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {build} = require('../agentguard/static/collaboration-model.js');
const fixtures = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures/graph-events.json'), 'utf8'));
const load = id => fixtures.runs[id];
let checks = 0;
const check = (label, condition) => {assert(condition, label); checks++;};
const node = (model, id) => model.nodes.find(item => item.id === id);
const edge = (model, id) => model.edges.find(item => item.id === id);
const at = (run, seq, playing = false) => build(run, {follow: false, selectedEvent: run.events.findIndex(event => event.seq === seq), playing});

const sysmon = load('213b5e8fc83d4294');
const security = load('1e6704f18a0b4f7f');
const small = load('f60480a402ce48c2');
let model = at(sysmon, 1);
check('No future tasks before validated plan', !model.nodes.some(item => item.kind === 'task'));
check('No future planner calls at manifest', node(model, 'planner').modelCalls === 0);
check('Manifest evidence count is event-derived', node(model, 'intake').evidenceCount === 19);
model = at(sysmon, 8);
check('Four planned tasks appear only at plan event', model.nodes.filter(item => item.kind === 'task').length === 4);
check('Planned routes are not recorded handoffs', model.edges.filter(item => item.id.startsWith('assign:')).every(item => !item.occurred));
model = at(sysmon, 9);
check('Only first assignment has happened', model.edges.filter(item => item.id.startsWith('assign:') && item.occurred).length === 1);
model = at(sysmon, 15);
check('Three genuinely overlapping task starts', model.activeTaskCount === 3 && model.peakParallel === 3);
check('Fourth task still waiting', node(model, 'task:T004').status === 'waiting');
check('No future worker calls or candidates', model.nodes.filter(item => item.kind === 'task').every(item => item.modelCalls === 0 && item.candidateCount === 0));
check('Paused replay never animates', model.edges.every(item => !item.active));
model = at(sysmon, 32);
check('Completion uses task_finished event', node(model, 'task:T003').status === 'completed' && model.activeTaskCount === 2);
check('Candidate count follows finished event', node(model, 'task:T003').candidateCount === 1);
check('Task finishing is not yet a recorded candidate message', !edge(model, 'handoff:T003').occurred);
check('Reviewer input waits for actual submission, not task completion', !node(model, 'critic').goal.includes('T003'));
model = at(sysmon, 33, true);
check('Message becomes visible at exact event sequence', edge(model, 'handoff:T003').occurred && edge(model, 'handoff:T003').eventSeq === 33);
check('Reviewer explains which task supplied its candidates', node(model, 'critic').goal.includes('T003（1 项候选）'));
check('Only current replay handoff animates', edge(model, 'handoff:T003').active && model.edges.filter(item => item.active).length === 1);
model = at(sysmon, 34);
check('Free worker slot starts fourth task', node(model, 'task:T004').status === 'running' && model.activeTaskCount === 3);
model = at(sysmon, 59);
check('No future successful model-review attribution', node(model, 'critic').sourceLabel === '本地规则复核');
model = at(sysmon, 69);
check('Mixed review source remains visible', node(model, 'critic').sourceLabel === '模型 + 本地复核');
check('Reviewer preserves all four actual contributors', ['T001','T002','T003','T004'].every(id => node(model, 'critic').goal.includes(id)));
model = build(sysmon, {follow: true});
check('Finished history is static', model.mode === 'history' && model.activeTaskCount === 0 && model.edges.every(item => !item.active));
check('Saved final task count is not role count', model.nodes.filter(item => item.kind === 'task').length === 4 && model.peakParallel === 3);
check('Degraded final report is explicit', node(model, 'reporter').status === 'degraded');
check('Real API attempts counted per task', node(model, 'task:T001').modelCalls === 2 && node(model, 'task:T001').modelResponses === 2);
model = at(security, 65);
check('Review suggestion alone does not precreate a recheck', !node(model, 'task:R001'));
model = at(security, 66);
check('Recheck appears when host records its task request', node(model, 'task:R001').status === 'waiting' && edge(model, 'recheck:R001').occurred);
check('Critic waits for requested recheck', node(model, 'critic').status === 'waiting');
model = at(security, 67);
check('Recheck starts independently', node(model, 'task:R001').status === 'running' && model.activeTaskCount === 1);
model = at(security, 75);
check('Local recovery does not masquerade as model success', node(model, 'task:R001').status === 'degraded' && node(model, 'task:R001').sourceLabel === '本地规则恢复');
check('Two failed API attempts remain visible', node(model, 'task:R001').modelCalls === 2 && node(model, 'task:R001').modelResponses === 0 && node(model, 'task:R001').modelErrors === 2);
check('Zero-candidate recheck retained without fake handoff', node(model, 'task:R001').candidateCount === 0 && !edge(model, 'handoff:R001').occurred);
model = at(security, 76);
check('Zero-candidate submission is still a real handoff', edge(model, 'handoff:R001').occurred && edge(model, 'handoff:R001').label === '0 项候选');
model = build(small);
check('Single task is not inflated into parallel agents', model.peakParallel === 1 && model.nodes.filter(item => item.kind === 'task').length === 1);

const poisoned = structuredClone(sysmon);
poisoned.collaboration.tasks = [{id: 'EVIL', role: 'invisible', status: 'completed', candidate_ids: ['future']}];
poisoned.collaboration.messages = [{event_seq: 0, created_at: sysmon.events[0].timestamp, kind: 'task_assignment', task_id: 'EVIL'}];
poisoned.collaboration.metrics.peak_parallel = 999;
poisoned.collaboration.review = {rounds: [{source: 'model'}]};
check('Final aggregate snapshots cannot leak into replay', JSON.stringify(at(poisoned, 15)) === JSON.stringify(at(sysmon, 15)));
model = build(null);
check('Preview does not fabricate task instances or execution', model.mode === 'preview' && model.activeTaskCount === 0 && !model.nodes.some(item => item.kind === 'task') && model.edges.every(item => !item.occurred));
const preparing = {id: 'preparing', status: 'preparing', mode: 'api', events: []};
model = build(preparing);
check('Preparing run does not fake planned tasks', model.mode === 'live' && !model.nodes.some(item => item.kind === 'task') && node(model, 'planner').modelCalls === 0);
const interrupted = {id: 'cancel', mode: 'api', status: 'cancelled', finished_at: '2026-10-22T00:00:00Z', events: sysmon.events.slice(0, 15)};
model = build(interrupted);
check('Cancelled snapshot does not retain running tasks', model.activeTaskCount === 0 && model.nodes.filter(item => item.kind === 'task').every(item => item.status === 'cancelled'));
check('Cancelled task does not gain false completion', model.nodes.every(item => item.kind !== 'task' || item.candidateCount === 0));
const stoppedEvents = sysmon.events.slice(0, 15).concat([
  {seq: 16, kind: 'task_skipped', actor: 'supervisor', data: {task_id: 'T004'}},
  {seq: 17, kind: 'run_completed', actor: 'reporter', message: '已取消；保留已发生记录', data: {}}
]);
const stopped = {...interrupted, events: stoppedEvents};
model = at(stopped, 16);
check('Skipped task closes before final seal', node(model, 'task:T004').status === 'failed' && model.activeTaskCount === 3);
model = at(stopped, 17);
check('Final seal terminates unfinished task states during replay', model.activeTaskCount === 0 && model.nodes.filter(item => item.kind === 'task').every(item => item.status === 'cancelled'));
check('Reporter distinguishes sealing from success', node(model, 'reporter').statusLabel === '已封存 · 已取消');
model = build(sysmon, {follow: false, selectedEvent: 32, selection: {kind: 'edge', id: 'handoff:T003'}});
check('Selected edge exposes its exact audit sequence', model.selection.meta.includes('#33'));
model = build(sysmon, {follow: false, selectedEvent: 14, selection: {kind: 'node', id: 'task:T004'}});
check('Selected waiting task has current-only detail', model.selection.meta.includes('等待') && model.selection.meta.includes('0 项候选'));
// Adaptive investigation snapshots are read only at their own visible event.
// The final run object must never reveal future questions or supplementary work.
const investigationStart={schema_version:1,incident:{id:'INC-abc',title:'进程关联案件',record_count:3},initial_evidence_ids:['E001'],issues:[],evidence_requests:[],coverage:{pool_records:3,initial_records:1,disclosed_records:1,new_records:0,withheld_records:2,total_source_records:500}};
const issue={id:'Q001',kind:'parent_process',question:'父进程是否有同源创建记录？',anchor_ids:['E001'],source:'host_gap',status:'pending',task_ids:[],evidence_ids:[]};
const request={id:'ER001',issue_id:'Q001',status:'requested',anchor_ids:['E001'],evidence_ids:[]};
const requestReceived={...request,status:'received',evidence_ids:['E002'],record_ids:['L000002']};
const adaptive={id:'adaptive-test',mode:'api',status:'completed',finished_at:'2026-10-22T00:05:00Z',collaboration:{investigation:{issues:[{id:'FUTURE',status:'resolved'}]}},events:[
  {seq:1,kind:'investigation_started',actor:'supervisor',data:{investigation:investigationStart}},
  {seq:2,kind:'issue_opened',actor:'critic',data:{...issue,investigation:{...investigationStart,issues:[issue]}}},
  {seq:3,kind:'evidence_requested',actor:'critic',data:{...request,investigation:{...investigationStart,issues:[issue],evidence_requests:[request]}}},
  {seq:4,kind:'evidence_received',actor:'supervisor',data:{...requestReceived,investigation:{...investigationStart,issues:[{...issue,status:'investigating',evidence_ids:['E002']}],evidence_requests:[requestReceived],coverage:{...investigationStart.coverage,disclosed_records:2,new_records:1,withheld_records:1}}}},
  {seq:5,kind:'agent_message',actor:'critic',data:{kind:'recheck_request',from:'critic',to:'process:S001',task_id:'S001',issue_id:'Q001',evidence_ids:['E001','E002'],reason:issue.question}},
  {seq:6,kind:'agent_message',actor:'supervisor',data:{kind:'evidence_handoff',from:'supervisor',to:'process:S001',task_id:'S001',issue_id:'Q001',evidence_ids:['E002'],reason:'同主机、同进程关系补充授权'}},
  {seq:7,kind:'task_started',actor:'process',data:{task_id:'S001'}},
  {seq:8,kind:'task_finished',actor:'process',data:{task_id:'S001',status:'completed',candidate_count:0}},
  {seq:9,kind:'issue_unresolved',actor:'critic',data:{...issue,status:'unresolved',reason:'补证只证明关联，仍不足以回答完整来源',investigation:{...investigationStart,issues:[{...issue,status:'unresolved',task_ids:['S001'],evidence_ids:['E002'],review:{source:'model',status:'unresolved',reason:'补证只证明关联'}}],evidence_requests:[requestReceived],coverage:{...investigationStart.coverage,disclosed_records:2,new_records:1,withheld_records:1}}}}
]};
model=at(adaptive,1);
check('Final investigation snapshot cannot leak future questions',model.investigation.issues.length===0);
check('Initial investigation disclosure is distinct from stored pool',model.investigation.disclosed_evidence_ids.join(',')==='E001'&&model.investigation.coverage.pool_records===3);
model=at(adaptive,3);
check('Requested evidence is not counted as received',model.investigation.disclosed_evidence_ids.join(',')==='E001'&&model.investigation.evidence_requests[0].status==='requested');
check('Evidence request cannot invent a supplementary task',!node(model,'task:S001'));
model=at(adaptive,4);
check('Supplementary evidence appears only at recorded grant',model.investigation.disclosed_evidence_ids.join(',')==='E001,E002'&&model.investigation.coverage.new_records===1);
check('Grant alone is not a resolved question',model.investigation.issues[0].status!=='resolved');
model=at(adaptive,5);
check('Question dispatch creates identified supplementary task',node(model,'task:S001').supplementary&&node(model,'task:S001').issue_id==='Q001');
check('Question dispatch is a real reviewer edge',edge(model,'recheck:S001').from==='critic'&&edge(model,'recheck:S001').occurred);
model=at(adaptive,6,true);
check('Supplementary grant retains both reviewer and host handoffs',edge(model,'recheck:S001').from==='critic'&&edge(model,'evidence:S001').from==='host');
check('Supplementary grant animates only at its event',edge(model,'evidence:S001').active&&!edge(model,'recheck:S001').active);
model=at(adaptive,8);
check('Supplementary task completion cannot automatically resolve a question',node(model,'task:S001').status==='completed'&&model.investigation.issues[0].status!=='resolved');
model=at(adaptive,9);
check('Unresolved reviewer result remains explicitly unresolved',model.investigation.issues[0].status==='unresolved'&&model.investigation.issues[0].review.source==='model');
check('Adaptive history does not imply ongoing evidence transfer',build(adaptive).edges.every(item=>!item.active));
const snapshotLinked=structuredClone(adaptive);
for(const event of snapshotLinked.events)if(event.kind==='agent_message')delete event.data.issue_id;
check('Missing message issue ID does not borrow a future mapping',node(at(snapshotLinked,6),'task:S001').issue_id===null);
check('Explicit visible investigation mapping attaches the task to its question',node(at(snapshotLinked,9),'task:S001').issue_id==='Q001');
const endorsed=structuredClone(adaptive);
endorsed.collaboration.investigation={issues:[{...issue,requested_by:['host','model'],model_reason:'最终快照不能提前显示'}]};
Object.assign(endorsed.events[3].data.investigation.issues[0],{requested_by:['host','model'],model_reason:'需要同源父进程创建事件核对启动来源'});
check('Future model endorsement cannot leak through the final investigation snapshot',!at(endorsed,3).investigation.issues[0].requested_by?.includes('model')&&!at(endorsed,3).investigation.issues[0].model_reason);
check('Recorded model endorsement preserves host discovery provenance',at(endorsed,4).investigation.issues[0].source==='host_gap'&&at(endorsed,4).investigation.issues[0].requested_by.includes('model')&&at(endorsed,4).investigation.issues[0].model_reason==='需要同源父进程创建事件核对启动来源');
console.log(JSON.stringify({status: 'passed', checks, scope: 'Pure event projection; saved public lab runs and isolated adaptive fixtures; no network or API calls'}));
