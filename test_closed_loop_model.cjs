const assert=require('node:assert/strict');
const {build}=require('../agentguard/static/collaboration-model.js');
const {run}=require('./fixtures/closed-loop-run.cjs');
let checks=0;const check=(label,condition)=>{assert(condition,label);checks++;};
const at=seq=>build(run,{follow:false,selectedEvent:seq-1});
let model=at(1);
check('No future tasks or budget reservation at input event',model.coordination.queue.length===0&&model.coordination.decisions.length===0);
model=at(5);
check('Real overlap and dependency waiting are separate',model.activeTaskCount===2&&model.coordination.queue.find(t=>t.id==='T003').status==='dependency_wait');
check('Visible dependency names explain why correlation waits',model.coordination.queue.find(t=>t.id==='T003').unmet.join(',')==='T001,T002');
check('No fabricated routing before actual call',model.coordination.queue.every(t=>!t.model));
model=at(6);
check('Actual model routing is attributed only after call',model.coordination.queue.find(t=>t.id==='T001').routingReason==='任务角色显式配置');
model=at(8);
check('Backoff is not another attempt or recovered call',model.modelHealth.httpAttempts===1&&model.modelHealth.recoveredCalls===0&&model.modelHealth.invocations[0].status==='backoff');
model=at(12);
check('Recovered transport keeps its error and does not close analysis',model.modelHealth.recoveredCalls===1&&model.modelHealth.attemptErrors===1&&!model.coordination.closed);
model=at(13);
check('One completed dependency cannot release other dependency',model.coordination.queue.find(t=>t.id==='T003').unmet.join(',')==='T002');
model=at(14);
check('Dependency satisfaction and actual task start remain distinct',model.coordination.queue.find(t=>t.id==='T003').status==='ready'&&model.edges.filter(e=>e.kind==='dependency').every(e=>!e.occurred));
model=at(15);
check('Recorded start after dependencies creates satisfied edges',model.edges.filter(e=>e.kind==='dependency').every(e=>e.occurred));
model=at(19);
check('Evidence request is still pending and not received',model.coordination.stages.find(s=>s.id==='evidence').value==='1 请求待返回');
model=at(20);
check('Question selection exposes actual recorded reason',model.coordination.decisions.at(-1).data.selection_reason.includes('尚未追加'));
model=at(21);
check('Granted evidence never automatically closes the question',!model.coordination.closed&&model.coordination.pending.some(i=>i.issueId==='Q001'));
model=at(24);
check('Supplement task finish requires another review',model.coordination.stages.find(s=>s.id==='review').status==='attention'&&!model.coordination.closed);
model=at(26);
check('Review repair acceptance is not resolution',model.coordination.pending.some(i=>i.issueId==='Q001')&&!model.coordination.closed);
model=at(29);
check('Sealed completed run with unanswered issue remains attention',model.coordination.status==='attention'&&!model.coordination.closed&&model.coordination.pending.some(i=>i.detail.includes('仍缺少')));
const poisoned=structuredClone(run);poisoned.collaboration={investigation:{issues:[],status:'resolved'},tasks:[{id:'FUTURE'}],review:{repairs:[{status:'accepted'}]}};
check('Final aggregate cannot leak scheduling or closure into replay',JSON.stringify(build(poisoned,{follow:false,selectedEvent:18}))===JSON.stringify(at(19)));
const clean={...run,events:run.events.slice(0,17).concat([{seq:18,kind:'run_completed',actor:'reporter',data:{}}])};
check('Bounded closure requires recorded completed analysis and review',build(clean).coordination.closed===true);
const missingReview={...clean,events:clean.events.filter(e=>e.kind!=='review_completed')};
check('No review cannot produce bounded closure even when status completed',!build(missingReview).coordination.closed&&build(missingReview).coordination.pending.some(i=>i.id==='review:missing'));
const fallback=structuredClone(clean);fallback.events.find(e=>e.kind==='task_finished').data.execution_source='deterministic_fallback';
check('Task fallback provenance is visible without separate recovered event',build(fallback).nodes.find(n=>n.taskId==='T001').status==='degraded'&&!build(fallback).coordination.closed);
const outOfOrder=structuredClone(clean);outOfOrder.events=outOfOrder.events.filter(e=>!(e.kind==='task_started'&&e.data.task_id==='T003'));outOfOrder.events.splice(3,0,{seq:3.5,kind:'task_started',actor:'correlator',data:{task_id:'T003'}});
check('Future dependency completion cannot retroactively satisfy early start',build(outOfOrder).edges.filter(e=>e.kind==='dependency').every(e=>!e.occurred));
check('Unverified dependency chronology cannot be called a closed loop',!build(outOfOrder).coordination.closed&&build(outOfOrder).coordination.pending.some(i=>i.kind==='dependency'));
const failed=structuredClone(clean);failed.events.find(e=>e.kind==='task_finished').data.status='failed';
check('Failed task finish never satisfies dependency',build(failed).edges.find(e=>e.id==='dependency:T001:T003').occurred===false);
const guarded=structuredClone(clean);guarded.events.splice(3,0,{seq:3.1,kind:'model_budget_guard',actor:'supervisor',data:{agent_id:'network:T002',task_id:'T002',invocation_id:'I002',code:'review_call_reserve',reason:'保留复核最后一次调用'}});
const health=build(guarded).modelHealth;
check('Host budget rejection is recorded without fictitious HTTP attempt',health.guardedCalls===1&&health.httpAttempts===2&&health.invocations.find(i=>i.invocationId==='I002').attempts===0);
const scheduled=structuredClone(run);scheduled.events.splice(3,0,{seq:3.5,kind:'scheduler_dispatch',actor:'supervisor',data:{task_id:'T001',agent_id:'process:T001',ready_task_ids:['T001','T002'],critical_path_length:2,direct_dependents:1,available_slots:3}});
check('Dispatch priority appears only at scheduler decision',!build(scheduled,{follow:false,selectedEvent:2}).coordination.queue[0].scheduling&&build(scheduled,{follow:false,selectedEvent:3}).coordination.queue[0].scheduling.critical_path_length===2);
const reused=structuredClone(run),reuseGrant=reused.events[20].data;
reuseGrant.investigation.evidence_requests=[{id:'ER001',issue_id:'Q001',status:'received',evidence_ids:[],reused_evidence_ids:['E001'],reused_provenance:{evidence_origins:{E001:{analysis_id:'source-batch',record_id:'R001'}}}}];
reuseGrant.investigation.coverage.new_records=0;
const reuseModel=build(reused,{follow:false,selectedEvent:20});
check('Reused relationship evidence is not presented as a new grant',reuseModel.coordination.stages.find(s=>s.id==='evidence').value==='复用 1 条证据'&&reuseModel.investigation.disclosed_evidence_ids.length===2&&reuseModel.investigation.coverage.new_records===0);
check('Reuse keeps original per-record provenance',reuseModel.investigation.context.evidence_origins.E001.analysis_id==='source-batch');
const handoffs={id:'handoff-scope',mode:'api',status:'running',events:[
 {seq:1,kind:'agent_message',actor:'critic',data:{kind:'recheck_request',from:'critic',to:'process:S001',task_id:'S001',evidence_ids:['E001','E002'],reason:'核对父进程字段'}},
 {seq:2,kind:'agent_message',actor:'supervisor',data:{kind:'evidence_handoff',from:'supervisor',to:'process:S001',task_id:'S001',evidence_ids:['E002'],reason:'交付新增'}},
 {seq:3,kind:'agent_message',actor:'supervisor',data:{kind:'evidence_reuse',from:'supervisor',to:'process:S001',task_id:'S001',evidence_ids:['E001'],reason:'复用原记录'}}]};
const taskScope=build(handoffs).coordination.queue[0];
check('Delivery subsets cannot replace registered task goal or scope',taskScope.goal==='核对父进程字段'&&taskScope.evidenceIds.join(',')==='E001,E002');
handoffs.events.push({seq:4,kind:'task_started',actor:'process',data:{task_id:'S001',evidence_ids:['E001','E002']}});
check('Starting the task retains the registered analytical goal',build(handoffs).coordination.queue[0].goal==='核对父进程字段'&&build(handoffs).coordination.queue[0].evidenceIds.join(',')==='E001,E002');
const earlyHandoff={id:'early-delta',mode:'api',status:'running',events:[
 {seq:1,kind:'agent_message',actor:'supervisor',data:{kind:'evidence_handoff',from:'supervisor',to:'process:D001',task_id:'D001',evidence_ids:['E002'],reason:'增量交付'}},
 {seq:2,kind:'plan_validated',actor:'supervisor',data:{source:'host_live_delta',tasks:[{id:'D001',role:'process',goal:'核对新增活动与旧上下文',evidence_ids:['E001','E002'],new_evidence_ids:['E002'],reused_evidence_ids:['E001'],action:'live_evidence_delta'}]}}]};
check('Formal delta plan still enriches an earlier handoff task',build(earlyHandoff).coordination.queue[0].goal==='核对新增活动与旧上下文'&&build(earlyHandoff).coordination.queue[0].evidenceIds.join(',')==='E001,E002');
check('Subset messages retain their own distinct handoff details',build(handoffs).edges.find(e=>e.id==='evidence:S001').detail.includes('交付新增')&&build(handoffs).edges.find(e=>e.id==='reuse:S001').detail.includes('复用原记录'));
const deltaProof={source_run_id:'prior-run',source_run_digest:'a'.repeat(64),source_event_anchor:'b'.repeat(64),source_case_digest:'c'.repeat(64),prior_issues:[{source_issue_id:'Q-old-1',kind:'parent_process',anchor_ids:['E001'],status:'unresolved',source_run_id:'prior-run',review:{source:'model',reason:'父进程尚缺来源证据'}},{source_issue_id:'Q-old-2',kind:'network_context',anchor_ids:['E001'],status:'unresolved',source_run_id:'prior-run',review:{source:'host_relation',reason:'未找到网络记录'}}]};
const anchorOnly={...deltaProof};delete anchorOnly.prior_issues;
const historical={...run,audit:{valid:true},collaboration:{investigation:{live_delta:deltaProof,issues:[{kind:'parent_process',anchor_ids:['E001'],status:'resolved'}]}},events:[
 {seq:1,kind:'input_manifest',actor:'supervisor',data:{}},
 {seq:2,kind:'investigation_started',actor:'supervisor',data:{investigation:{live_delta:anchorOnly,issues:[]}}},
 {seq:3,kind:'live_delta_started',actor:'supervisor',data:{investigation:{live_delta:anchorOnly,issues:[]}}},
 {seq:4,kind:'issue_resolved',actor:'critic',data:{investigation:{live_delta:anchorOnly,issues:[{id:'Q-current-1',kind:'parent_process',anchor_ids:['E999'],status:'resolved',review:{source:'model',reason:'只核对另一个锚点'}}]}}},
 {seq:5,kind:'issue_resolved',actor:'critic',data:{investigation:{live_delta:anchorOnly,issues:[{id:'Q-current-2',kind:'parent_process',anchor_ids:['E001'],status:'resolved',review:{source:'model',reason:'当前对应问题已核对'}}]}}}
]};
const historicalAt=seq=>build(historical,{follow:false,selectedEvent:seq-1});
check('Legacy prior issues stay hidden before source-anchor event',historicalAt(2).historicalIssues.items.length===0);
check('Matching audited legacy source anchors allow frozen historical inputs',historicalAt(3).historicalIssues.items.length===2&&historicalAt(3).historicalIssues.projectionSource==='legacy_frozen');
check('Historical unresolved does not become a new Agent issue',historicalAt(3).investigation.issues.length===0&&historicalAt(3).coordination.pending.length===0&&historicalAt(3).coordination.historicalPending===2);
check('Same kind with different anchors does not clear history',historicalAt(4).historicalIssues.items.every(i=>!i.addressed));
check('Same kind and complete anchor set can show current resolved result',historicalAt(5).historicalIssues.items[0].addressed&&historicalAt(5).historicalIssues.items[0].currentReviewSource==='model'&&!historicalAt(5).historicalIssues.items[1].addressed);
check('Final current issue snapshot cannot pre-resolve historical issue',historicalAt(3).historicalIssues.items.every(i=>!i.addressed));
const badAnchor=structuredClone(historical);badAnchor.collaboration.investigation.live_delta.source_case_digest='different';const unknown=build(badAnchor,{follow:false,selectedEvent:2}).historicalIssues;
check('Mismatched legacy source proof exposes only a source link',unknown.unknown&&unknown.items.length===0&&unknown.sourceRunId==='prior-run');
const unaudited=structuredClone(historical);unaudited.audit.valid=false;
check('Unaudited legacy snapshot cannot disclose frozen history',build(unaudited,{follow:false,selectedEvent:2}).historicalIssues.unknown===true);
const modern=structuredClone(historical);modern.events[1].data.investigation.live_delta=deltaProof;
check('Modern event-carried prior issues appear at their own event boundary',build(modern,{follow:false,selectedEvent:0}).historicalIssues.items.length===0&&build(modern,{follow:false,selectedEvent:1}).historicalIssues.items.length===2);
check('Unstarted preview cannot claim completion',!build(null).coordination.closed&&build(null).coordination.queue.length===0);
console.log(JSON.stringify({status:'passed',checks,scope:'Event-only bounded closure, dependencies, repair and degradation; no API calls'}));
