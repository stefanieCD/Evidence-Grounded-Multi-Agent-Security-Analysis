/* Event-only projection for the collaboration graph. No final task snapshot is
 * consulted while replaying: an event sequence, not wall-clock rounding, is
 * the visibility boundary for tasks, handoffs, usage and review results. */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  if (root) root.AgentCollaborationModel = api;
})(typeof window !== "undefined" ? window : null, function () {
  "use strict";
  const array = value => Array.isArray(value) ? value : [];
  const string = value => value == null ? "" : String(value);
  const labels = {
    intake: "证据接入", planner: "任务规划", log: "日志分析", config: "配置审查",
    windows: "Windows 事件", process: "进程与主机", network: "网络与 DNS",
    correlator: "关联分析", critic: "交叉复核", host: "宿主核验", reporter: "结果封存"
  };
  const statuses = {waiting: "等待", running: "执行中", completed: "已完成", degraded: "本地降级", failed: "未完成", cancelled: "已取消"};
  const sources = {model: "模型规划", deterministic: "本地规则", fallback: "本地降级", mixed: "模型 + 本地复核", host_continuation: "本地续查调度", host_live_delta:"本地增量调度"};
  const terminalStatuses = new Set(["completed", "failed", "cancelled", "interrupted", "partial"]);
  const eventLabels = {
    input_manifest: "证据登记", plan_validated: "任务分配已验证", task_started: "分析任务开始",
    task_finished: "分析任务结束", task_skipped: "任务未启动", model_call: "发起模型请求",
    model_response: "收到模型输出", model_error: "模型请求异常", tool_decision: "宿主工具授权",
    recovered: "本地规则恢复", review_batch_completed: "完成一批复核", review_completed: "本轮复核完成",
    finding_accepted: "宿主接纳线索", finding_rejected: "宿主拒绝候选", run_completed: "运行已封存",
    plan_repair_requested: "请求修正规划", plan_repair_outcome: "规划修正结果", retry_scheduled: "安排有限重试",
    review_repair_requested: "修正复核回答结构", review_repair_outcome: "复核结构修正结果", followup_scheduled: "选择下一项补证问题",
    review_budget_reserved: "为交叉复核保留额度", model_budget_guard: "为后续协作保留预算", scheduler_dispatch: "宿主安排可执行任务",
    retry_wait: "退避等待", retry_started: "实际重试已发起", retry_recovered: "模型重试恢复", model_unavailable: "模型未恢复",
    investigation_started: "案件调查已登记", incident_registered: "案件已聚合", issue_opened: "提出待核查问题",
    evidence_requested: "请求补充证据", evidence_received: "补充证据已授权", evidence_unavailable: "未取得补充证据",
    issue_resolved: "问题已核对", issue_unresolved: "问题仍待确认", issue_requested:"模型提出核查问题",
    issue_reviewed:"问题回答已复核", investigation_completed:"案件调查本轮完成", investigation_stopped:"案件调查已停止",
    issue_reopened:"分歧重新进入核查",followup_started:"追加补证与复核开始",followup_completed:"本轮追加核查结束",followup_stopped:"追加核查停止",evidence_reuse:"复用已授权证据",live_delta_started:"新日志增量核查开始",live_delta_completed:"新日志增量复核完成"
  };
  const messageLabels = {task_assignment: "分派任务", candidate_submission: "提交候选", recheck_request: "退回重查", evidence_handoff: "补证交接", evidence_reuse:"复用证据核查", tool_feedback: "工具结果回送"};

  function modelHealth(events, terminal = false) {
    const calls = new Map(), relevant = new Set(['model_call','model_response','model_error','retry_scheduled','retry_wait','retry_started','retry_recovered','model_unavailable','model_budget_guard']);
    for (const event of events) {
      const d=event.data||{};if(!relevant.has(event.kind)||!d.invocation_id)continue;
      const actor=string(d.agent_id).split(':')[0]||(event.actor==='supervisor'?event.target:event.actor),key=[actor,d.task_id||'',d.invocation_id].join(':');
      const item=calls.get(key)||{id:key,invocationId:d.invocation_id,actor,taskId:d.task_id||null,phase:d.phase||null,attempts:0,errors:[],history:[],status:'waiting'};
      item.phase=d.phase||item.phase;item.attempt=d.attempt??item.attempt;item.maxAttempts=d.max_attempts??item.maxAttempts;item.model=d.model_requested||d.model||item.model;item.lastSeq=event.seq;item.data=d;
      if(event.kind==='model_call'){item.attempts++;item.status=item.attempt>1?'retrying':'requesting';}
      if(event.kind==='model_error'){item.errors.push({code:d.code||'unknown',attempt:d.attempt,seq:event.seq});item.status='error';}
      if(['retry_scheduled','retry_wait'].includes(event.kind)){item.status='backoff';item.nextModel=d.next_model||item.nextModel;item.delaySeconds=d.remaining_delay_seconds??d.delay_seconds??d.retry_in_seconds;}
      if(event.kind==='retry_started')item.status='retrying';
      if(event.kind==='model_response')item.status='responded';
      if(event.kind==='retry_recovered')item.status='recovered';
      if(event.kind==='model_budget_guard'){item.status='budget_guard';item.stopReason=d.retry_stop_reason||d.code;item.guardReason=d.reason;}
      if(event.kind==='model_unavailable'){item.status=d.outcome==='cancelled'?'cancelled':d.outcome==='deadline'?'deadline':'unrecovered';item.stopReason=d.retry_stop_reason||d.code;}
      item.history.push({seq:event.seq,kind:event.kind,code:d.code,attempt:d.attempt,delaySeconds:d.remaining_delay_seconds??d.delay_seconds});calls.set(key,item);
    }
    const invocations=[...calls.values()];if(terminal)for(const item of invocations)if(['requesting','retrying','backoff','error','waiting'].includes(item.status))item.status='ended_unresolved';
    return {invocations,logicalCalls:invocations.length,httpAttempts:events.filter(e=>e.kind==='model_call'&&e.data?.invocation_id).length,attemptErrors:invocations.reduce((n,i)=>n+i.errors.length,0),recoveredCalls:invocations.filter(i=>i.status==='recovered').length,unrecoveredCalls:invocations.filter(i=>['unrecovered','deadline','ended_unresolved'].includes(i.status)).length,cancelledCalls:invocations.filter(i=>i.status==='cancelled').length,guardedCalls:invocations.filter(i=>i.guardReason||i.status==='budget_guard').length,activeCalls:invocations.filter(i=>['requesting','retrying','backoff','error','waiting'].includes(i.status)).length,localFallbacks:events.filter(e=>['recovered','review_fallback'].includes(e.kind)).length};
  }

  function coordination(events, tasks, issues, requests, plan, reviews, health, terminal, roleLabel, nodes, historical) {
    // Summaries and explanations have the same event boundary as the graph.
    // Do not infer closure from a saved run status or a successful HTTP response.
    const queue = [...tasks.values()].map(task => {
      const dependencies = task.depends_on.map(id => ({id, status:tasks.get(id)?.status || 'unknown'}));
      const unmet = dependencies.filter(item => item.status !== 'completed').map(item => item.id);
      const route = task.callEvents.filter(event => event.kind === 'model_call').at(-1);
      const executionSource = task.executionSource || (task.recovered ? 'deterministic_fallback' : null);
      const unverifiedStart = task.started && task.depends_on.some(id => {
        const dependency=tasks.get(id);return dependency?.status!=='completed'||!Number.isFinite(dependency.finishedSeq)||dependency.finishedSeq>=task.startedSeq;
      });
      const status = task.recovered && task.status === 'completed' ? 'degraded' : task.status === 'waiting' ? unmet.length ? 'dependency_wait' : 'ready' : task.status;
      return {id:task.id, role:roleLabel(task.role), goal:task.goal, status, dependencies, unmet,
        evidenceIds:[...task.evidence_ids], issueId:task.issue_id, assignmentSeq:task.assignmentSeq,
        startedSeq:task.startedSeq, finishedSeq:task.finishedSeq, executionSource,unverifiedStart,
        model:route?.data?.model_requested || route?.data?.model || null,
        routingReason:route?.data?.model_selection?.reason || null,scheduling:task.scheduling||null};
    });
    const problemList = [...issues.values()], unresolved = problemList.filter(item => item.status !== 'resolved');
    const pendingRequests = [...requests.values()].filter(item => item.status === 'requested');
    const receivedRequests = [...requests.values()].filter(item => item.status === 'received');
    const receivedIds = new Set(receivedRequests.flatMap(item=>array(item.evidence_ids))), reusedIds = new Set(receivedRequests.flatMap(item=>array(item.reused_evidence_ids)));
    const running = queue.filter(item => item.status === 'running').length;
    const waiting = queue.filter(item => ['ready','dependency_wait'].includes(item.status)).length;
    const degraded = queue.filter(item => item.status === 'degraded').length;
    const incomplete = queue.filter(item => ['failed','cancelled'].includes(item.status));
    const lastReview = reviews.at(-1), lastFinishedSeq = Math.max(0,...queue.map(item=>item.finishedSeq||0));
    const latestReview = !!lastReview && lastReview.seq > lastFinishedSeq;
    const modelReview = nodes.find(item=>item.id==='critic')?.sourceLabel;
    const hasLocal = nodes.some(item => item.status === 'degraded');
    const pending = unresolved.map(issue=>({id:`issue:${issue.id}`,kind:'issue',label:`${issue.id} · ${issue.question || '待核查问题'}`,
      detail:issue.stop_reason || issue.review?.reason || issue.reason || (issue.status==='unresolved'?'当前证据不足，保留待确认':'补证或再次复核尚未结束'),issueId:issue.id,status:issue.status}));
    for(const item of incomplete)pending.push({id:`task:${item.id}`,kind:'task',label:`${item.id} · ${item.role}未完成`,detail:item.goal,taskId:item.id,status:item.status});
    for(const item of queue.filter(task=>task.unverifiedStart))pending.push({id:`dependency:${item.id}`,kind:'dependency',label:`${item.id} · 依赖顺序待核验`,detail:'任务启动前未观察到全部前置任务完成；不计作已验证的依赖交接。',taskId:item.id,status:'unverified'});
    if(health.unrecoveredCalls)pending.push({id:'model:unavailable',kind:'model',label:`${health.unrecoveredCalls} 项模型调用未恢复`,detail:'已有证据与本地结果保留；未恢复请求不记为模型成功。',status:'unrecovered'});
    if(hasLocal||degraded)pending.push({id:'model:fallback',kind:'fallback',label:'本轮包含本地降级结果',detail:'降级帮助流程继续，不能替代缺失的模型复核。',status:'degraded'});
    if(terminal&&!latestReview)pending.push({id:'review:missing',kind:'review',label:'最新分析尚未完成交叉复核',detail:'运行结束或封存不等于协作闭环完成。',status:'unreviewed'});
    const currentClosed = terminal && !!plan && queue.length > 0 && latestReview && !pending.length && !running && !waiting;
    const historicalPending = historical.items.filter(item=>!item.addressed).length + (historical.unknown?1:0);
    const closed = currentClosed && historicalPending === 0;
    const status = closed ? 'bounded' : terminal ? 'attention' : running || health.activeCalls || pendingRequests.length ? 'running' : 'waiting';
    const stages = [
      {id:'dispatch',label:'自主分派',status:plan ? plan.data?.source==='fallback'?'attention':'done' : 'waiting',value:plan?`${array(plan.data?.tasks).length} 项任务`:'等待规划',detail:plan?`${sources[plan.data?.source]||plan.data?.source||'来源未登记'} · 宿主校验范围与依赖`:'仅展示真正登记的任务'},
      {id:'analysis',label:'并行分析',status:running?'running':waiting?'waiting':incomplete.length||degraded?'attention':queue.length?'done':'waiting',value:running?`${running} 执行 · ${waiting} 等待`:waiting?`${waiting} 等待调度`:queue.length?`${queue.length-incomplete.length} / ${queue.length} 已结束`:'等待分派',detail:queue.some(item=>item.status==='dependency_wait')?`依赖未满足 ${queue.filter(item=>item.status==='dependency_wait').length} 项`:'任务结束后交接候选与证据'},
      {id:'evidence',label:'按需补证',status:pendingRequests.length?'running':unresolved.length?'attention':receivedRequests.length?'done':'waiting',value:pendingRequests.length?`${pendingRequests.length} 请求待返回`:receivedRequests.length?receivedIds.size?`${receivedRequests.length} 次已授权`:reusedIds.size?`复用 ${reusedIds.size} 条证据`:'补证回执已记录':problemList.length?`${problemList.length} 个核查问题`:'尚无补证请求',detail:receivedRequests.length?'补证授权不代表问题已经解决':'有问题才申请额外证据'},
      {id:'review',label:'交叉复核',status:closed?'done':unresolved.length||terminal&&!latestReview||hasLocal?'attention':nodes.find(item=>item.id==='critic')?.status==='running'?'running':latestReview?'done':'waiting',value:unresolved.length?`${unresolved.length} 问题待确认`:latestReview?`${reviews.length} 轮已记录`:'等待再次复核',detail:modelReview||'独立复核，宿主核验'}
    ];
    const decisions = events.filter(event=>['scheduler_dispatch','followup_scheduled','review_repair_requested','review_repair_outcome','plan_repair_requested','plan_repair_outcome','review_budget_reserved','model_budget_guard'].includes(event.kind)).map(event=>({seq:event.seq,kind:event.kind,label:eventLabels[event.kind],data:event.data||{},message:event.message||''}));
    return {status,closed,currentClosed,historicalPending,historical,label:closed?'本轮协作已核对':currentClosed&&historicalPending?'本轮已核对 · 历史仍待查':terminal?'本轮已结束 · 仍需关注':status==='running'?'协作进行中':'等待下一步协作',
      note:historicalPending?`${historicalPending} 项历史待核查，不代表本轮已重新检查。`:closed?'仅表示当前证据范围内完成分析与复核。':terminal?'请查看未解决问题、缺失复核或降级原因。':'各步骤以真实分派、授权与复核事件为准。',
      stages,queue,pending,decisions,dispatch:plan?{source:sources[plan.data?.source]||plan.data?.source||'来源未登记',seq:plan.seq,maxParallel:plan.data?.max_parallel}:null};
  }

  function build(run, options = {}) {
    const all = array(run && run.events);
    const follow = options.follow !== false;
    const eventIndex = follow ? all.length - 1 : Math.min(all.length - 1, Math.max(-1, Number.isFinite(options.selectedEvent) ? options.selectedEvent : -1));
    const events = all.slice(0, eventIndex + 1);
    const current = events[events.length - 1] || null;
    const seal = events.findLast(event => event.kind === "run_completed");
    const terminal = !!run && (seal || (follow && (run.finished_at || terminalStatuses.has(run.status))));
    const live = !!run && follow && !terminal;
    const mode = !run ? "preview" : !follow ? "replay" : live ? "live" : "history";
    const moving = live || (mode === "replay" && !!options.playing);
    const selected = options.selection || null;
    const roleLabel = role => array(run && run.collaboration && run.collaboration.role_catalog).find(item => item.id === role)?.label || labels[role] || role || "分析任务";
    const tasks = new Map();
    const edges = new Map();
    const running = new Set();
    let peakParallel = 0, manifest = null, plan = null, lastReview = null, lastRecheck = null;
    const batches = [], reviews = [], toolEvents = [], accepted = [], rejected = [];
    const submissions = new Map();
    const actorEvents = {planner: [], critic: []};
    let investigation = null, historyProof = null;
    const issues = new Map(), requests = new Map();
    const evidenceDisclosed = new Set();
    const projectInvestigation = (data, event) => {
      const previousContext=investigation?.context;
      investigation = {...(investigation || {}), ...data, eventSeq: event.seq};
      if(previousContext||data.context)investigation.context={...(previousContext||{}),...(data.context||{}),evidence_origins:{...(previousContext?.evidence_origins||{}),...(data.context?.evidence_origins||{})}};
      for (const id of array(data.initial_evidence_ids)) evidenceDisclosed.add(id);
      for (const id of array(data.inherited_evidence_ids)) evidenceDisclosed.add(id);
      if (Array.isArray(data.issues)) {issues.clear();for (const issue of data.issues) issues.set(issue.id, {...issue});}
      if (Array.isArray(data.evidence_requests)) {requests.clear();for (const request of data.evidence_requests) {requests.set(request.id, {...request});if(request.status === "received") for(const id of [...array(request.evidence_ids),...array(request.reused_evidence_ids)]) evidenceDisclosed.add(id);if(request.evidence_origins||request.reused_provenance?.evidence_origins)investigation.context={...(investigation.context||{}),evidence_origins:{...(investigation.context?.evidence_origins||{}),...request.evidence_origins,...request.reused_provenance?.evidence_origins}};}}
    };

    const createTask = (specification, event) => {
      const id = string(specification.id || specification.task_id);
      if (!id) return null;
      const delivery = event.kind === 'agent_message' && ['evidence_handoff','evidence_reuse'].includes(event.data?.kind);
      const existed = tasks.has(id);
      if (!tasks.has(id)) tasks.set(id, {
        id, role: specification.role || string(specification.agent_id || "").split(":")[0] || event.actor,
        goal: specification.goal || specification.reason || "任务目标未在当前事件登记",
        evidence_ids: array(specification.evidence_ids), depends_on: array(specification.depends_on),
        round: Number(specification.round) || 0, recheck: Number(specification.round) > 0,
        issue_id: specification.issue_id || null, supplementary: specification.supplementary === true || id.startsWith("S"),
        followup_round:Number(specification.followup_round)||0, action:specification.action||null,
        new_evidence_ids:array(specification.new_evidence_ids),reused_evidence_ids:array(specification.reused_evidence_ids),
        status: "waiting", started: false, finished: false, candidateCount: 0, assignmentSeq: event.seq,scopeRegistered:!delivery,
        calls: 0, responses: 0, errors: 0, callEvents: [], recovered: false, lastEvent: event
      });
      // A source handoff can precede the validated delta plan. Enrich only with
      // fields present in this visible event; never consult the final snapshot.
      const knownTask=tasks.get(id);
      for(const field of ['evidence_ids','depends_on','new_evidence_ids','reused_evidence_ids'])if(Array.isArray(specification[field])){
        if(delivery&&existed){
          // A delivery is only a subset of a task's authorized inputs. It must
          // not replace the complete scope registered by a plan or recheck.
          if(field==='evidence_ids'&&knownTask.scopeRegistered)continue;
          knownTask[field]=[...new Set([...array(knownTask[field]),...specification[field]])];
        }else knownTask[field]=[...specification[field]];
      }
      for(const field of ['goal','role','action'])if(specification[field]&&(!delivery||!existed))knownTask[field]=specification[field];
      if(!delivery)knownTask.scopeRegistered=true;
      return tasks.get(id);
    };
    const edge = (id, from, to, label, kind, event, detail, occurred = true) => {
      const previous = edges.get(id);
      edges.set(id, {id, from, to, label, kind, occurred, eventSeq: event?.seq ?? previous?.eventSeq,
        detail: detail || event?.message || previous?.detail || "", active: false, highlighted: false});
    };
    const endpoint = value => {
      if (value === "supervisor") return "host";
      const id = string(value).split(":").slice(1).join(":");
      return id && tasks.has(id) ? `task:${id}` : value;
    };

    for (const event of events) {
      const data = event.data || {}, kind = event.kind;
      if (data.investigation) projectInvestigation(data.context?{...data.investigation,context:{...(data.investigation.context||{}),...data.context}}:data.investigation, event);
      const taskId = data.task_id || (string(data.agent_id).includes(":") ? string(data.agent_id).split(":").slice(1).join(":") : null);
      if (actorEvents[event.actor] && !taskId) actorEvents[event.actor].push(event);
      if (kind === "input_manifest") {
        manifest = event;
        if (data.investigation) projectInvestigation(data.investigation, event);
        edge("input:planner", "intake", "planner", "登记材料", "assign", event, "输入原文与摘要已登记，进入有界任务规划。");
      }
      if (["investigation_started", "incident_registered"].includes(kind)) projectInvestigation(data.investigation || data, event);
      const delta=data.investigation?.live_delta;
      if(delta&&Array.isArray(delta.prior_issues))historyProof={...delta,eventSeq:event.seq,projectionSource:'event'};
      else if(kind==='live_delta_started'&&delta?.source_run_id&&!historyProof){
        // Legacy events omitted prior_issues. Only this immutable pre-run
        // input is eligible for compatibility projection after all source
        // anchors are visible and match the audited frozen delta proof.
        const frozen=run?.collaboration?.investigation?.live_delta;
        const anchors=['source_run_id','source_run_digest','source_event_anchor','source_case_digest'];
        const matches=run?.audit?.valid===true&&frozen&&anchors.every(key=>typeof delta[key]==='string'&&delta[key]&&delta[key]===frozen[key]);
        historyProof=matches&&Array.isArray(frozen.prior_issues)?{...delta,prior_issues:frozen.prior_issues,eventSeq:event.seq,projectionSource:'legacy_frozen'}:{...delta,prior_issues:[],unknown:true,eventSeq:event.seq,projectionSource:'unverified_legacy'};
      }
      if (!data.investigation && ["issue_opened", "issue_resolved", "issue_unresolved"].includes(kind)) {
        const detail = data.issue || data, id = detail.id || data.issue_id;
        if (id) issues.set(id, {...(issues.get(id) || {}), ...detail, id,
          status: detail.status || ({issue_opened:"open", issue_resolved:"resolved", issue_unresolved:"unresolved"})[kind], eventSeq:event.seq});
      }
      if (!data.investigation && ["evidence_requested", "evidence_received", "evidence_unavailable"].includes(kind)) {
        const detail = data.request || data, id = detail.id || data.request_id;
        if (id) requests.set(id, {...(requests.get(id) || {}), ...detail, id,
          status: detail.status || ({evidence_requested:"requested", evidence_received:"received", evidence_unavailable:"unavailable"})[kind], eventSeq:event.seq});
        if (kind === "evidence_received") for (const id of [...array(detail.evidence_ids),...array(detail.reused_evidence_ids)]) evidenceDisclosed.add(id);
        const issueId = detail.issue_id || data.issue_id;
        if (issueId && issues.has(issueId)) issues.set(issueId, {...issues.get(issueId), request_id:id,
          status: kind === "evidence_received" ? "evidence_ready" : kind === "evidence_unavailable" ? "unresolved" : "seeking_evidence", eventSeq:event.seq});
      }
      if (kind === "plan_validated") {
        plan = event;
        if (data.source === "host_continuation" && edges.has("input:planner")) Object.assign(edges.get("input:planner"), {label:"核验来源",detail:"核验来源运行与封存证据，沿用原分工进入问题续查；此步骤由本地宿主执行。"});
        if (data.source === "host_live_delta" && edges.has("input:planner")) Object.assign(edges.get("input:planner"), {label:"关联新证据",detail:"本地宿主核验前次运行与新增日志来源，去除重复记录后，只安排新增证据及必要上下文的任务。"});
        for (const specification of array(data.tasks)) createTask(specification, event);
      }
      if (kind === "agent_message") {
        // Only data contained in this visible event is used. In particular,
        // collab.messages.created_at may precede its audit event by 1 ms.
        if (["task_assignment", "recheck_request", "evidence_handoff","evidence_reuse"].includes(data.kind)) {
          const role = string(data.to).split(":")[0];
          const supplementary = ["evidence_handoff","evidence_reuse"].includes(data.kind) || string(data.task_id).startsWith("S");
          const task = createTask({...data, id: data.task_id, role, goal: data.reason, supplementary, round: data.kind === "recheck_request" || supplementary ? 1 : 0}, event);
          if (task && data.kind === "recheck_request") {task.recheck = true; lastRecheck = event;}
          if (task && supplementary) {task.recheck = true; task.supplementary = true; task.issue_id = data.issue_id || task.issue_id;task.followup_round=Number(data.followup_round)||task.followup_round;task.action=data.action||task.action; lastRecheck = event;}
          if (task?.issue_id && issues.has(task.issue_id)) {const issue = issues.get(task.issue_id);issues.set(task.issue_id, {...issue, task_ids:[...new Set([...array(issue.task_ids), task.id])], status:"checking", eventSeq:event.seq});}
          if (task) edge(`${data.kind === "evidence_reuse" ? "reuse" : data.kind === "evidence_handoff" ? "evidence" : data.kind === "recheck_request" ? "recheck" : "assign"}:${task.id}`,
            endpoint(data.from), `task:${task.id}`, data.kind === "evidence_reuse" ? "复用已授权证据" : data.kind === "evidence_handoff" ? "补证交接" : data.kind === "recheck_request" ? supplementary ? "按问题核查" : "退回重查" : "分派证据", data.kind === "evidence_reuse" ? "reuse" : data.kind === "evidence_handoff" ? "evidence" : data.kind === "recheck_request" ? "recheck" : "assign", event,
            `${data.reason || ""} · ${array(data.evidence_ids).length} 条输入证据`);
        }
        if (data.kind === "candidate_submission" && taskId && tasks.has(taskId)) {
          submissions.set(taskId, array(data.candidate_ids));
          edge(`handoff:${taskId}`, `task:${taskId}`, "critic", `${array(data.candidate_ids).length} 项候选`, "handoff", event,
            `${data.reason || "候选交接"} · ${array(data.candidate_ids).length} 项候选 · ${array(data.evidence_ids).length} 条证据引用`);
        }
      }
      if (kind === "task_started") {
        const task = createTask({...data, id: taskId, role: event.actor}, event);
        if (task) {task.started = true; task.startedSeq = event.seq; task.status = "running"; task.lastEvent = event; running.add(task.id); peakParallel = Math.max(peakParallel, running.size);}
      }
      const task = taskId ? tasks.get(taskId) : null;
      if (task) {
        task.lastEvent = event;
        if (kind === 'scheduler_dispatch') task.scheduling = {...data,eventSeq:event.seq};
        if (kind === "model_call") task.calls += 1;
        if (kind === "model_response") task.responses += 1;
        if (["model_call", "model_response"].includes(kind)) task.callEvents.push(event);
        if (kind === "model_error") task.errors += 1;
        if (kind === "recovered") task.recovered = true;
        if (kind === "task_finished") {
          task.finished = true;
          task.finishedSeq = event.seq;
          task.executionSource = data.execution_source || null;
          if(data.execution_source === 'deterministic_fallback' || data.fallback === true) task.recovered = true;
          task.status = ({completed: "completed", failed: "failed", cancelled: "cancelled", blocked: "failed"})[data.status] || "failed";
          task.candidateCount = Number.isFinite(data.candidate_count) ? data.candidate_count : array(data.candidate_ids).length;
          running.delete(task.id);
        }
        if (kind === "task_skipped") {task.finished = true; task.status = "failed"; task.skipped = true; running.delete(task.id);}
      }
      if (kind === "tool_decision") toolEvents.push(event);
      if (kind === "review_batch_completed") batches.push(event);
      if (kind === "review_completed") {
        lastReview = event; reviews.push(event);
        edge("review:host", "critic", "host", "复核建议", "review", event, `${sources[data.source] || data.source || "来源未记录"} · ${array(data.decisions).length} 项候选建议；由宿主独立核验。`);
      }
      if (kind === "finding_accepted") accepted.push(event);
      if (kind === "finding_rejected") rejected.push(event);
      if (kind === "run_completed") edge("host:reporter", "host", "reporter", "封存记录", "host", event, event.message || "保存结果与审计摘要；封存不表示所有任务均成功。");
    }

    const terminalTaskStatus = run?.status === "cancelled" ? "cancelled" : "failed";
    if (terminal) {
      for (const task of tasks.values()) {
        if (["waiting", "running"].includes(task.status)) task.status = terminalTaskStatus;
        if (task.skipped && run.status === "cancelled") task.status = "cancelled";
      }
      running.clear();
    }
    // Older adaptive message schemas carry the link in the investigation
    // snapshot rather than agent_message. Both sources are event scoped.
    for (const issue of issues.values()) for (const id of array(issue.task_ids)) {
      const task = tasks.get(id);
      if (task) task.issue_id = issue.id;
    }
    for(const round of array(investigation?.followup_rounds))for(const id of array(round.task_ids)){
      const task=tasks.get(id);if(task){task.followup_round=Number(round.round)||0;task.action=round.action||"relationship_recheck";}
    }
    for (const task of tasks.values()) {
      // A known planned route is distinct from a recorded message.
      if (!task.recheck && !edges.has(`assign:${task.id}`)) edge(`assign:${task.id}`, "planner", `task:${task.id}`, "待分派", "assign", null, "规划已登记；尚无该任务的分派消息。", false);
      if (!edges.has(`handoff:${task.id}`)) edge(`handoff:${task.id}`, `task:${task.id}`, "critic", "待提交", "handoff", null, "该任务尚无候选交接记录。", false);
      for (const dependency of task.depends_on) if (tasks.has(dependency)) {
        const prior = tasks.get(dependency);
        const satisfied = prior.status === 'completed' && task.started && Number.isFinite(prior.finishedSeq) && prior.finishedSeq < task.startedSeq;
        edge(`dependency:${dependency}:${task.id}`, `task:${dependency}`, `task:${task.id}`, "任务依赖", "dependency", null,
          `${task.id} 在规划中依赖 ${dependency}；${satisfied ? "依赖任务结束后已启动" : "尚未观察到依赖满足后启动"}。`, satisfied);
      }
    }
    const modelDetails = list => ({requestedModels:[...new Set(list.filter(e=>e.kind==="model_call").map(e=>e.data?.model_requested||e.data?.model).filter(Boolean))],returnedModels:[...new Set(list.filter(e=>e.kind==="model_response").map(e=>e.data?.model_returned).filter(Boolean))],modelSelections:list.filter(e=>e.kind==="model_call"&&e.data?.model_selection).map(e=>({...e.data.model_selection,model:e.data.model_requested||e.data.model,eventSeq:e.seq}))});
    const counts = list => ({modelCalls: list.filter(e => e.kind === "model_call").length, modelResponses: list.filter(e => e.kind === "model_response").length, modelErrors: list.filter(e => e.kind === "model_error").length,...modelDetails(list)});
    const plannerCounts = counts(actorEvents.planner), criticCounts = counts(actorEvents.critic);
    const liveDelta = plan?.data?.source === "host_live_delta";
    const localContinuation = plan?.data?.source === "host_continuation" || liveDelta;
    if(liveDelta)for(const item of edges.values())if(item.kind==='evidence'&&item.from==='host'&&tasks.get(item.to.replace(/^task:/,''))?.action==='live_evidence_delta'){
      item.from='planner';item.label='增量补证交接';item.detail=`本地宿主增量调度：${item.detail}`;
    }
    const sourceFor = (stats, local = false) => local ? "本地规则恢复" : stats.modelCalls ? `实际 API · ${stats.modelResponses}/${stats.modelCalls} 响应` : run?.mode === "demo" ? "本地规则 · 无模型调用" : "尚无模型调用";
    const lastCriticCall = actorEvents.critic.findLast(e => e.kind === "model_call");
    const waitingRecheck = !!lastRecheck && (!lastReview || lastRecheck.seq > lastReview.seq);
    const reviewRunning = !!lastCriticCall && (!lastReview || lastCriticCall.seq > lastReview.seq) && (!lastRecheck || lastCriticCall.seq > lastRecheck.seq);
    const reviewSourceSet = new Set([...reviews, ...batches].map(e => e.data?.source).filter(Boolean));
    const reviewHasLocal = [...reviewSourceSet].some(source => ["fallback", "deterministic", "mixed"].includes(source));
    const reviewHasModel = [...reviewSourceSet].some(source => ["model", "mixed"].includes(source));
    const reviewSource = reviewHasLocal && reviewHasModel ? "模型 + 本地复核" : reviewHasLocal ? "本地规则复核" : reviewHasModel ? "模型复核" : sourceFor(criticCounts);
    let criticStatus = reviewRunning ? "running" : waitingRecheck ? "waiting" : lastReview ? (reviewHasLocal && run?.mode === "api" ? "degraded" : "completed") : "waiting";
    if (terminal && (criticStatus === "running" || waitingRecheck)) criticStatus = terminalTaskStatus;
    const finalStatus = run?.status === "degraded" || run?.status === "partial" ? "degraded" : run?.status === "cancelled" ? "cancelled" : ["failed", "interrupted"].includes(run?.status) ? "failed" : "completed";
    const acceptedCount = accepted.length, rejectedCount = rejected.length;
    const submittedCount = new Set([...submissions.values()].flat()).size;
    const reviewInput = submissions.size ? `来自 ${[...submissions].map(([id, ids]) => `${id}（${ids.length} 项候选）`).join("、")}；复核者综合各任务输出，检查证据、矛盾与遗漏。` : "等待分析 Agent 提交候选与直接证据。";
    const nodes = [
      {id: "intake", kind: "intake", label: "证据接入", eyebrow: "INPUT", status: manifest ? "completed" : live ? "running" : "waiting", sourceLabel: "本地组件",
        detail: manifest ? `${Object.keys(manifest.data?.evidence_digests || {}).length} 条登记证据` : run ? "等待材料准备与登记" : "原文、日志与配置", evidenceCount: manifest ? Object.keys(manifest.data?.evidence_digests || {}).length : 0},
      {id: "planner", kind: "planner", label: liveDelta ? "增量调度" : localContinuation ? "来源核验" : "任务规划", eyebrow: localContinuation ? "HOST DISPATCH" : "PLANNER", localContinuation, liveDelta, status: plan ? (plan.data?.source === "fallback" ? "degraded" : "completed") : plannerCounts.modelCalls && !terminal ? "running" : terminal && plannerCounts.modelCalls ? terminalTaskStatus : "waiting",
        sourceLabel: plan ? sources[plan.data?.source] || "来源未记录" : sourceFor(plannerCounts), ...plannerCounts,
        detail: liveDelta ? "新证据 + 必要旧上下文" : localContinuation ? "沿用原分工 · 已核验来源" : plan ? `${array(plan.data?.tasks).length} 项初始任务 · 范围已验证` : "分配目标、证据与依赖"}
    ];
    for (const task of tasks.values()) {
      const status = task.recovered && task.status === "completed" ? "degraded" : task.status;
      const stats = {modelCalls: task.calls, modelResponses: task.responses, modelErrors: task.errors,...modelDetails(task.callEvents)};
      nodes.push({id: `task:${task.id}`, kind: "task", taskId: task.id, label: roleLabel(task.role), eyebrow: `${task.id}${task.recheck ? " · 重查" : ""}`, status,statusLabel:status==='waiting'?(task.depends_on.some(id=>tasks.get(id)?.status!=='completed')?'等待依赖':'等待调度'):undefined,
        sourceLabel: sourceFor(stats, task.recovered), goal: task.goal, evidenceCount: task.evidence_ids.length, candidateCount: task.candidateCount,
        newEvidenceCount:task.new_evidence_ids.length,reusedEvidenceCount:task.reused_evidence_ids.length,
        recheck: task.recheck, supplementary: task.supplementary, issue_id:task.issue_id, followup_round:task.followup_round,action:task.action,...stats,
        detail: task.skipped ? "依赖未满足或已停止，未启动" : task.action==='live_evidence_delta' ? `新增 ${task.new_evidence_ids.length} · 旧上下文 ${task.reused_evidence_ids.length} · ${task.candidateCount} 项候选` : `${task.evidence_ids.length} 条证据 · ${task.candidateCount} 项候选${task.errors ? ` · ${task.errors} 次请求异常` : ""}`});
    }
    nodes.push(
      {id: "critic", kind: "critic", label: "交叉复核", eyebrow: "REVIEWER", status: criticStatus, sourceLabel: reviewSource, ...criticCounts,
        detail: waitingRecheck ? "已退回重查，等待再次复核" : reviews.length ? `${reviews.length} 轮复核 · ${submissions.size} 个任务交接` : submissions.size ? `${submissions.size} 个任务交接 · ${submittedCount} 项候选${reviewRunning ? " · 综合复核中" : ""}` : "等待候选与复核执行", goal: reviewInput},
      {id: "host", kind: "host", label: "宿主核验", eyebrow: "LOCAL GUARD", status: terminal ? (acceptedCount || rejectedCount || (lastReview && !waitingRecheck) ? "completed" : toolEvents.length ? terminalTaskStatus : "waiting") : current && ["tool_decision", "finding_accepted", "finding_rejected"].includes(current.kind) ? "running" : "waiting", sourceLabel: "本地组件 · 不调用模型",
        detail: `${toolEvents.length} 次工具授权 · ${acceptedCount} 接纳 / ${rejectedCount} 拒绝`, goal: "本地宿主独立限制权限、核对引用与来源；模型建议不能直接成为最终发现。"},
      {id: "reporter", kind: "reporter", label: "结果封存", eyebrow: "AUDIT OUTPUT", status: seal ? finalStatus : "waiting", sourceLabel: "本地组件 · 不调用模型",
        statusLabel: seal ? ({degraded: "已封存 · 含降级", cancelled: "已封存 · 已取消", failed: "已封存 · 未完成"})[finalStatus] || "已封存" : "等待封存",
        detail: seal ? `${acceptedCount} 条接纳事件 · 审计已封存` : "等待结果与审计摘要", goal: seal?.message || "保存结果、执行记录与证据摘要。"}
    );
    const health=modelHealth(events,terminal);
    for(const node of nodes){
      const own=health.invocations.filter(i=>node.kind==='task'?i.taskId===node.taskId:!i.taskId&&i.actor===node.id),latest=own.at(-1);if(!latest)continue;node.modelHealth=latest;
      if(node.status==='running'&&latest.status==='backoff')node.statusLabel='退避等待';
      else if(node.status==='running'&&latest.status==='retrying')node.statusLabel='重试请求中';
      else if(node.status==='running'&&['unrecovered','deadline'].includes(latest.status))node.statusLabel='模型未恢复';
      else if(node.status==='completed'&&latest.status==='recovered')node.statusLabel='重试恢复';
    }
    if (terminal && !manifest) nodes[0].status = terminalTaskStatus;
    // Connect only established stage relationships; a pending connector is an
    // explicitly labelled workflow route, never evidence of a message.
    if (!edges.has("input:planner")) edge("input:planner", "intake", "planner", "待登记", "assign", null, "输入材料尚未登记。", false);
    if (!edges.has("review:host")) edge("review:host", "critic", "host", "待复核", "review", null, "尚无已完成复核的建议。", false);
    if (!edges.has("host:reporter")) edge("host:reporter", "host", "reporter", "待封存", "host", null, "尚未封存运行记录。", false);
    const currentTaskId = current?.data?.task_id || string(current?.data?.agent_id).split(":")[1];
    const highlightedId = currentTaskId && tasks.has(currentTaskId) ? `task:${currentTaskId}` : current && ["tool_decision", "finding_accepted", "finding_rejected"].includes(current.kind) ? "host" : current?.actor === "supervisor" ? "host" : current?.actor;
    for (const node of nodes) {node.selected = selected?.kind === "node" && selected.id === node.id; node.highlighted = node.id === highlightedId;}
    for (const item of edges.values()) {
      item.highlighted = !!current && item.occurred && item.eventSeq === current.seq;
      item.active = (moving && !terminal && item.highlighted) || (mode === "replay" && !!options.playing && item.highlighted);
    }
    let selection = null;
    if (selected?.kind === "node") {
      const node = nodes.find(item => item.id === selected.id);
      if (node) selection = {title: `${node.taskId ? `${node.taskId} · ` : ""}${node.label}`, text: [node.goal || node.detail,node.requestedModels?.length?`请求模型：${node.requestedModels.join(" / ")}。`:"",...array(node.modelSelections).map(item=>`调度理由：${item.reason||"未登记"}`),node.returnedModels?.length?`服务商返回模型：${node.returnedModels.join(" / ")}。`:""].filter(Boolean).join(" "),
        meta: `${node.statusLabel || statuses[node.status]} · ${node.sourceLabel}${node.kind === "task" ? ` · ${node.evidenceCount} 条输入证据 · ${node.candidateCount} 项候选` : ""}`};
    } else if (selected?.kind === "edge") {
      const item = edges.get(selected.id);
      if (item) selection = {title: item.label, text: item.detail, meta: item.occurred ? `已记录${item.eventSeq != null ? ` · 事件 #${item.eventSeq}` : " · 依赖关系"}` : "规划路径 · 尚未发生交接"};
    }
    const eventLabel = current ? current.kind === "plan_validated" && current.data?.source === "host_live_delta" ? "增量任务已分派" : current.kind === "plan_validated" && current.data?.source === "host_continuation" ? "来源核验已完成" : current.kind === "agent_message" ? messageLabels[current.data?.kind] || "角色交接" : eventLabels[current.kind] || current.kind : "";
    const endpointLabel = id => {
      const parts = string(id).split(":");
      return `${roleLabel(parts[0] === "supervisor" ? "host" : parts[0])}${parts[1] ? ` ${parts.slice(1).join(":")}` : ""}`;
    };
    const currentTask = tasks.get(currentTaskId);
    const taskLabel = currentTask ? `${roleLabel(currentTask.role)} ${currentTask.id}` : endpointLabel(current?.data?.agent_id||current?.actor);
    let currentDetail = current?.message || "";
    if (current?.kind === "task_started") currentDetail = `${taskLabel} 开始；此刻 ${running.size} 项分析任务同时执行。`;
    else if (current?.kind === "task_finished") currentDetail = `${taskLabel} ${statuses[nodeFromTaskStatus(currentTask)] || "结束"}，记录 ${currentTask?.candidateCount || 0} 项候选；此刻 ${running.size} 项任务仍在执行。`;
    else if (current?.kind === "plan_validated") currentDetail = current.data?.source === "host_live_delta" ? "本地宿主完成关联与去重，只把新增证据和必要旧上下文分配给分析 Agent；不重新调用规划模型。" : current.data?.source === "host_continuation" ? "本地宿主已核验来源运行与封存证据，沿用原分工，对未解决问题安排续查。" : `规划者分配 ${array(current.data?.tasks).length} 项初始任务，证据范围与依赖图已通过宿主检查。`;
    else if (current?.kind === "agent_message") {
      const data = current.data || {};
      const route = `${endpointLabel(data.from)} → ${endpointLabel(data.to)}`;
      currentDetail = data.kind === "candidate_submission" ? `${route}：交接 ${array(data.candidate_ids).length} 项候选及其证据引用。`
        : data.kind === "recheck_request" ? `${route}：创建重查任务，重新检查 ${array(data.evidence_ids).length} 条证据。`
        : data.kind === "task_assignment" ? `${route}：分配 ${array(data.evidence_ids).length} 条证据和明确分析目标。`
        : `${route}：${data.reason || current.message || "交接已记录"}`;
    } else if (current?.kind === "model_call") currentDetail = `${taskLabel} 发起模型请求${current.data?.model_requested||current.data?.model?` · ${current.data.model_requested||current.data.model}`:""}；${current.data?.model_selection?.reason?`调度理由：${current.data.model_selection.reason}；`:""}按已记录 HTTP 尝试计数，等待响应。`;
    else if (current?.kind === "model_response") currentDetail = `${taskLabel} 收到模型输出；候选仍需交叉复核与宿主核验。`;
    else if (current?.kind === "model_error") currentDetail = `${taskLabel} 模型请求异常；${current.data?.code || "错误已记录"}。`;
    else if (['retry_scheduled','retry_wait'].includes(current?.kind)) currentDetail = `${taskLabel} 正在有限退避${Number.isFinite(current.data?.remaining_delay_seconds??current.data?.delay_seconds)?`（已记录等待 ${current.data.remaining_delay_seconds??current.data.delay_seconds} 秒）`:''}${current.data?.next_model?`；下一次计划请求 ${current.data.next_model}`:''}；尚未发起下一次请求。`;
    else if (current?.kind === 'retry_started') currentDetail = `${taskLabel} 已实际发起第 ${current.data?.attempt||2} 次请求；原错误记录保留。`;
    else if (current?.kind === 'retry_recovered') currentDetail = `${taskLabel} 重试后取得结构化响应；只表示请求恢复，结论仍需复核与宿主核验。`;
    else if (current?.kind === 'model_unavailable') currentDetail = `${taskLabel} 模型未恢复；停止原因 ${current.data?.retry_stop_reason||current.data?.code||'已记录'}。后续本地降级另行记录，不计作模型成功。`;
    else if (current?.kind === "recovered") currentDetail = `${taskLabel} 使用本地规则恢复；这不计作模型成功。`;
    else if (current?.kind === "review_completed") currentDetail = `交叉复核完成第 ${current.data?.round || reviews.length} 轮：${sources[current.data?.source] || current.data?.source || "来源未记录"}，${array(current.data?.decisions).length} 项候选建议、${array(current.data?.rechecks).length} 项重查请求。`;
    else if (current?.kind === "tool_decision") currentDetail = `宿主${current.data?.allowed === true ? "允许" : current.data?.allowed === false ? "拒绝" : "检查"} ${taskLabel} 调用 ${current.data?.tool || "只读工具"}；${current.data?.reason || "决定已记录"}。`;
    const statusLabel = !run ? "尚未运行" : mode === "replay" ? `历史回放 · #${current?.seq ?? "—"}` : live ? run.status === "preparing" ? "准备材料中" : "实时协作" : ({degraded: "历史结果 · 部分降级", completed: "历史结果 · 已完成", cancelled: "历史结果 · 已取消", failed: "历史结果 · 未完成", interrupted: "历史结果 · 已中断"})[run.status] || "历史结果";
    const historical={sourceRunId:historyProof?.source_run_id||null,projectionSource:historyProof?.projectionSource||null,eventSeq:historyProof?.eventSeq||null,unknown:historyProof?.unknown===true,items:[]};
    const anchorKey=item=>JSON.stringify([item.kind,[...new Set(array(item.anchor_ids))].sort()]);
    for(const prior of array(historyProof?.prior_issues).filter(item=>item.status==='unresolved')){
      const match=prior.kind&&array(prior.anchor_ids).length?[...issues.values()].find(item=>anchorKey(item)===anchorKey(prior)):null;
      historical.items.push({sourceIssueId:prior.source_issue_id,sourceRunId:prior.source_run_id||historyProof.source_run_id,kind:prior.kind,anchorIds:array(prior.anchor_ids),
        priorReason:prior.review?.reason||'来源运行仍有未解决问题',priorSource:prior.review?.source||null,addressed:match?.status==='resolved',
        currentIssueId:match?.id||null,currentStatus:match?.status||null,currentReviewSource:match?.review?.source||null,currentReason:match?.review?.reason||null});
    }
    return {runId: run?.id || null, mode, statusLabel, follow, playing: !!options.playing,
      subtitle: !run ? "运行后按实际任务展开；以下是职责预览。" : mode === "replay" ? "按原始事件逐步回放；节点状态仅代表当时进度。" : live ? "节点随执行记录更新；连线区分待交接与已记录交接。" : "保存的真实执行记录；点击播放即可查看协作过程。",
      eventIndex, eventCount: all.length, activeTaskCount: running.size, peakParallel,
      canContinue:mode==="history"&&["completed","degraded"].includes(run?.status)&&!!run?.finished_at&&run?.audit?.valid===true&&!!run?.windows_case?.source?.analysis_id&&[...issues.values()].some(issue=>issue.status==="unresolved"),
      investigation: investigation || issues.size || requests.size ? {...(investigation || {}), issues:[...issues.values()], evidence_requests:[...requests.values()], disclosed_evidence_ids:[...evidenceDisclosed]} : null,
      historicalIssues:historical,coordination:coordination(events,tasks,issues,requests,plan,reviews,health,terminal,roleLabel,nodes,historical),
      modelHealth:health,nodes, edges: [...edges.values()], currentEvent: current ? {seq: current.seq, label: eventLabel, detail: currentDetail} : null, selection};
  }
  function nodeFromTaskStatus(task) {return task?.recovered && task?.status === "completed" ? "degraded" : task?.status;}
  return {build,modelHealth};
});
