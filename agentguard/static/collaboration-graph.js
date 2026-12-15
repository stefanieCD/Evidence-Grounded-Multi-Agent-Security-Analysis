/* AgentGuard collaboration map: renders only the event-scoped model supplied by app.js. */
(() => {
  'use strict';
  const NS = 'http://www.w3.org/2000/svg';
  const views = new WeakMap();
  const statusNames = {
    waiting: '等待', running: '执行中', completed: '已完成', failed: '失败',
    cancelled: '已取消', degraded: '本地降级', blocked: '未获准', queued: '等待'
  };
  const modeNames = {preview: '架构预览 · 尚未运行', live: '实时执行', history: '历史结果', replay: '历史回放'};
  const kindIcons = {intake: 'in', planner: 'plan', task: 'task', critic: 'review', host: 'shield', reporter: 'file'};
  const iconPaths = {
    in: ['M4 4h16v16H4z', 'M8 10l4 4 4-4M12 6v8M8 18h8'],
    plan: ['M4 4h6v6H4zM14 14h6v6h-6zM4 14h6v6H4z', 'M14 7h3v7M7 10v4'],
    task: ['M5 5h14v14H5z', 'M8 9l2 2-2 2M12 14h4'],
    review: ['M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14', 'M15 15l6 6M7 10l2 2 4-4'],
    shield: ['M12 2l8 4v6c0 5-8 10-8 10S4 17 4 12V6z', 'M8 12l3 3 5-6'],
    file: ['M14 3H5v18h14V8zM14 3v5h5', 'M8 12h8M8 16h6'],
    play: ['M8 5l11 7-11 7z'], pause: ['M8 5v14M16 5v14'],
    prev: ['M16 5l-9 7 9 7'], next: ['M8 5l9 7-9 7'], latest: ['M5 12a7 7 0 1 0 2-5', 'M3 3v6h6']
  };
  function element(tag, cls, text) {
    const item = document.createElement(tag);
    if (cls) item.className = cls;
    if (text !== undefined && text !== null) item.textContent = String(text);
    return item;
  }
  function svg(tag, attrs = {}) {
    const item = document.createElementNS(NS, tag);
    for (const [key, value] of Object.entries(attrs)) item.setAttribute(key, String(value));
    return item;
  }
  function icon(kind) {
    const image = svg('svg', {viewBox: '0 0 24 24', 'aria-hidden': 'true', class: 'ag-graph-icon'});
    for (const d of iconPaths[kind] || iconPaths.task) image.append(svg('path', {d}));
    return image;
  }
  function button(id, label, kind, callback, cls = '') {
    const item = element('button', `ag-graph-control ${cls}`);
    item.id = id; item.type = 'button'; item.setAttribute('aria-label', label); item.title = label;
    if (kind) item.append(icon(kind));
    item.addEventListener('click', callback);
    return item;
  }
  function createView(container) {
    const view = {container, actions: {}, nodeEls: new Map(), edgeEls: new Map(), edgeSignatures: new Map(), handoffEls: new Map(), seenEdges: new Map(), pulseUntil: new Map(), runId: null};
    container.classList.add('ag-collaboration-map');
    container.setAttribute('aria-label', '多智能体协作动态图');
    const header = element('div', 'ag-graph-header');
    const heading = element('div', 'ag-graph-heading');
    heading.append(element('span', 'ag-graph-kicker', 'COLLABORATION MAP'));
    heading.append(element('h3', '', 'Agent 分工与协作'));
    view.subtitle = element('p', 'ag-graph-subtitle');
    heading.append(view.subtitle);
    const meta = element('div', 'ag-graph-meta');
    view.mode = element('span', 'ag-graph-mode'); view.mode.id = 'graph-mode';
    view.metrics = element('div', 'ag-graph-metrics');
    meta.append(view.mode, view.metrics); header.append(heading, meta);
    view.health=element('section','ag-model-health');view.health.id='graph-model-health';view.health.setAttribute('aria-label','模型请求、重试恢复与未恢复状态');
    view.loop=element('section','ag-loop-summary');view.loop.id='graph-loop-summary';view.loop.setAttribute('aria-label','自主分派、并行分析、补证与复核状态');
    view.dispatch=element('details','ag-dispatch-panel');view.dispatch.id='graph-dispatch-panel';view.dispatch.setAttribute('aria-label','实际分派依据、依赖队列与待解决事项');
    view.handoffs = element('section', 'ag-graph-handoffs');
    view.handoffs.setAttribute('aria-label', '最近实际发生的 Agent 交接');
    view.handoffs.id = 'graph-recent-handoffs';
    view.incident = element('section', 'ag-incident-context');
    view.incident.id = 'graph-incident';
    view.incident.setAttribute('aria-label', '当前自动聚合案件与证据范围');
    view.delta=element('section','ag-live-delta');view.delta.id='graph-live-delta';view.delta.setAttribute('aria-label','新日志增量证据与前次运行');
    view.sources=element('section','ag-context-sources');view.sources.id='graph-context-sources';view.sources.setAttribute('aria-label','跨案件与批次证据来源及实际授权');
    view.investigation = element('section', 'ag-investigation');
    view.investigation.id = 'graph-investigation';
    view.investigation.setAttribute('aria-label', '问题驱动的补证与交叉复核');
    view.viewport = element('div', 'ag-graph-viewport');
    view.viewport.setAttribute('tabindex', '0');
    view.viewport.setAttribute('aria-label', '协作节点画布；窄屏可横向滚动查看完整连线');
    view.canvas = element('div', 'ag-graph-canvas');
    view.svg = svg('svg', {class: 'ag-graph-edges', role: 'group', 'aria-label': '任务分配、证据交接与复核连线'});
    const defs = svg('defs');
    for (const [name, color] of [['pending', '#476276'], ['done', '#419c96'], ['active', '#75e2d1'], ['recheck', '#e9ad69'],['reuse','#9eb7ed']]) {
      const marker = svg('marker', {id: `ag-arrow-${name}`, viewBox: '0 0 8 8', refX: 7, refY: 4, markerWidth: 5, markerHeight: 5, orient: 'auto-start-reverse'});
      marker.append(svg('path', {d: 'M1 1L7 4L1 7', fill: 'none', stroke: color, 'stroke-width': 1.5, 'stroke-linecap': 'round', 'stroke-linejoin': 'round'}));
      defs.append(marker);
    }
    view.edgeLayer = svg('g'); view.svg.append(defs, view.edgeLayer);
    view.labels = element('div', 'ag-graph-stage-labels');
    for (const [label, cls] of [['01 / 输入与规划', 'ag-stage-plan'], ['02 / 分工研判', 'ag-stage-tasks'], ['03 / 交叉复核', 'ag-stage-review'], ['04 / 核验封存', 'ag-stage-host']]) {
      view.labels.append(element('span', cls, label));
    }
    view.nodeLayer = element('div', 'ag-graph-nodes');
    view.emptyTasks = element('div', 'ag-graph-no-tasks');
    view.emptyTasks.append(element('strong', '', '等待任务分配'), element('p', '', '按获准的目标和证据创建分析任务；任务将逐项展开在这里。'));
    view.canvas.append(view.svg, view.labels, view.emptyTasks, view.nodeLayer); view.viewport.append(view.canvas);
    const legend = element('div', 'ag-graph-legend');
    for (const [label, cls] of [['执行中', 'running'], ['已记录交接', 'occurred'], ['尚未发生', 'pending'], ['复核退回', 'recheck'],['既有证据复用','reuse']]) {
      const entry = element('span'); entry.append(element('i', cls), document.createTextNode(label)); legend.append(entry);
    }
    view.hint = element('span', 'ag-graph-pan-hint', '左右滑动查看完整协作图 ↔'); legend.append(view.hint);
    const footer = element('div', 'ag-graph-footer');
    const toolbar = element('div', 'ag-graph-toolbar');
    view.play = button('graph-play', '播放协作回放', 'play', () => view.actions.togglePlay?.(), 'ag-graph-play');
    view.prev = button('graph-prev', '上一步', 'prev', () => view.actions.step?.(-1));
    view.next = button('graph-next', '下一步', 'next', () => view.actions.step?.(1));
    view.seek = element('input', 'ag-graph-seek'); view.seek.id = 'graph-seek'; view.seek.type = 'range';
    view.seek.min = '0'; view.seek.step = '1'; view.seek.setAttribute('aria-label', '协作事件回放进度');
    view.seek.addEventListener('input', () => view.actions.seek?.(Number(view.seek.value)));
    view.position = element('span', 'ag-graph-position');
    view.latest = button('graph-latest', '返回最新状态', 'latest', () => view.actions.latest?.(), 'ag-graph-latest');
    view.latest.append(element('span', '', '最新状态'));
    toolbar.append(view.play, view.prev, view.next, view.seek, view.position, view.latest);
    view.event = element('div', 'ag-graph-event'); view.event.id = 'graph-current-event';
    view.event.setAttribute('aria-live', 'off');
    const eventIcon = element('span', 'ag-graph-event-dot');
    view.eventLabel = element('strong'); view.eventDetail = element('span');
    view.event.append(eventIcon, view.eventLabel, view.eventDetail);
    footer.append(toolbar, view.event);
    view.selection = element('div', 'ag-graph-selection'); view.selection.id = 'graph-selection';
    const selectionCopy = element('div', 'ag-graph-selection-copy');
    view.selectionTitle = element('strong'); view.selectionText = element('p'); view.selectionMeta = element('span');
    selectionCopy.append(view.selectionTitle, view.selectionText, view.selectionMeta);
    view.details = button('graph-details', '查看证据与任务详情', null, () => view.actions.details?.(), 'ag-graph-details');
    view.details.textContent = '查看详情 ↗'; view.selection.append(selectionCopy, view.details);
    container.replaceChildren(header, view.loop, view.incident, view.delta, view.handoffs, view.viewport, legend, view.dispatch, view.health, view.sources, view.investigation, footer, view.selection);
    views.set(container, view);
    return view;
  }
  function layout(nodes) {
    const tasks = nodes.filter(node => node.kind === 'task');
    const hasModels=nodes.some(node=>node.requestedModels?.length),step=hasModels?98:76;
    const height = Math.max(290, 52 + tasks.length * step);
    const positions = new Map();
    const center = (height + 34) / 2;
    const kinds = {intake: {x: 24, y: center - 102, w: 170, h: 76}, planner: {x: 24, y: center + 6, w: 170, h: hasModels?108:88}, critic: {x: 604, y: center - 43, w: 170, h: hasModels?108:88}, host: {x: 820, y: center - 102, w: 166, h: 76}, reporter: {x: 820, y: center + 6, w: 166, h: 88}};
    for (const node of nodes) {
      if (node.kind === 'task') {
        const i = tasks.indexOf(node), start = (height - tasks.length * step + 10) / 2;
        positions.set(node.id, {x: 283, y: start + i * step + 15, w: 232, h: hasModels?90:68});
      } else positions.set(node.id, kinds[node.kind] || {x: 24, y: 50, w: 170, h: 76});
    }
    return {positions, height, width: 1010};
  }
  function edgePath(from, to, edge, height) {
    const sameColumn = Math.abs(from.x - to.x) < 3;
    if (sameColumn && edge.kind === 'dependency') {
      const y1 = from.y + from.h / 2, y2 = to.y + to.h / 2;
      const outside = Math.min(from.x, to.x) - 42;
      return `M${from.x} ${y1}C${outside} ${y1} ${outside} ${y2} ${to.x} ${y2}`;
    }
    if (sameColumn) {
      const down = to.y >= from.y;
      const x = from.x + from.w / 2;
      const y1 = down ? from.y + from.h : from.y;
      const y2 = down ? to.y : to.y + to.h;
      const middle = (y1 + y2) / 2;
      return `M${x} ${y1}C${x} ${middle} ${to.x + to.w / 2} ${middle} ${to.x + to.w / 2} ${y2}`;
    }
    if (edge.kind === 'recheck' || to.x < from.x) {
      const x1 = from.x + from.w / 2, y1 = from.y + from.h;
      const x2 = to.x + to.w / 2, y2 = to.y + to.h;
      const bottom = height - 9;
      const turn = Math.min(20, Math.max(2, (bottom - y2) / 2));
      return `M${x1} ${y1}C${x1} ${bottom} ${x1} ${bottom} ${x1 - 25} ${bottom}L${x2 + 25} ${bottom}Q${x2} ${bottom} ${x2} ${bottom - turn}L${x2} ${y2}`;
    }
    const x1 = from.x + from.w, y1 = from.y + from.h / 2;
    const x2 = to.x, y2 = to.y + to.h / 2;
    const middle = (x1 + x2) / 2;
    return `M${x1} ${y1}C${middle} ${y1} ${middle} ${y2} ${x2} ${y2}`;
  }
  function updateNode(view, node, position, width) {
    let item = view.nodeEls.get(node.id);
    if (!item) {
      item = element('button', 'ag-graph-node'); item.type = 'button';
      item.dataset.graphNode = node.id;
      item.addEventListener('click', () => view.actions.selectNode?.(node.id));
      view.nodeLayer.append(item); view.nodeEls.set(node.id, item);
    }
    item.className = `ag-graph-node ag-node-${node.kind} ag-state-${node.status || 'waiting'}${node.selected ? ' ag-selected' : ''}${node.recheck ? ' ag-recheck-node' : ''}${node.highlighted ? ' ag-highlighted' : ''}`;
    item.dataset.status = node.status || 'waiting';
    if(node.modelHealth)item.dataset.modelHealth=node.modelHealth.status;else delete item.dataset.modelHealth;
    if (node.taskId) item.dataset.taskId = node.taskId; else delete item.dataset.taskId;
    item.setAttribute('aria-pressed', String(Boolean(node.selected)));
    const displayLabel = node.kind === 'planner' && !node.localContinuation ? '规划 Agent' : node.kind === 'critic' ? '复核 Agent' : node.label;
    item.setAttribute('aria-label', `${node.taskId ? 'Agent ' + node.taskId + ' · ' : ''}${displayLabel}，${node.statusLabel || statusNames[node.status] || node.status || '等待'}，${node.sourceLabel || ''}${node.goal ? '，' + node.goal : ''}`);
    Object.assign(item.style, {left: `${position.x / width * 100}%`, top: `${position.y}px`, width: `${position.w / width * 100}%`, height: `${position.h}px`});
    const heading = element('span', 'ag-node-heading');
    const symbol = element('span', 'ag-node-symbol'); symbol.append(icon(kindIcons[node.kind]));
    const label = element('strong', 'ag-node-label', displayLabel);
    heading.append(symbol, label);
    const state = element('span', 'ag-node-state', node.statusLabel || statusNames[node.status] || node.status || '等待');
    state.title = node.detail || '';
    heading.append(state);
    const meta = element('span', 'ag-node-meta');
    if (node.taskId) meta.append(element('b', 'ag-node-id', `${node.followup_round ? '↻ ' : node.supplementary ? '+ ' : node.recheck ? '↻ ' : ''}Agent ${node.taskId}${node.action==='live_evidence_delta'?' · 增量':node.followup_round?' · 续'+node.followup_round:''}`));
    const source = element('span', 'ag-node-source', node.kind === 'task' ? node.goal || node.detail || '' : node.sourceLabel || node.eyebrow || '');
    source.title = node.kind === 'task' ? node.goal || node.detail || '' : node.sourceLabel || '';
    meta.append(source);
    const detail = element('span', 'ag-node-detail', node.kind === 'task' ? node.goal || node.detail || '' : node.detail || node.goal || ''); detail.title = node.goal || node.detail || '';
    item.replaceChildren(heading, meta, detail);
    if(node.requestedModels?.length){const models=element('span','ag-node-model',`请求 · ${node.requestedModels.map(id=>String(id).split('/').at(-1)).join(' / ')}`);models.title=`请求模型：${node.requestedModels.join(' / ')}${node.modelSelections?.length?'\n调度理由：'+node.modelSelections.map(selection=>selection.reason||'未登记').join('；'):''}${node.returnedModels?.length?'\n服务商返回：'+node.returnedModels.join(' / '):''}`;item.append(models);}
    if (node.kind === 'task') {
      const counts = element('span', 'ag-node-counts');
      const pieces = [];
      if(node.action==='live_evidence_delta')pieces.push(`新 ${node.newEvidenceCount} / 旧 ${node.reusedEvidenceCount}`);
      else if (Number.isFinite(node.evidenceCount)) pieces.push(`${node.evidenceCount} 证据`);
      if (Number.isFinite(node.candidateCount)) pieces.push(`${node.candidateCount} 候选`);
      if (node.status === 'degraded') pieces.push('本地降级');
      else if (Number(node.modelCalls) > 0) pieces.push(`API ${node.modelResponses || 0}/${node.modelCalls}`);
      else pieces.push(node.sourceLabel || '未调用模型');
      if (Number(node.modelErrors) > 0) pieces.push(`${node.modelErrors} 次异常`);
      counts.title = `${node.sourceLabel || ''} · ${pieces.join(' · ')}`;
      counts.textContent = pieces.join(' · '); item.append(counts);
    }
  }
  function updateEdge(view, edge, d, moving) {
    let group = view.edgeEls.get(edge.id);
    if (!group) {
      group = svg('g', {role: 'button', tabindex: 0}); group.dataset.graphEdge = edge.id;
      group.addEventListener('click', () => view.actions.selectEdge?.(edge.id));
      group.addEventListener('keydown', event => {
        if (event.key === 'Enter' || event.key === ' ') {event.preventDefault(); view.actions.selectEdge?.(edge.id);}
      });
      view.edgeLayer.append(group); view.edgeEls.set(edge.id, group);
    }
    const color = edge.active ? 'active' : edge.kind==='reuse'?'reuse':['recheck','evidence'].includes(edge.kind) ? 'recheck' : edge.occurred ? 'done' : 'pending';
    group.dataset.kind = edge.kind; group.dataset.occurred = String(Boolean(edge.occurred)); group.dataset.active = String(Boolean(edge.active));
    group.classList.toggle('ag-edge-moving', moving);
    group.classList.toggle('ag-edge-highlighted', Boolean(edge.highlighted));
    group.setAttribute('aria-label', `${edge.label || '证据交接'}，${edge.occurred ? '已记录' : '尚未发生'}${edge.eventSeq ? '，事件 #' + edge.eventSeq : ''}`);
    const signature = JSON.stringify([d, color, moving, edge.eventSeq, edge.label, edge.detail]);
    if (view.edgeSignatures.get(edge.id) === signature) return;
    view.edgeSignatures.set(edge.id, signature);
    const title = svg('title'); title.textContent = `${edge.label || '证据交接'}${edge.detail ? '：' + edge.detail : ''}${edge.eventSeq ? ' · #' + edge.eventSeq : ''}`;
    const path = svg('path', {d, class: `ag-graph-edge ag-edge-${color}${['recheck','evidence'].includes(edge.kind) ? ' ag-edge-recheck' : ''}`, 'marker-end': `url(#ag-arrow-${color})`});
    const hit = svg('path', {d, class: 'ag-graph-edge-hit'});
    group.replaceChildren(title, path, hit);
    if (moving) {
      const particle = svg('circle', {r: 3.2, class: 'ag-graph-particle'});
      particle.append(svg('animateMotion', {path: d, dur: '1.8s', repeatCount: 'indefinite'}));
      group.append(particle);
    }
  }
  function issueEvidenceLink(view,id,label=id){const link=element('button','ag-issue-link',label);link.type='button';link.addEventListener('click',()=>view.actions.evidence?.(id));return link;}
  function stopReason(value){return {awaiting_new_logs:'等待新日志触发后续核查',resolved:'当前问题已得到有界回答',no_relation_witness:'已披露材料没有可复算的对应关系',call_budget:'剩余调用额度不足以完成新一轮分析与复核',deadline:'整体时间预算不足',no_authorized_task:'没有可承接的授权分析任务',no_progress:'仍有分歧，且没有新增原始记录或关系见证，停止重复调用',round_limit:'达到自动追加核查轮数上限',cancelled:'运行已取消',incomplete:'执行或复核未完整完成',unresolved:'问题尚未解决'}[value]||value;}
  function renderRelationshipWitness(view,witness){
    if(!witness || !Array.isArray(witness.matches))return null;
    const section=element('details','ag-relationship-witness');section.open=true;
    section.append(element('summary','',`宿主字段级见证 · ${witness.matches.length} 组匹配`));
    for(const match of witness.matches){const row=element('div','ag-witness-match');
      const identity=element('div','ag-witness-identity');for(const id of [...new Set([match.anchor_id,match.evidence_id].filter(Boolean))])identity.append(issueEvidenceLink(view,id));row.append(identity);
      for(const check of Array.isArray(match.checks)?match.checks:[]){
        const left=check.left||{},right=check.right||{},operator={eq:'=',equals:'=',equal:'=',equal_normalized:'=（规范化比较）',casefold_equal:'=（忽略大小写）',case_insensitive_equal:'=（忽略大小写）',ip_address_equal:'=（IP 等价）',at_or_before_within_window:'≤（限定时间窗内）',within_window:'↔（同一时间窗内）'}[check.operator]||check.operator||'关系未登记';
        const fact=element('div','ag-witness-check');fact.append(element('code','',`${left.evidence_id||match.anchor_id||'?'}.${left.field||'?'} ${operator} ${right.evidence_id||match.evidence_id||'?'}.${right.field||'?'}`));
        const literal=value=>typeof value==='string'?value:JSON.stringify(value??null);
        fact.append(element('span','',`${literal(left.value)}  ↔  ${literal(right.value)}`));row.append(fact);
      }
      if(match.scope)row.append(element('p','ag-witness-scope',match.scope));section.append(row);
    }
    if(witness.scope)section.append(element('p','ag-witness-scope',witness.scope));
    if(Number(witness.omitted_count)>0)section.append(element('p','ag-witness-scope',`另有 ${witness.omitted_count} 组见证未展开。`));
    return section;
  }
  function renderFollowupRounds(view,investigation){
    const rounds=Array.isArray(investigation.followup_rounds)?investigation.followup_rounds:[];
    if(!rounds.length&&!investigation.stop_reason)return null;
    const panel=element('section','ag-followup-panel');panel.setAttribute('aria-label','追加补证与再复核轮次');
    panel.append(element('h5','','分歧如何继续处理'));
    const list=element('div','ag-followup-rounds'),labels={queued:'等待追加核查',retrieving:'查询补充上下文',analyzing:'补证分析中',awaiting_review:'等待再次复核',reviewed:'本轮已复核',stopped:'已停止'};
    for(const round of rounds){const card=element('article','ag-followup-round');card.dataset.followupRound=String(round.round);card.dataset.roundStatus=round.status||'queued';
      const heading=element('div');heading.append(element('strong','',`追加第 ${round.round} 轮`),element('span','',labels[round.status]||round.status||'状态未登记'));card.append(heading);
      card.append(element('p','ag-followup-reason',round.reason||'继续原因未登记'));
      const counts=element('div','ag-followup-counts');counts.append(element('b','',`真正新增 ${(round.new_evidence_ids||[]).length} 条`),element('span','',`复用已授权 ${(round.reused_evidence_ids||[]).length} 条`));card.append(counts);
      if((round.task_ids||[]).length){const tasks=element('div','ag-issue-links');for(const id of round.task_ids){const link=element('button','ag-issue-link ag-issue-task',`${id} 再核查 ↗`);link.type='button';link.addEventListener('click',()=>view.actions.selectNode?.(`task:${id}`));tasks.append(link);}card.append(tasks);}
      if(round.stop_reason)card.append(element('p','ag-followup-stop',`本轮停止原因：${stopReason(round.stop_reason)}`));list.append(card);
    }
    panel.append(list);
    if(investigation.stop_reason)panel.append(element('p','ag-investigation-stop',`调查停止原因：${stopReason(investigation.stop_reason)}`));
    return panel;
  }
  function renderInvestigation(view, model) {
    const investigation = model.investigation;
    view.incident.hidden = !investigation; view.investigation.hidden = !investigation;
    if (!investigation) {view.incident.replaceChildren();view.investigation.replaceChildren();return;}
    const incident = investigation.incident || {}, coverage = investigation.coverage || {};
    const issues = Array.isArray(investigation.issues) ? investigation.issues : [];
    const requests = Array.isArray(investigation.evidence_requests) ? investigation.evidence_requests : [];
    const number = value => Number.isFinite(value) ? String(value) : '—';
    const title = element('div', 'ag-incident-title');
    title.append(element('span', 'ag-investigation-kicker', '自动案件聚合'), element('strong', '', incident.title || incident.id || '当前证据案件'));
    const identity = [incident.host, incident.id].filter(Boolean).join(' · ');
    if (identity) title.append(element('small', '', identity));
    const counts = element('div', 'ag-incident-counts');
    const initial = coverage.initial_records ?? investigation.initial_evidence_ids?.length;
    const inherited=Array.isArray(investigation.inherited_evidence_ids)?investigation.inherited_evidence_ids.length:coverage.inherited_records;
    for (const [label,value] of [['案件记录',incident.record_count],['证据池',coverage.pool_records],[Number(inherited)>0?'继承授权':'初始授权',Number(inherited)>0?inherited:initial],['本轮新增',coverage.current_new_records??coverage.new_records]]) {
      const metric = element('div');metric.append(element('strong', '', number(value)),element('span','',label));counts.append(metric);
    }
    view.incident.replaceChildren(title,counts);
    view.incident.title = `${incident.scope || '同批次事件按实体关系与时间范围聚合；关联不等于已确认攻击。'} ${investigation.context?'来源记录':'原批次'} ${number(coverage.total_source_records)} 条，池内仍未授权 ${number(coverage.withheld_records)} 条。`;
    const header = element('div', 'ag-investigation-heading'), copy = element('div');
    copy.append(element('span','ag-investigation-kicker','QUESTION → EVIDENCE → REVIEW'),element('h4','','问题驱动的协作闭环'));
    const resolved = issues.filter(issue=>issue.status==='resolved').length;
    const unresolved = issues.filter(issue=>issue.status==='unresolved').length;
    const progress = element('span','ag-investigation-progress',`${resolved} 已核对 · ${unresolved} 待确认 · ${issues.length-resolved-unresolved} 处理中`);
    header.append(copy,progress);
    if(model.canContinue){const action=element('button','ag-continue-investigation','继续核查分歧 ↗');action.id='graph-continue-investigation';action.type='button';action.title='基于该封存记录创建新运行，原运行保持保存';action.addEventListener('click',()=>view.actions.continueInvestigation?.());header.append(action);}
    const list = element('div','ag-issue-list');
    const stateLabels = {pending:'待分派',open:'待分派',investigating:'补证核查中',checking:'补证核查中',seeking_evidence:'请求补证中',evidence_ready:'已取得补证',resolved:'已核对',unresolved:'待确认'};
    for(const issue of issues) {
      const item = element('article',`ag-issue-card ag-issue-${issue.status || 'pending'}`);item.dataset.issueId=issue.id;item.dataset.issueStatus=issue.status || 'pending';
      const top = element('div','ag-issue-heading');top.append(element('b','',issue.id || '核查问题'),element('span',`ag-issue-status ${issue.status || 'pending'}`,stateLabels[issue.status] || issue.status || '状态未记录'));
      const requestedByModel = Array.isArray(issue.requested_by) && issue.requested_by.includes('model');
      const source = issue.source === 'live_arrival' ? '新日志触发' : issue.source === 'model' ? '模型提出' : issue.source === 'host_gap' ? requestedByModel ? '本地发现 · 模型请求补证' : '本地缺口检查' : issue.source || '来源未登记';
      top.append(element('small','',source));
      item.append(top,element('p','ag-issue-question',issue.question || issue.reason || '问题内容未登记'));
      if(typeof issue.model_reason === 'string' && issue.model_reason.trim()) {
        const reason=issue.model_reason.trim(),proposal=element('p','ag-issue-proposal',`补证理由：${reason.length>220?reason.slice(0,220)+'…':reason}`);
        proposal.title=reason;item.append(proposal);
      }
      const chain = element('div','ag-issue-chain');
      const related = requests.filter(request=>request.issue_id===issue.id);
      const received = related.filter(request=>request.status==='received');
      const ids = [...new Set(received.flatMap(request=>Array.isArray(request.evidence_ids)?request.evidence_ids:[]))];
      const issueFollowups=(Array.isArray(investigation.followup_rounds)?investigation.followup_rounds:[]).filter(round=>(round.issue_ids||[]).includes(issue.id));
      const reused=[...new Set([...issueFollowups.flatMap(round=>Array.isArray(round.reused_evidence_ids)?round.reused_evidence_ids:[]),...received.flatMap(request=>Array.isArray(request.reused_evidence_ids)?request.reused_evidence_ids:[])])];
      const latestFollowup=issueFollowups.at(-1),latestRequest=latestFollowup?related.find(request=>request.id===latestFollowup.request_id)||related.filter(request=>Number(request.cycle||request.round)===Number(latestFollowup.round)).at(-1):null;
      const absent = related.some(request=>['unavailable','denied'].includes(request.status));
      const deltaGranted=issue.source==='live_arrival'?(investigation.live_delta?.new_evidence_ids||[]).filter(id=>(investigation.disclosed_evidence_ids||[]).includes(id)):[];
      const supplementLabel=latestFollowup?(latestRequest?.status==='requested'?'正在补查上下文':(latestFollowup.new_evidence_ids||[]).length?`本轮新增 ${latestFollowup.new_evidence_ids.length} 条`:reused.length?'无新增 · 已有证据重核':'等待本轮补证结果'):ids.length?`${ids.length} 条新增授权`:reused.length?`复用 ${reused.length} 条已授权`:deltaGranted.length?`案件新增已授权 ${deltaGranted.length} 条`:absent?'未取得可用补证':related.length?'已发出请求':'等待请求';
      const stages = [['01','定位缺口',Array.isArray(issue.anchor_ids)?issue.anchor_ids.join(' / '):'锚点未登记',true],
        ['02','按需补证',supplementLabel,received.length>0||reused.length>0||deltaGranted.length>0],
        ['03','交叉核对',issue.status==='resolved'?'本轮复核已给出回答':issue.status==='unresolved'?'保留未确认问题':(issue.task_ids || []).length?issue.task_ids.join(' / '):'等待任务',issue.status==='resolved']];
      for(const [step,label,detail,done] of stages) {const stage=element('div',`ag-issue-step${done?' done':''}`);stage.append(element('span','',step),element('strong','',label),element('small','',detail));chain.append(stage);}
      item.append(chain);
      if(ids.length)item.append(element('p','ag-issue-host-facts',`宿主关系校验：本次证据池内匹配 ${ids.length} 条新增记录（不代表全部活动）。`));
      else if(deltaGranted.length)item.append(element('p','ag-issue-host-facts','新增日志已授权进入本案；本问题的实际读取范围见对应任务，不计作额外按需查询。'));
      else if(reused.length)item.append(element('p','ag-issue-host-facts',`本轮没有新增原始记录；复用 ${reused.length} 条已授权证据核对字段关系，不能解释为没有对应记录。`));
      const witness=renderRelationshipWitness(view,issue.relationship_witness);if(witness)item.append(witness);
      if((ids.length||reused.length) && issue.status==='unresolved')item.append(element('p','ag-issue-disagreement','关系匹配已有证据；模型复核仍存在分歧或不足，保留待确认。'));
      const answer = issue.answer || issue.review?.reason || (['resolved','unresolved'].includes(issue.status)?issue.reason:null);
      const reviewSource=issue.review?.source==='model'?'模型原始意见':issue.review?.source ? '本地核验说明' : '当前记录';
      if(answer)item.append(element('p','ag-issue-answer',`${reviewSource}：${answer}`));
      if(issue.source_review){const original=element('div','ag-source-review');original.append(element('strong','',`来源运行复核${issue.inherited_from_run_id?' · '+issue.inherited_from_run_id:''}`),element('p','',`${issue.source_review.source==='model'?'模型原始意见':'原核验记录'}：${issue.source_review.reason||'原因未登记'}`));item.append(original);}
      const history=Array.isArray(issue.review_history)?issue.review_history:[];
      if(history.length){const reviewHistory=element('details','ag-issue-review-history');reviewHistory.open=history.length>1;reviewHistory.append(element('summary','',`问题复核历史 · ${history.length} 条`));
        for(const [reviewIndex,review]of history.entries()){const entry=element('article','ag-issue-review-entry');entry.dataset.reviewCycle=String(review.cycle??0);
          const label=Number(review.cycle)>0?`追加第 ${review.cycle} 轮`:'初次复核',status={addressed:'已给出回答',resolved:'已核对',unresolved:'待确认',invalid:'回答未通过检查',missing:'未返回问题回答'}[review.status]||review.status||'未登记';
          const inheritedReview=reviewIndex<(Number(issue.inherited_history_count)||0)||review.inherited===true||(review.source_run_id&&review.source_run_id!==model.runId);
          entry.append(element('strong','',`${inheritedReview?'来源运行 · ':''}${label} · ${status}`),element('p','',`${review.source==='model'?'模型原始意见':'本地核验记录'}：${review.reason||'原因未登记'}`));
          const refs=element('div','ag-issue-links');for(const id of review.evidence_ids||[])refs.append(issueEvidenceLink(view,id));
          if(!inheritedReview&&Number.isFinite(review.event_seq)&&review.event_seq<=(model.currentEvent?.seq??-1)){const event=element('button','ag-issue-link',`事件 #${review.event_seq} ↗`);event.type='button';event.addEventListener('click',()=>view.actions.event?.(review.event_seq));refs.append(event);}if(refs.children.length)entry.append(refs);reviewHistory.append(entry);
        }item.append(reviewHistory);
      }
      if(issue.stop_reason)item.append(element('p','ag-followup-stop',`当前问题停止原因：${stopReason(issue.stop_reason)}`));
      const evidenceLine = element('div','ag-issue-links');
      for(const id of ids.slice(0,8)){const link=element('button','ag-issue-link',id);link.type='button';link.title='查看原始证据与模型投影';link.addEventListener('click',()=>view.actions.evidence?.(id));evidenceLine.append(link);}
      if(reused.length){evidenceLine.append(element('span','ag-issue-links-caption','复用：'));for(const id of reused.slice(0,8))evidenceLine.append(issueEvidenceLink(view,id,`${id} 已授权`));}
      for(const id of issue.task_ids || []){const link=element('button','ag-issue-link ag-issue-task',`${id} 核查任务 ↗`);link.type='button';link.addEventListener('click',()=>view.actions.selectNode?.(`task:${id}`));evidenceLine.append(link);}
      if(evidenceLine.children.length)item.append(evidenceLine);
      const lastRequest=related.at(-1);
      if(lastRequest?.reason && (!received.length || Number(lastRequest.omitted_count)>0))item.append(element('p','ag-issue-limit',`${lastRequest.reason}${Number(lastRequest.omitted_count)>0?` · 另有 ${lastRequest.omitted_count} 条未纳入` : ''}`));
      list.append(item);
    }
    if(!issues.length) list.append(element('p','ag-investigation-empty','初始分析完成后检查上下文缺口；只有实际登记的问题和补证才会出现在这里。'));
    const reusedIds=new Set([...(Array.isArray(investigation.followup_rounds)?investigation.followup_rounds:[]).flatMap(round=>Array.isArray(round.reused_evidence_ids)?round.reused_evidence_ids:[]),...requests.flatMap(request=>Array.isArray(request.reused_evidence_ids)?request.reused_evidence_ids:[])]);
    const note=element('p','ag-investigation-note',`${investigation.context?'来源记录':'原批次'} ${number(coverage.total_source_records)} 条 · 已授权 ${number(coverage.disclosed_records)} / 证据池 ${number(coverage.pool_records)} 条 · 池内未授权 ${number(coverage.withheld_records)} 条${Number(inherited)>0?` · 继承授权 ${inherited} 条`:''}${reusedIds.size?` · 跨轮去重复用 ${reusedIds.size} 条`:''}。复用既有证据不计为新增；“已核对”仅表示当前问题得到有界回答，不代表完整活动或攻击确认。`);
    const rounds=renderFollowupRounds(view,investigation);
    view.investigation.replaceChildren(header,...(rounds?[rounds]:[]),list,note);
  }
  function renderLiveDelta(view,model){
    const delta=model.investigation?.live_delta;view.delta.hidden=!delta;view.delta.replaceChildren();if(!delta)return;
    const heading=element('div','ag-live-delta-heading');heading.append(element('strong','','新日志追加到既有案件'),element('span','',`${(delta.new_evidence_ids||[]).length} 条新增证据 · 旧任务不重跑`));
    if(delta.source_run_id){const previous=element('button','ag-issue-link',`前次运行 ${delta.source_run_id} ↗`);previous.type='button';previous.addEventListener('click',()=>view.actions.run?.(delta.source_run_id));heading.append(previous);}view.delta.append(heading);
    const evidence=element('div','ag-live-delta-evidence');for(const id of delta.new_evidence_ids||[]){const origin=model.investigation.context?.evidence_origins?.[id],link=element('button','ag-issue-link',`${id} ↗`);link.type='button';link.addEventListener('click',()=>view.actions.evidence?.(id));evidence.append(link);if(origin)evidence.append(element('code','',`${origin.analysis_id} / ${origin.record_id}`));}view.delta.append(evidence,element('p','','分析任务仅接收新证据与必要的旧上下文；前次意见作为待复核线索，不直接当作本轮结论。'));
  }
  function renderContextSources(view,model){
    const investigation=model.investigation,context=investigation?.context;view.sources.hidden=!context;view.sources.replaceChildren();if(!context)return;
    const origin=context.evidence_origins||{},disclosed=new Set(investigation.disclosed_evidence_ids||[]),summaries=Array.isArray(context.source_summaries)?context.source_summaries:[],coverage=investigation.coverage||{};
    const heading=element('div','ag-context-heading');heading.append(element('strong','',context.scope==='incident'?'当前案件来源':'同主机上下文 · 跨案件与批次'),element('span','',`${context.window_seconds??'—'} 秒时间窗 · 来源池已冻结`));view.sources.append(heading);
    const flow=element('div','ag-context-flow'),batchColumn=element('div','ag-source-batches');
    for(const source of summaries){const ids=Object.entries(origin).filter(([,item])=>item.analysis_id===source.analysis_id).map(([id])=>id),granted=ids.filter(id=>disclosed.has(id));const card=element('div',`ag-source-batch${granted.length?' granted':''}`);card.dataset.sourceBatch=source.analysis_id;card.append(element('strong','',source.filename||source.analysis_id),element('code','',source.analysis_id),element('small','',`入池 ${ids.length} 条 · 已授权 ${granted.length} 条`));batchColumn.append(card);}
    if(!summaries.length)batchColumn.append(element('span','ag-source-empty','来源批次摘要未登记'));
    const arrow=()=>element('span','ag-context-arrow','→'),pool=element('div','ag-source-stage');pool.append(element('small','','本地宿主'),element('strong','','有界证据池'),element('span','',`${coverage.pool_records??'—'} 条材料`),element('small','','未授权内容不算模型已读'));
    const grant=element('div','ag-source-stage granted');grant.append(element('small','','实际证据授权'),element('strong','',`${disclosed.size} 条可供任务读取`),element('span','',`跨批次 ${coverage.cross_batch_records??[...disclosed].filter(id=>origin[id]?.scope==='cross_batch').length} · 同批跨案件 ${[...disclosed].filter(id=>origin[id]?.scope==='same_batch'&&origin[id]?.incident_id!==(context.primary_incident_id||investigation.incident?.id)).length}`),element('small','','后续任务与复核交接见下方连线'));
    flow.append(batchColumn,arrow(),pool,arrow(),grant);view.sources.append(flow);
    const received=(investigation.evidence_requests||[]).filter(request=>request.status==='received'&&(request.evidence_ids?.length||request.reused_evidence_ids?.length)),handoffs=element('div','ag-source-handoffs');
    for(const request of received){const row=element('div','ag-source-handoff');row.dataset.sourceRequest=request.id;row.append(element('strong','',`${request.id} · ${request.issue_id||'按需补证'}`));for(const id of [...new Set([...(request.evidence_ids||[]),...(request.reused_evidence_ids||[])])]){const reused=(request.reused_evidence_ids||[]).includes(id),source=request.evidence_origins?.[id]||request.reused_provenance?.evidence_origins?.[id]||origin[id]||{},link=element('button','ag-issue-link',`${id}${reused?' · 复用':''} ↗`);link.type='button';link.addEventListener('click',()=>view.actions.evidence?.(id));row.append(link,element('span','',source.analysis_id?`${source.analysis_id} / ${source.record_id||'原记录未登记'}${source.scope==='cross_batch'?' · 跨批次':source.scope==='same_batch'?' · 同批跨案件':''}`:'来源未分项登记'));}handoffs.append(row);}
    if(received.length)view.sources.append(handoffs);else view.sources.append(element('p','ag-source-note','尚无补证授权事件；已入池的跨来源记录保持候选状态。'));
  }
  function renderModelHealth(view,model){
    const health=model.modelHealth;view.health.hidden=!health?.logicalCalls;if(view.health.hidden){view.health.replaceChildren();return;}
    const names={planner:'规划',network:'网络分析',process:'进程分析',correlator:'关联分析',critic:'交叉复核',windows:'主机事件',log:'日志分析',config:'配置审查'},states={waiting:'等待请求',requesting:'请求中',retrying:'实际重试中',backoff:'退避等待',error:'异常已记录',responded:'已取得响应',recovered:'模型重试恢复',unrecovered:'模型未恢复',deadline:'截止时间耗尽',cancelled:'已取消',ended_unresolved:'结束时仍未恢复',budget_guard:'保留后续协作预算'},stops={review_call_reserve:'为交叉复核保留调用次数',review_time_reserve:'为交叉复核保留时间',task_fairness_reserve:'为其他分析任务保留首次调用',max_attempts:'已达到重试上限',attempts_exhausted:'已达到重试上限',attempt_limit:'已达到重试上限',retry_after_exceeds_limit:'服务要求的退避时间超过允许上限',call_budget:'模型请求次数达到本轮上限',insufficient_phase_time:'本阶段剩余时间不足',insufficient_run_time:'整轮剩余时间不足',run_deadline:'总时限耗尽',phase_deadline:'阶段时限耗尽',phase_deadline_exceeded:'本次调用的阶段时限耗尽',deadline_exceeded:'整轮截止时间已到',insufficient_time:'剩余时间不足',budget_exhausted:'预算已达上限',cancelled:'已取消',non_retryable:'当前错误不可重试'};
    const top=element('div','ag-health-heading');top.append(element('strong','','模型调用与恢复'),element('span','',`${health.httpAttempts} 次实际请求 · ${health.recoveredCalls} 次重试恢复 · ${health.unrecoveredCalls} 次未恢复${health.cancelledCalls?` · ${health.cancelledCalls} 项已取消`:''}${health.guardedCalls?` · ${health.guardedCalls} 次预算保护`:''}`));view.health.replaceChildren(top);
    const relevant=health.invocations.filter(i=>i.errors.length||['backoff','retrying','unrecovered','deadline','cancelled','ended_unresolved','budget_guard'].includes(i.status));
    if(!relevant.length){view.health.append(element('p','ag-health-note',`${health.activeCalls} 项请求处理中；截至当前可见事件，未记录请求错误。`));if(health.localFallbacks)view.health.append(element('p','ag-health-note ag-health-fallback',`仍有 ${health.localFallbacks} 条本地规则恢复 / 降级事件；请求成功不表示候选内容通过核验。`));return;}
    const cards=element('div','ag-health-cards');for(const item of relevant.slice(-4).reverse()){
      const card=element('article',`ag-health-card ${item.status}`);card.dataset.invocationId=item.invocationId;card.dataset.healthStatus=item.status;const head=element('div','ag-health-card-head');head.append(element('strong','',`${item.taskId?item.taskId+' · ':''}${names[item.actor]||item.actor}`),element('span','',states[item.status]||item.status));card.append(head);
      const errors=item.errors.map(e=>`${e.code} #${e.seq}`).join(' → ');if(errors)card.append(element('p','ag-health-errors',`原错误：${errors}`));
      const metadata=[`${item.attempts} 次实际请求`,Number.isFinite(item.maxAttempts)?`最多 ${item.maxAttempts} 次`:null,item.model?String(item.model).split('/').at(-1):null].filter(Boolean);card.append(element('small','',metadata.join(' · ')));
      if(item.guardReason)card.append(element('p','ag-health-state-copy',`预算保护：${item.guardReason}。仅按实际 model_call 事件计算请求次数。`));
      if(item.status==='backoff')card.append(element('p','ag-health-state-copy',`${Number.isFinite(item.delaySeconds)?`最近记录的退避等待 ${item.delaySeconds} 秒。`:''}等待真实重试事件，不提前计为已重试。`));
      else if(item.status==='recovered')card.append(element('p','ag-health-state-copy','已恢复结构化响应；原异常仍保留，分析结论仍需独立复核。'));
      else if(item.stopReason)card.append(element('p','ag-health-state-copy',`停止重试：${stops[item.stopReason]||item.stopReason}。`));
      const history=element('details','ag-health-history');history.append(element('summary','',`请求处理链 · ${item.invocationId}`));for(const e of item.history){history.append(element('p','',`#${e.seq} · ${({model_call:'实际请求',model_response:'结构化响应',model_error:'请求异常',retry_scheduled:'安排重试',retry_wait:'退避等待',retry_started:'实际重试',retry_recovered:'模型恢复',model_unavailable:'模型未恢复',model_budget_guard:'预算保护'})[e.kind]||e.kind}${e.code?' · '+e.code:''}${Number.isFinite(e.delaySeconds)?' · '+e.delaySeconds+' 秒':''}`));}card.append(history);cards.append(card);
    }view.health.append(cards);if(relevant.length>4)view.health.append(element('p','ag-health-note',`显示最近 4 条处理链；全部 ${relevant.length} 条异常处理记录保留在运行事件中。`));
    if(health.localFallbacks)view.health.append(element('p','ag-health-note ag-health-fallback',`本轮另有 ${health.localFallbacks} 条本地规则恢复 / 降级事件。本地结果与模型重试恢复分别计数。`));
  }
  function renderCoordination(view,model){
    const loop=model.coordination;view.loop.hidden=!model.runId||!loop;view.dispatch.hidden=!model.runId||!loop;
    view.loop.replaceChildren();view.dispatch.replaceChildren();if(!loop||!model.runId)return;
    view.loop.dataset.loopStatus=loop.status;view.loop.dataset.closed=String(loop.closed);
    const heading=element('div','ag-loop-heading');heading.append(element('strong','',loop.label),element('span','',loop.note));
    const stages=element('div','ag-loop-stages');for(const [index,stage]of loop.stages.entries()){
      const item=element('div',`ag-loop-stage ${stage.status}`);item.dataset.loopStage=stage.id;item.dataset.stageStatus=stage.status;item.title=stage.detail;
      item.append(element('small','',`${String(index+1).padStart(2,'0')} / ${stage.label}`),element('strong','',stage.value));stages.append(item);
    }view.loop.append(heading,stages);
    const count=loop.pending.length,summary=element('summary','ag-dispatch-summary');summary.append(element('strong','','分派依据与闭环待办'),element('span','',`${loop.queue.length} 项任务 · ${count} 项本轮关注${loop.historicalPending?` · ${loop.historicalPending} 项历史待查`:''} · 展开查看`));view.dispatch.append(summary);
    const content=element('div','ag-dispatch-content'),queue=element('section','ag-dispatch-queue');
    const scope=loop.dispatch?`${loop.dispatch.source} · 事件 #${loop.dispatch.seq}${Number.isFinite(loop.dispatch.maxParallel)?` · 最多 ${loop.dispatch.maxParallel} 项并行`:''}`:'任务尚未通过规划校验';
    queue.append(element('p','ag-dispatch-provenance',scope));
    const states={ready:'等待调度',dependency_wait:'等待依赖',running:'分析中',completed:'任务已结束',degraded:'本地降级结束',failed:'未完成',cancelled:'已取消'};
    for(const task of loop.queue){const card=element('article','ag-dispatch-task');card.dataset.dispatchTask=task.id;card.dataset.queueStatus=task.status;
      const head=element('div','ag-dispatch-task-heading'),link=element('button','ag-dispatch-task-link',`${task.id} · ${task.role}`);link.type='button';link.addEventListener('click',()=>view.actions.selectNode?.(`task:${task.id}`));head.append(link,element('span','',states[task.status]||task.status));card.append(head,element('p','ag-dispatch-goal',task.goal));
      const dependencies=task.dependencies.length?task.dependencies.map(item=>`${item.id}（${({completed:'已结束',running:'执行中',waiting:'等待',failed:'未完成',cancelled:'已取消',unknown:'未登记'})[item.status]||item.status}）`).join('、'):'无前置任务';
      const basis=element('div','ag-dispatch-basis');basis.append(element('span','',`证据范围 ${task.evidenceIds.join(' / ')||'未登记'}`),element('span','',`依赖：${dependencies}${task.unmet.length?'；尚未满足':''}`));
      if(task.scheduling){const d=task.scheduling;basis.append(element('span','ag-dispatch-priority',`实际调度 #${d.eventSeq} · 依赖路径 ${d.critical_path_length??'—'} 层 · 后续直接依赖 ${d.direct_dependents??'—'} 项 · 当时空闲 ${d.available_slots??'—'} 槽`));}
      if(task.issueId)basis.append(element('span','',`对应问题：${task.issueId}`));
      if(task.model)basis.append(element('span','',`实际请求 ${task.model}${task.routingReason?` · ${task.routingReason}`:''}`));else basis.append(element('span','','尚无模型请求事件'));
      card.append(basis);queue.append(card);
    }
    if(!loop.queue.length)queue.append(element('p','ag-dispatch-empty','尚未登记分析任务，不预填角色或分工。'));
    const pending=element('section','ag-loop-pending');pending.append(element('h4','',`闭环待办 · ${count}`));
    for(const item of loop.pending){const row=element('article','ag-loop-pending-item');row.dataset.pendingId=item.id;row.dataset.pendingKind=item.kind;row.append(element('strong','',item.label),element('p','',stopReason(item.detail)));pending.append(row);}
    if(!count)pending.append(element('p','ag-dispatch-empty',loop.currentClosed?'本轮问题已核对；结论限定在当前证据范围，历史待查单独保留。':'当前尚无登记的待确认事项，后续复核仍可能提出问题。'));
    const history=loop.historical;
    if(history?.items.length||history?.unknown){
      const section=element('section','ag-historical-issues');section.id='graph-historical-issues';section.append(element('h4','','历史待核查 · 与本轮问题分开保留'),element('p','ag-dispatch-empty','上一轮未解决问题不会因本轮结束而自动消失。只有相同问题类型和整组锚点再次核对，才显示本轮的对应结果。'));
      const sourceLink=id=>{const link=element('button','ag-issue-link',`来源运行 ${id} ↗`);link.type='button';link.addEventListener('click',()=>view.actions.run?.(id));return link;};
      const names={parent_process:'父进程来源',process_activity:'进程活动',network_context:'网络上下文',account_context:'账户上下文'};
      for(const item of history.items){const row=element('article',`ag-historical-issue${item.addressed?' addressed':''}`);row.dataset.historicalIssue=`${item.sourceRunId}:${item.sourceIssueId}`;row.dataset.historicalStatus=item.addressed?'addressed':'unresolved';
        row.append(element('strong','',`${item.sourceIssueId||'历史问题'} · ${names[item.kind]||item.kind}`),element('span','ag-historical-state',item.addressed?`本轮 ${item.currentIssueId} 已核对`:item.currentIssueId?`本轮 ${item.currentIssueId} ${item.currentStatus==='unresolved'?'仍待确认':'仍在核查'}`:'历史待核查 · 本轮未重新触发'));
        row.append(element('p','',`来源${item.priorSource==='model'?'模型意见':'核验记录'}：${item.priorReason}`));
        if(item.currentIssueId)row.append(element('p','',`本轮${item.currentReviewSource==='model'?'模型复核':'核验记录'}：${item.currentReason||item.currentStatus||'结果尚未返回'}`));
        row.append(element('small','',`对应锚点：${item.anchorIds.join(' / ')||'未登记'}；来源问题不计作本轮新增 Agent 请求。`));
        if(item.sourceRunId)row.append(sourceLink(item.sourceRunId));section.append(row);
      }
      if(history.unknown){const row=element('article','ag-historical-issue');row.dataset.historicalStatus='unknown';row.append(element('strong','','本轮范围外历史问题待查看'),element('p','','旧记录未提供可核验的历史问题投影，请查看来源运行；本轮完成不表示历史问题全部解决。'));if(history.sourceRunId)row.append(sourceLink(history.sourceRunId));section.append(row);}
      pending.append(section);
    }
    content.append(queue,pending);view.dispatch.append(content);
    if(loop.decisions.length){const decisions=element('div','ag-dispatch-decisions');decisions.append(element('h4','','最近调度与结构校验'));
      for(const decision of loop.decisions.slice(-5).reverse()){
        const item=element('div','ag-dispatch-decision');item.dataset.decisionKind=decision.kind;item.dataset.decisionSeq=String(decision.seq);
        const jump=element('button','ag-issue-link',`#${decision.seq} · ${decision.label}`);jump.type='button';jump.addEventListener('click',()=>view.actions.event?.(decision.seq));item.append(jump);
        const d=decision.data;let copy=d.selection_reason||d.reason||d.validation_error||decision.message||'决定已记录';
        if(decision.kind==='followup_scheduled')copy=`选择 ${d.issue_id||'已登记问题'}${Array.isArray(d.eligible_issue_ids)?` · 可续查 ${d.eligible_issue_ids.join(' / ')}`:''} · ${copy}`;
        if(decision.kind==='scheduler_dispatch')copy=`调度 ${d.task_id||'已登记任务'} · 当时可运行 ${(d.ready_task_ids||[]).join(' / ')||'未登记'} · 依赖路径 ${d.critical_path_length??'—'} 层，直接承接 ${d.direct_dependents??'—'} 项后续任务。`;
        if(decision.kind==='review_budget_reserved')copy=`保留 ${d.protected_calls??'—'} 次调用、${d.protected_seconds??'—'} 秒给复核；分析任务不能提前耗尽。`;
        if(decision.kind==='review_repair_outcome')copy=`${d.status==='accepted'?'结构修正通过':'修正结果：'+(d.status||'已记录')} · ${copy}。修正通过不表示分歧已解决。`;
        item.append(element('p','',copy));decisions.append(item);
      }view.dispatch.append(decisions);
    }
  }
  function render(container, model, actions) {
    if (!container) return;
    const view = views.get(container) || createView(container);
    view.actions = actions || {};
    view.latestModel = model;
    renderInvestigation(view, model);
    renderLiveDelta(view,model);
    renderContextSources(view,model);
    renderModelHealth(view,model);
    renderCoordination(view,model);
    clearTimeout(view.pulseTimer);
    const nodes = Array.isArray(model.nodes) ? model.nodes : [];
    const edges = Array.isArray(model.edges) ? model.edges : [];
    const geometry = layout(nodes);
    container.dataset.mode = model.mode || 'preview';
    container.dataset.runId = model.runId || '';
    container.dataset.playing = String(Boolean(model.playing));
    view.mode.textContent = modeNames[model.mode] || model.mode || '架构预览';
    if (model.statusLabel) {
      const prefix = modeNames[model.mode] || model.mode || '';
      view.mode.textContent = String(model.statusLabel).startsWith(prefix) ? model.statusLabel : `${prefix} · ${model.statusLabel}`;
    }
    const followingLive = model.mode === 'live' && model.follow;
    if (view.runId !== model.runId) {
      view.runId = model.runId; view.seenEdges.clear(); view.pulseUntil.clear();
    }
    const observedAt = Date.now();
    if (!followingLive) view.pulseUntil.clear();
    for (const edge of edges) {
      if (followingLive && edge.occurred && Number.isFinite(edge.eventSeq) && edge.eventSeq > (view.seenEdges.get(edge.id) ?? -Infinity) && edge.id !== 'input:planner') view.pulseUntil.set(edge.id, observedAt + 2500);
      if (Number.isFinite(edge.eventSeq)) view.seenEdges.set(edge.id, Math.max(view.seenEdges.get(edge.id) ?? -Infinity, edge.eventSeq));
    }
    for (const [id, until] of view.pulseUntil) if (until <= observedAt) view.pulseUntil.delete(id);
    if (followingLive && view.pulseUntil.size) view.pulseTimer = setTimeout(() => render(container, view.latestModel, view.actions), Math.max(1, Math.min(...view.pulseUntil.values()) - observedAt + 5));
    view.mode.className = `ag-graph-mode ag-mode-${model.mode || 'preview'}`;
    if (followingLive) view.mode.textContent = '实时协作 · 正在跟随新任务';
    view.subtitle.textContent = model.subtitle || '点击节点看分工，点击连线看交接；回放跟随真实执行记录。';
    if (followingLive) {
      const activeTasks = nodes.filter(node => node.kind === 'task' && node.status === 'running');
      if (activeTasks.length) view.subtitle.textContent = `正在${activeTasks.length > 1 ? '并行' : ''}分析：${activeTasks.map(node => `${node.taskId} ${node.label}`).join(' / ')}`;
      else if (nodes.some(node => node.kind === 'critic' && node.status === 'running')) view.subtitle.textContent = '复核 Agent 正在对照各分析 Agent 的候选与证据，检查分歧和遗漏。';
      else if (nodes.some(node => node.kind === 'planner' && node.status === 'running')) view.subtitle.textContent = '规划 Agent 正在读取材料，为分析 Agent 分配目标、证据和依赖。';
    }
    view.subtitle.title = view.subtitle.textContent;
    view.metrics.replaceChildren();
    if (model.mode !== 'preview') {
      const activeAgentCount = nodes.filter(node => ['planner', 'task', 'critic'].includes(node.kind) && node.status === 'running').length;
      const active = element('span'); active.append(element('b', '', activeAgentCount), document.createTextNode(' 个 Agent 执行中'));
      const peak = element('span'); peak.append(document.createTextNode('分析并行峰值 '), element('b', '', Number.isFinite(model.peakParallel) ? model.peakParallel : '—'));
      view.metrics.append(active, peak);
    }
    const recent = edges.filter(edge => edge.occurred && Number.isFinite(edge.eventSeq) && edge.id !== 'input:planner' && ['assign', 'handoff', 'recheck', 'review','evidence','reuse'].includes(edge.kind)).sort((a, b) => b.eventSeq - a.eventSeq).slice(0, 3);
    const nodeName = id => {
      const node = nodes.find(item => item.id === id);
      return !node ? id : node.kind === 'planner' && !node.localContinuation ? '规划 Agent' : node.kind === 'critic' ? '复核 Agent' : node.kind === 'host' ? '本地宿主' : node.taskId ? `${node.taskId} ${node.label}` : node.label;
    };
    let caption = view.handoffs.querySelector('.ag-handoff-caption');
    if (!caption) {caption = element('span', 'ag-handoff-caption', '已发生交接'); view.handoffs.append(caption);}
    caption.title = '按真实事件列出最近交接；亮线短暂提示刚观测到的交接，不表示持续传输。';
    let empty = view.handoffs.querySelector('.ag-handoff-empty');
    if (!recent.length) {
      if (!empty) {empty = element('p', 'ag-handoff-empty'); view.handoffs.append(empty);}
      empty.textContent = model.mode === 'preview' ? '运行后显示 Agent 之间实际分派和提交的消息。' : nodes.some(node => node.localContinuation) ? '本地宿主已核验来源，等待续查任务交接。' : '等待规划 Agent 分派；尚无实际交接消息。';
    } else empty?.remove();
    const keepHandoffs = new Set(recent.map(edge => edge.id));
    for (const [id, item] of view.handoffEls) if (!keepHandoffs.has(id)) {item.remove(); view.handoffEls.delete(id);}
    for (const [recentIndex, edge] of recent.entries()) {
      let entry = view.handoffEls.get(edge.id);
      if (!entry) {
        entry = element('button', `ag-handoff-card ag-handoff-${edge.kind}`); entry.type = 'button';
        entry.dataset.handoffEdge = edge.id;
        entry.addEventListener('click', () => view.actions.selectEdge?.(edge.id));
        view.handoffEls.set(edge.id, entry);
      }
      entry.dataset.handoffSeq = String(edge.eventSeq);
      entry.classList.toggle('ag-handoff-new', followingLive && (view.pulseUntil.get(edge.id) || 0) > observedAt);
      entry.replaceChildren(element('strong', '', `${nodeName(edge.from)} → ${nodeName(edge.to)}`), element('span', '', `#${edge.eventSeq} · 已发生 · ${edge.label}`));
      entry.title = edge.detail || edge.label;
      const position = view.handoffs.children[recentIndex + 1];
      if (position !== entry) view.handoffs.insertBefore(entry, position || null);
    }
    view.canvas.style.height = `${geometry.height}px`;
    view.emptyTasks.hidden = nodes.some(node => node.kind === 'task');
    view.emptyTasks.style.top = `${geometry.height / 2 - 18}px`;
    view.svg.setAttribute('viewBox', `0 0 ${geometry.width} ${geometry.height}`);
    view.svg.setAttribute('preserveAspectRatio', 'none');
    const keepNodes = new Set(nodes.map(node => node.id)), keepEdges = new Set(edges.map(edge => edge.id));
    for (const [id, item] of view.nodeEls) if (!keepNodes.has(id)) {item.remove(); view.nodeEls.delete(id);}
    for (const [id, item] of view.edgeEls) if (!keepEdges.has(id)) {item.remove(); view.edgeEls.delete(id); view.edgeSignatures.delete(id);}
    for (const node of nodes) updateNode(view, node, geometry.positions.get(node.id), geometry.width);
    for (const edge of edges) {
      const from = geometry.positions.get(edge.from), to = geometry.positions.get(edge.to);
      if (!from || !to) continue;
      const recentlyObserved = followingLive && (view.pulseUntil.get(edge.id) || 0) > observedAt;
      const displayEdge = followingLive ? {...edge, active: recentlyObserved} : edge;
      updateEdge(view, displayEdge, edgePath(from, to, edge, geometry.height), Boolean(displayEdge.active && (model.mode === 'live' || model.playing) && !window.matchMedia('(prefers-reduced-motion: reduce)').matches));
    }
    const count = Math.max(0, Number(model.eventCount) || 0);
    const index = Number.isFinite(model.eventIndex) ? model.eventIndex : -1;
    view.play.disabled = !count || followingLive; view.prev.disabled = !count || index <= 0 || followingLive; view.next.disabled = !count || index >= count - 1 || followingLive;
    view.play.replaceChildren(icon(followingLive ? 'latest' : model.playing ? 'pause' : 'play'));
    view.play.classList.toggle('ag-live-follow', followingLive);
    if (followingLive) view.play.append(element('span', '', '实时跟随'));
    view.play.setAttribute('aria-label', followingLive ? '实时跟随本次运行，结束后可回放' : model.playing ? '暂停协作回放' : '播放协作回放');
    view.play.title = followingLive ? '正在跟随新任务；结束后可播放完整记录。' : model.playing ? '暂停协作回放' : '播放协作回放';
    view.seek.disabled = !count || followingLive; view.seek.max = String(Math.max(0, count - 1)); view.seek.value = String(Math.max(0, Math.min(index, count - 1)));
    view.seek.setAttribute('aria-valuetext', count ? `第 ${index + 1} / ${count} 条事件` : '暂无执行事件');
    view.position.textContent = `${Math.max(0, index + 1)} / ${count}`;
    view.latest.disabled = !count || Boolean(model.follow);
    view.eventLabel.textContent = model.currentEvent ? `#${model.currentEvent.seq ?? '—'} ${model.currentEvent.label || ''}` : model.mode === 'preview' ? '等待创建任务' : '等待执行记录';
    view.eventDetail.textContent = model.currentEvent?.detail || (model.mode === 'preview' ? '此处展示协作方式；实际任务将在运行后生成。' : '节点与连线由已保存事件驱动。');
    view.event.title = view.event.textContent;
    view.selection.classList.toggle('ag-has-selection', Boolean(model.selection));
    view.selectionTitle.textContent = model.selection?.title || '点击任意节点或连线，查看协作细节';
    view.selectionText.textContent = model.selection?.text || '工作任务按实际分配展开；交叉复核可退回重查，最终由宿主核验证据并封存。';
    view.selectionMeta.textContent = Array.isArray(model.selection?.meta) ? model.selection.meta.join(' · ') : model.selection?.meta || '';
    view.details.hidden = !model.selection;
  }
  window.AgentCollaborationGraph = {render};
})();
