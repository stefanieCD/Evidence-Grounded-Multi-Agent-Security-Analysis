/* Post-alert queue. All strings from sensors, model providers and notes are
 * rendered as text. No page refresh submits an alert or starts model work. */
(function (root, factory) {
  const value = factory();
  if (typeof module === 'object' && module.exports) module.exports = value;
  if (root) root.AgentAlertWorkbench = value;
})(typeof window === 'undefined' ? null : window, function () {
  'use strict';
  const arr = value => Array.isArray(value) ? value : [];
  const str = value => value == null ? '' : String(value);
  const number = value => value == null ? '—' : Number(value).toLocaleString('zh-CN');
  const stamp = value => value ? new Date(value).toLocaleString('zh-CN', {hour12: false}) : '—';
  const shortTime = value => value ? new Date(value).toLocaleString('zh-CN', {
    month:'2-digit', day:'2-digit', hour:'2-digit', minute:'2-digit', hour12:false
  }) : '—';
  const node = (tag, cls, content) => {
    const item = document.createElement(tag);
    if (cls) item.className = cls;
    if (content !== undefined) item.textContent = str(content);
    return item;
  };
  const group = (cls, ...items) => {
    const item = node('div', cls);
    item.append(...items);
    return item;
  };
  const badge = (label, tone='neutral') => node('span', 'pill ' + tone, label);
  const button = (label, action, cls='button button-secondary') => {
    const item = node('button', cls, label);
    item.type = 'button';
    item.addEventListener('click', action);
    return item;
  };
  const link = (label, action) => button(label, action, 'text-button');
  const primary = (label, action) => button(label, action, 'button button-primary');
  const note = text => node('p', 'aw-note', text);
  const pair = (name, value) => group('aw-pair', node('span','',name),node('strong','',value ?? '未提供'));
  const control = (label, element) => { element.setAttribute('aria-label',label); return element; };
  function select(label, choices, value, action) {
    const el = control(label, node('select'));
    for (const [id, name] of choices) {
      const item = node('option', '', name);
      item.value = id;
      el.append(item);
    }
    el.value = value;
    if (action) el.addEventListener('change', () => action(el.value));
    return el;
  }
  function disclosure(title, ...items) {
    const panel = node('details', 'aw-disclosure');
    panel.append(node('summary', '', title),...items);
    return panel;
  }
  function list(lines) {
    const item = node('ul','aw-suggestions');
    for (const line of lines) item.append(node('li','',line));
    return item;
  }

  const pageSize = 8;
  const progress = {open:'待复核',waiting:'待补证',escalated:'已转交',reviewed:'已复核'};
  const severity = {critical:'严重',high:'高',medium:'中',low:'低',informational:'信息'};
  const tones = {P1:'red',P2:'orange',P3:'neutral',reviewed:'teal',waiting:'orange',escalated:'blue'};
  const origin = alert => alert.supplement || alert.gateway;
  const anchor = alert => origin(alert)?.analysis_id || alert.input_sha256;
  const actionOf = alert => {
    const items = arr(alert.decisions), last = items[items.length-1];
    return last?.evidence_id === anchor(alert) ? last.action : 'open';
  };
  const isPending = alert => !!alert.gateway && !origin(alert).flow_id;
  const route = item => `${item.source_asset || item.src_ip || '未知来源'} → ${item.target_asset || item.dst_ip || '未知目标'}`;
  const cleanFilters = () => ({q:'',priority:'',stage:'',sort:'priority',source:'',page:0});
  function filtered(incidents, byId, filters) {
    const query = filters.q.trim().toLocaleLowerCase();
    const rows = [];
    for (const incident of incidents) {
      if (filters.priority && incident.priority !== filters.priority) continue;
      const path = [route(incident),incident.id,incident.protocol,incident.src_ip,incident.dst_ip,
        ...arr(incident.techniques).flatMap(t => [t.id,t.name_zh])].join(' ').toLocaleLowerCase();
      const matches = incident.alert_ids.map(id => byId.get(id)).filter(alert => {
        if (!alert) return false;
        if (filters.stage && actionOf(alert) !== filters.stage) return false;
        if (filters.source === 'pending' && !isPending(alert)) return false;
        if (filters.source === 'gateway' && !alert.gateway) return false;
        if (filters.source === 'external' && (alert.gateway || alert.synthetic)) return false;
        if (filters.source === 'sample' && !alert.synthetic) return false;
        if (filters.source === 'live' && alert.synthetic) return false;
        return !query || path.includes(query) || [alert.title,alert.id,alert.producer,alert.external_id,
          alert.description,origin(alert)?.signature_id,origin(alert)?.flow_id]
          .join(' ').toLocaleLowerCase().includes(query);
      });
      if (matches.length) rows.push({incident, matches:matches.reverse()});
    }
    if (filters.sort === 'latest') rows.sort((a,b) => str(b.incident.last_seen).localeCompare(str(a.incident.last_seen)));
    if (filters.sort === 'count') rows.sort((a,b) => b.matches.length - a.matches.length);
    return rows;
  }

  function setup(options) {
    const root = document.getElementById('alert-workbench-root');
    if (!root) return null;
    const refreshButton = document.getElementById('alert-workbench-refresh');
    const {api} = options;
    const state = {active:false,busy:false,reading:0,status:null,triage:null,tab:'queue',
      selected:'',filters:cleanFilters(),drafts:new Map(),samples:{},intel:{},traffic:{},
      message:'',error:'',pathPage:0,stale:false,byId:new Map()};
    let timer;
    function busy(value) {
      state.busy = value;
      root.inert = value;
      root.setAttribute('aria-busy',String(value));
      if (refreshButton) refreshButton.disabled = value;
    }
    function notices() {
      const banner = root.querySelector('.aw-banner');
      if (!banner) return;
      banner.replaceChildren();
      if (state.error) {
        const error = node('div','aw-warning',state.error);
        error.setAttribute('role','alert');
        banner.append(error);
      }
      if (state.message && !state.error) banner.append(node('div','aw-info',state.message));
      for (const item of arr(state.status?.recovery_notices)) {
        banner.append(node('div','aw-warning',item.message || item.code || item));
      }
      if (state.stale) banner.append(group('aw-info aw-card-top',
        node('span','','队列已有变动。刷新后可核对最新证据，复核说明草稿会保留。'),
        link('刷新队列',() => mutate(() => refresh()))));
    }
    async function mutate(action) {
      if (state.busy) return;
      busy(true);
      state.error = state.message = '';
      try {
        await action();
      } catch (error) {
        state.error = str(error.message || error);
        notices();
        root.querySelector('.aw-warning')?.scrollIntoView({block:'nearest'});
      } finally {
        busy(false);
      }
    }
    async function refresh(paint=true) {
      const seq = ++state.reading;
      const extra = {gateway:'/api/traffic',samples:'/api/alert-workbench/samples',assets:'/api/intel'}[state.tab];
      const [snapshot, side] = await Promise.all([
        api('/api/alert-workbench/snapshot'), extra ? api(extra) : null
      ]);
      if (seq !== state.reading) return;
      state.status = snapshot.status;
      state.triage = snapshot.triage;
      state.byId = new Map(snapshot.status.alerts.map(item => [item.id,item]));
      if (state.tab === 'gateway') state.traffic = side;
      if (state.tab === 'samples') state.samples = side;
      if (state.tab === 'assets') state.intel = side;
      state.stale = false;
      if (paint) render();
    }
    async function checkChanges() {
      try {
        if (!state.busy && !document.hidden && state.status && !state.stale) {
          const seq = state.reading;
          const changes = await api('/api/alert-workbench/changes');
          if (seq !== state.reading || state.busy || !state.active) return;
          if (changes.revision !== state.status.revision ||
              str(changes.in_progress) !== str(state.status.in_progress)) {
            // Never replace an analyst's form or selected evidence behind their back.
            if (state.tab === 'queue' && !state.status.alerts.length) await refresh();
            else { state.stale = true; notices(); }
          }
        }
      } catch {
        state.stale = true;
        notices();
      } finally {
        clearTimeout(timer);
        if (state.active) timer = setTimeout(checkChanges,5000);
      }
    }
    function focusDetail() {
      if (window.matchMedia('(max-width: 1050px)').matches)
        root.querySelector('.aw-detail')?.scrollIntoView({block:'start'});
    }
    function goTab(tab) {
      return mutate(async () => {
        const old = state.tab;
        state.tab = tab;
        try { await refresh(); } catch (error) { state.tab = old; throw error; }
      });
    }
    function showQueue(id='', filters={}) {
      state.tab = 'queue';
      state.filters = {...cleanFilters(),...filters};
      state.selected = id;
      state.message = state.error = '';
      render();
      if (id) focusDetail();
    }
    function showSelection(id) {
      state.tab = 'queue';
      state.filters = cleanFilters();
      state.selected = id || '';
    }
    function receiptText(receipt) {
      const c = receipt.coverage || {};
      const gaps = [c.unusable_alerts && `${c.unusable_alerts} 条缺规则编号`,
        c.skipped_records && `${c.skipped_records} 条跳过（含 ${c.malformed_records} 条格式异常）`,
        c.truncated && '解析范围已截断'].filter(Boolean);
      return `新增 ${receipt.created} 条 · 已有 ${receipt.replayed} 条 · 补到会话 ${receipt.supplemented} 条 · 等待会话 ${receipt.pending_sessions} 条` +
        (gaps.length ? '。' + gaps.join('，') : '');
    }
    async function receive(receipt) {
      if (receipt.first_alert_id) showSelection(receipt.first_alert_id);
      state.message = receiptText(receipt);
      await refresh();
      if (receipt.first_alert_id) focusDetail();
    }
    const demoGateway = stage => mutate(async () => {
      await receive(await api('/api/alert-workbench/gateway-demo','POST',{stage}));
    });
    const demoDay = () => mutate(async () => {
      const result = await api('/api/alert-workbench/soc-demo','POST',{});
      showSelection(result.incidents.find(i => i.synthetic)?.alert_ids[0]);
      state.message = '已载入合成工控日。演示数据会保存在本地，重复运行沿用已有记录。';
      await refresh();
    });
    function pager(page, total, change) {
      const pages = Math.max(1,Math.ceil(total / pageSize));
      const prev = button('上一页',() => change(page-1),'aw-page');
      const next = button('下一页',() => change(page+1),'aw-page');
      prev.disabled = page === 0;
      next.disabled = page >= pages-1;
      return group('aw-pager',prev,node('span','',`${page+1} / ${pages}`),next);
    }

    function renderHeader() {
      const {summary, incidents} = state.triage;
      const {alerts} = state.status;
      const metric = (label,value,detail,action) => {
        const item = button('',action,'aw-stat');
        item.append(node('span','',label),node('strong','',value),node('small','',detail));
        return item;
      };
      const stats = group('aw-stats',
        metric('告警 → 事件',`${number(alerts.length)} → ${number(incidents.length)}`,
          `${summary.window_seconds / 60} 分钟聚合 · ${summary.compression_ratio ? number(summary.compression_ratio) + ' 倍压缩' : '等待输入'}`, () => showQueue()),
        metric('优先查看 · P1',number(incidents.filter(i => i.priority === 'P1').length),'按评分筛选事件',() => showQueue('',{priority:'P1'})),
        metric('待人工复核', number(alerts.filter(a => actionOf(a)==='open').length),
          `${state.status.counts.advised} 条已有研判建议`,() => showQueue('',{stage:'open'})),
        metric('网关待补会话',number(alerts.filter(isPending).length),
          `${alerts.filter(a => a.gateway).length} 条来自 EVE`,() => showQueue('',{source:'pending'})),
        metric('候选路径',number(summary.attack_chains),state.triage.path_coverage?.truncated ? '搜索达到上限' : '逐跳核对通信',() => goTab('paths')));
      const tabs = node('nav','aw-tabs');
      tabs.setAttribute('aria-label','研判工作区');
      for (const [key,label] of [['queue','事件队列'],['paths','候选路径'],['gateway','告警接入'],['assets','资产与情报'],['samples','演示场景']]) {
        const tab = button(label,() => goTab(key),'aw-tab');
        if (key === state.tab) tab.setAttribute('aria-current','page');
        tabs.append(tab);
      }
      root.append(stats,group('aw-nav',tabs,node('span','aw-quota',`已保留 ${alerts.length} / ${number(state.status.capacity)} 条`)));
    }

    function emptyQueue() {
      const box = node('section','card aw-empty');
      box.append(node('h2','','从一条上游告警开始'),note('先查看传感器提供的事实，再补充会话、核对资产与业务授权，最后记录人工意见。演示数据使用保留地址，保存在当前数据目录。'));
      const choice = (title,copy,action) => group('aw-choice',node('h3','',title),note(copy),action);
      box.append(group('aw-choices',
        choice('分两次到达的证据','先接收一条模拟告警，再补入对应会话。可单独发起本地多 Agent 复核。',primary('演示网关告警',() => demoGateway('alert'))),
        choice('一天的工控告警','载入合成数据，查看聚合、评分依据和候选路径，再逐条复核。',button('加载工控演示日',demoDay)),
        choice('接入已有数据','选择本机可读的 EVE 日志或已经封存的窗口，也可以配置告警接口。',button('配置告警接入',() => goTab('gateway')))));
      root.append(box);
    }
    function renderQueue() {
      if (!state.status.alerts.length) { emptyQueue(); return; }
      const filters = state.filters;
      const changed = (key,value) => {
        filters[key] = value;
        filters.page = 0;
        state.selected = '';
        renderRows();
      };
      const search = control('搜索事件或告警',node('input','aw-search'));
      search.type = 'search';
      search.placeholder = '地址、资产、规则、标题、编号';
      search.value = filters.q;
      search.addEventListener('input',() => changed('q',search.value));
      const filter = (key,label,values) => select(label,values,filters[key],v => changed(key,v));
      const bar = group('aw-filters',search,
        filter('priority','优先级',[['','全部优先级'],['P1','P1'],['P2','P2'],['P3','P3']]),
        filter('stage','复核进度',[['','全部进度'],...Object.entries(progress)]),
        filter('source','告警来源',[['','全部来源'],['live','排除演示'],['gateway','网关 EVE'],['pending','会话待补'],['external','外部接口'],['sample','演示数据']]),
        filter('sort','事件排序',[['priority','按优先级'],['latest','最近发生'],['count','告警最多']]),
        link('重置',() => showQueue()));
      if (state.triage.summary.score_method === 'separate_scopes') {
        root.append(note('接入数据排在演示之前。两组独立聚合、评分与学习权重，顶部统计合计两组。'));
      }
      root.append(bar,group('aw-split',node('section','card aw-results'),node('section','card aw-detail')));
      renderRows();
    }
    function renderRows() {
      const target = root.querySelector('.aw-results');
      const detail = root.querySelector('.aw-detail');
      const rows = filtered(state.triage.incidents,state.byId,state.filters);
      const count = rows.reduce((sum,e) => sum + e.matches.length,0);
      const selected = rows.findIndex(row => row.matches.some(a => a.id === state.selected));
      if (selected >= 0) state.filters.page = Math.floor(selected/pageSize);
      const page = state.filters.page = Math.max(0,Math.min(state.filters.page,Math.ceil(rows.length/pageSize)-1));
      const current = rows.slice(page*pageSize,(page+1)*pageSize);
      if (selected < 0) state.selected = current[0]?.matches[0]?.id || '';
      const head = group('aw-card-top',node('h2','',`${number(rows.length)} 个事件`),node('span','aw-caption',`匹配 ${number(count)} 条告警`));
      target.replaceChildren(head);
      detail.hidden = !current.length;
      target.parentElement.classList.toggle('is-empty',!current.length);
      if (!current.length) {
        detail.replaceChildren();
        target.append(note('没有符合这组条件的告警。'),button('查看全部事件',() => showQueue()));
        return;
      }
      for (const {incident:i,matches} of current) {
        const active = matches.some(a => a.id === state.selected);
        const row = button('',() => {
          if (!active) { state.selected = matches[0].id; renderRows(); }
          focusDetail();
        },'aw-row');
        row.setAttribute('aria-pressed',String(active));
        const head = group('aw-row-top',badge(i.priority,tones[i.priority]),
          node('strong','aw-score',i.priority_score+' 分'),
          node('small','',shortTime(i.last_seen)));
        const first = matches[0], pending = matches.filter(a => actionOf(a)==='open').length;
        const count = i.alert_count === matches.length ? `${i.alert_count} 条` : `${matches.length}/${i.alert_count} 条`;
        const progressText = pending ? `${pending} 待复核` : new Set(matches.map(actionOf)).size === 1 ? progress[actionOf(first)] : '进度不一';
        row.append(head,node('strong','aw-route',route(i)),
          group('aw-row-bottom',node('span','',first.title),node('small','',`${count} · ${progressText}`)));
        target.append(row);
        if (active) renderDetail(detail,i,matches,state.byId.get(state.selected));
      }
      target.append(pager(page,rows.length,index => {
        state.filters.page = index;
        state.selected = '';
        renderRows();
        if (target.getBoundingClientRect().top < 0) target.scrollIntoView({block:'start'});
      }));
    }

    function scoring(incident) {
      const i = incident, s = state.triage.summary;
      const scoring = i.score_method === 'learned_from_feedback'
        ? `已按 ${i.feedback_labels} 条人工标注学习权重。下列各项为原始特征，学习分数不能逐项相加。`
        : `当前按规则评分。已有 ${i.feedback_labels} 条有效标注，满 ${s.learn_min_labels} 条并含正负两类后改用学习权重。`;
      const panel = disclosure('评分依据、映射与事件标注',note(scoring),
        group('aw-chips',...i.factors.map(f => node('span','aw-chip',`${f.label} +${f.points}`))));
      if (i.techniques.length) panel.append(group('aw-chips',...i.techniques.map(t => node('span','aw-chip aw-chip-tech',t.id+' '+t.name_zh))));
      if (i.mitigations.length) panel.append(list(i.mitigations.map(m => m.id+' '+m.text+'（待人工批准）')));
      const actions = group('aw-actions',node('strong','','整组标注'));
      for (const [label,text,value] of [['true_positive','真实事件',1],['false_positive','误报',0],['clear','撤销标注',null]]) {
        if (value === null && i.feedback == null) continue;
        const btn = button((value === i.feedback ? '已标为' : '')+text,() => mutate(async () => {
          await api('/api/incidents/'+i.id+'/label','POST',{label,revision:state.status.revision});
          state.message = '已更新事件标注和队列排序。';
          await refresh();
        }));
        btn.disabled = value === i.feedback;
        actions.append(btn);
      }
      panel.append(note(`标注作用于本事件全部 ${i.alert_count} 条告警，并影响后续排序。优先级和路径都需要人工核对。`), actions);
      return panel;
    }

    function renderReview(review) {
      const wrap = node('div','aw-review');
      const roles = review.roles;
      const statuses = {complete:'已核对',not_requested:'未引用',unavailable:'不可用',partial:'有缺项'};
      const {log_agent:log,traffic_agent:traffic,asset_agent:asset,protocol_agent:protocol,critic_agent:critic} = roles;
      const relation = {registered_authorized:'已登记访问关系',not_registered:'关系未登记',unknown:'缺少身份信息'};
      const grid = group('aw-role-grid');
      const views = [
        ['日志',log,`${log.records.length} 条记录`],['流量',traffic,`${traffic.flows.length} 条会话`],
        ['资产',asset,relation[asset.authorization_relation] || '待核对'],
        ['协议',protocol,protocol.observations[0]?.label || (protocol.protocol ? '缺功能码' : '未提供')]
      ];
      for (const [i,[name,view,summary]] of views.entries()) {
        grid.append(group('aw-role '+view.status,
          node('strong','',`0${i+1}  ${name}`),node('span','',statuses[view.status] || view.status),node('small','',summary)));
      }
      wrap.append(grid);
      const record = disclosure('查看四视图引用与限制',note('宿主按日志、流量、资产、协议的顺序读取。没有引用的材料不会自动补入。'));
      for (const [name,view] of views) {
        record.append(node('h4','',name),node('pre','aw-record',JSON.stringify(view,null,2)));
      }
      if (critic.limitations.length) wrap.append(list(critic.limitations));
      if (review.admission_gate || review.exit_gate) {
        const adm = review.admission_gate;
        const ext = review.exit_gate;
        const bud = review.context_budget || adm?.context_budget;
        const gateBox = group('aw-model');
        gateBox.append(group('aw-card-top', node('h4', '', '准入 / 准出闸门与 8KB 预算'),
          group('aw-inline',
            adm ? badge(adm.label || adm.decision, adm.admitted ? 'teal' : adm.decision === 'stay_sequential' ? 'orange' : 'red') : node('span', '', ''),
            ext ? badge(ext.label || ext.decision, ext.migrated ? 'teal' : ext.decision === 'hold_for_evidence' ? 'orange' : 'red') : node('span', '', ''))));
        if (bud) {
          gateBox.append(note(`结构化上下文：原始 ${bud.raw_bytes}B → 裁剪后 ${bud.cropped_bytes}B / 预算 ${bud.budget_bytes}B${bud.truncated ? '（已按 8KB 裁剪）' : '（未截断）'} · 推荐拓扑 ${adm?.recommended_topology || 'sequential_views'}`));
        }
        if (adm) gateBox.append(note('准入：' + adm.summary));
        if (ext) gateBox.append(note('准出：' + ext.summary));
        const predLines = [
          ...arr(adm?.predicates).map(p => `[${p.passed ? '通过' : '未过'}] 准入 · ${p.label}：${p.detail}`),
          ...arr(ext?.predicates).map(p => `[${p.passed ? '通过' : '未过'}] 准出 · ${p.label}：${p.detail}`)
        ];
        if (predLines.length) gateBox.append(disclosure('查看准入/准出逐项谓词判定', list(predLines)));
        wrap.append(gateBox);
      }
      wrap.append(record,node('h4','','本机建议'),list(review.reporter_agent.suggestions));
      const model = review.model_reporter;
      if (model) {
        const panel = group('aw-model');
        panel.append(node('h4','',model.status === 'failed' ? '模型解释未完成，已保留本机建议' : '模型解释 · 引用范围已核验'));
        if (model.error) panel.append(note(model.error));
        for (const item of arr(model.accepted)) {
          panel.append(node('p','',item.claim),note('引用 '+item.evidence.join('、')));
          if (item.check) panel.append(note('建议核对 '+item.check));
        }
        if (model.rejected?.length) panel.append(disclosure(`未采纳 ${model.rejected.length} 条解释`,
          list(model.rejected.map(r => r.reason))));
        panel.append(note('核验仅检查引用范围，分析员仍需判断解释是否符合材料。'));
        wrap.append(panel);
      }
      return wrap;
    }
    function gatewayEvidence(alert) {
      const evidence = origin(alert);
      const box = group('aw-eve');
      box.append(group('aw-card-top',node('strong','','Suricata EVE · 规则 '+evidence.signature_id),
        badge(evidence.flow_id ? '已有独立会话' : '等待独立会话', evidence.flow_id ? 'teal' : 'orange')));
      const open = link('查看封存窗口 ↗',() => options.onTraffic(evidence.analysis_id,evidence.flow_id));
      if (alert.supplement) {
        box.append(note(`${stamp(alert.supplemented_at)} 补到会话。初次告警和此前记录已保留，需按新证据复核。`));
      }
      if (evidence.flow_id) {
        box.append(note(`窗口第 ${evidence.alert_line} 行为告警，第 ${evidence.flow_line} 行为独立会话。单独启动本地多 Agent 任务时，只交给它这两行。`),
          group('aw-actions',button('多 Agent 复核 ↗',() => mutate(async () => {
            const run = await api('/api/alerts/'+alert.id+'/flow-review','POST',{});
            await options.onRun(run.id);
          })),open));
        box.append(note('本地规则并行核对网络、协议与主机关联，再交叉复核。未提供主机日志时保留证据缺口。'));
        if (alert.flow_review) {
          const row = group('aw-run-summary');
          row.setAttribute('aria-live','polite');
          box.append(row);
          renderRunSummary(row,alert);
        }
      } else {
        box.append(note(`第 ${evidence.alert_line} 行仅有上游告警。可先做顺序研判，待来源、连接和时间对应的会话到达后再核对。`));
        const actions = group('aw-actions',open);
        if (alert.scenario_id === 'gateway_demo') actions.prepend(button('补入模拟会话',() => demoGateway('session')));
        box.append(actions);
      }
      return box;
    }

    async function renderRunSummary(row, alert) {
      const id = alert.flow_review.run_id;
      const labels = {network:'流量行为',process:'DNS / TLS',correlator:'主机关联'};
      const statuses = {completed:'完成',degraded:'降级',failed:'失败',cancelled:'取消',interrupted:'中断'};
      const more = link('查看协作过程 ↗',() => mutate(() => options.onRun(id)));
      row.replaceChildren(note('正在核对关联运行…'));
      try {
        const run = await api('/api/runs/'+id);
        if (!row.isConnected) return;
        const source = run.traffic_analysis?.source;
        if (source?.alert_id !== alert.id || run.traffic_analysis?.id !== alert.flow_review.analysis_id ||
            source?.event_sha256 !== origin(alert).event_sha256) throw new Error('任务与当前告警引用不一致。');
        const title = group('aw-card-top',node('strong','','多 Agent 复核 · '+(statuses[run.status] || '进行中')),more);
        row.replaceChildren(title);
        if (!statuses[run.status]) {
          row.append(link('刷新任务进度',() => renderRunSummary(row,alert)));
          return;
        }
        if (!run.audit?.valid || !['completed','degraded'].includes(run.status)) {
          row.append(note('未取得可核验的完整结果。请查看运行记录。'));
          return;
        }
        const c = run.collaboration;
        const backendLabel = c.graph?.backend === 'langgraph' ? `LangGraph ${c.graph.langgraph_version || ''}` : '同构 stdlib 状态图';
        row.append(group('aw-chips', ...c.tasks.map(t => node('span','aw-chip',
          (labels[t.role] || t.role)+' · '+(statuses[t.status] || t.status)))),
          note(`编排引擎 ${backendLabel} · 峰值并行 ${c.metrics.peak_parallel} 项 · 复查 ${c.metrics.rechecks} 项 · ${c.metrics.model_calls} 次模型调用`),
          disclosure('已核验的观察项与限制',list(run.findings.map(f => f.title+' · '+f.summary)),list(run.limitations)));
      } catch (error) {
        row.replaceChildren(note('关联任务无法读取。'+error.message));
      }
    }

    function decisions(alert) {
      const entries = arr(alert.decisions);
      const latest = entries[entries.length-1];
      const box = group('aw-decisions',group('aw-card-top',node('h3','','人工复核'),badge(progress[actionOf(alert)],tones[actionOf(alert)])));
      if (latest) {
        const history = node('div','aw-history');
        for (const item of entries.slice().reverse()) {
          history.append(group('aw-entry',node('strong','',`${progress[item.action]} · ${stamp(item.timestamp)}${item.evidence_id !== anchor(alert) ? ' · 旧版证据' : ''}`),node('p','',item.note)));
        }
        box.append(disclosure(`${entries.length} 条记录 · ${latest.note.slice(0,42)}`,history));
      }
      if (entries.length >= 40) {
        box.append(note('已达到本条告警的 40 条人工记录上限。'));
        return box;
      }
      const saved = state.drafts.get(alert.id);
      const same = saved && saved.anchor === anchor(alert) && saved.revision === entries.length;
      const choices = Object.entries(progress).filter(([key]) => key !== 'reviewed' || alert.review);
      const action = select('复核进度选择',choices,same ? saved.action : (alert.review ? 'reviewed' : 'waiting'));
      const input = control('复核说明',node('input'));
      input.placeholder = '记录已核对的事实或待补材料';
      input.maxLength = 500;
      input.required = true;
      input.value = saved?.text || '';
      // Editing a stale draft must not silently acknowledge the new evidence.
      const remember = () => state.drafts.set(alert.id,{
        anchor:saved?.anchor ?? anchor(alert),revision:saved?.revision ?? entries.length,
        text:input.value,action:action.value
      });
      input.addEventListener('input',remember);
      action.addEventListener('change',remember);
      const form = node('form','aw-decision-form');
      const submit = node('button','button button-secondary','保存记录');
      submit.type = 'submit';
      form.append(action,input,submit);
      if (saved && !same) {
        const confirm = control('已核对新版证据与草稿',node('input'));
        confirm.type = 'checkbox';
        confirm.required = true;
        const label = node('label','aw-check');
        label.append(confirm,node('span','','记录或证据已更新，我已按新版材料核对草稿'));
        form.append(label);
      }
      form.addEventListener('submit',event => {
        event.preventDefault();
        mutate(async () => {
          await api('/api/alerts/'+alert.id+'/decisions','POST',{
            action:action.value,note:input.value,revision:entries.length,evidence_id:anchor(alert)
          });
          state.drafts.delete(alert.id);
          state.message = '已保存人工记录。此操作只更新复核进度。';
          await refresh();
        });
      });
      box.append(form,note('仅追加记录。转交状态由你登记，系统不会发消息或执行处置。'));
      return box;
    }
    function renderDetail(target,incident,matches,alert) {
      target.replaceChildren();
      const count = matches.length === incident.alert_count ? `组内 ${incident.alert_count} 条告警` : `组内匹配 ${matches.length} / ${incident.alert_count} 条`;
      const top = group('aw-card-top',group('aw-inline',badge(incident.priority,tones[incident.priority]),
        node('strong','aw-score',incident.priority_score+' 分'),node('span','aw-caption',count)),
        badge(alert.synthetic ? '合成演示' : alert.gateway ? 'EVE 接入' : '外部接口',alert.synthetic ? 'blue' : 'teal'));
      target.append(top,node('h2','aw-title',route(incident)),scoring(incident));
      if (matches.length > 1) {
        target.append(select('选择组内告警',matches.map((a,n) => [
          a.id,`${n+1}. ${shortTime(a.observed_at)} · ${progress[actionOf(a)]} · ${a.title}`
        ]),alert.id,id => {state.selected = id;renderRows();}));
      }
      target.append(node('h3','aw-alert-title',alert.title),note(`${alert.producer} · ${stamp(alert.observed_at)} · 严重性${severity[alert.severity] || alert.severity}`));
      if (alert.description) target.append(node('p','aw-description',alert.description));
      const source = disclosure('原始字段与证据编号',
        group('aw-pairs',pair('源地址',alert.src_ip),pair('目的地址',alert.dst_ip),
          pair('工控协议',alert.protocol),pair('功能码',alert.modbus?.function_code)),
        pair('外部 ID',alert.external_id),pair('本地编号',alert.id),pair('输入摘要',alert.input_sha256));
      source.append(node('pre','aw-record',JSON.stringify({references:alert.references,gateway:alert.gateway,
        supplement:alert.supplement,modbus:alert.modbus,limitations:alert.limitations},null,2)));
      if (alert.references?.analysis_id) source.append(link('查看日志批次 ↗',() => options.onLog(alert.references.analysis_id)));
      if (!alert.gateway && alert.references?.traffic_analysis_id) {
        source.append(link('查看流量窗口 ↗',() => options.onTraffic(alert.references.traffic_analysis_id,alert.references.flow_ids[0])));
      }
      target.append(source);
      if (alert.gateway) target.append(gatewayEvidence(alert));
      if (alert.previous_review) target.append(disclosure('补证前的研判记录',renderReview(alert.previous_review)));
      const active = state.status.in_progress.includes(alert.id);
      const investigate = use_model => mutate(async () => {
        await api('/api/alerts/'+alert.id+'/investigate','POST',{use_model});
        await refresh();
      });
      const header = group('aw-card-top',node('h3','','顺序研判'),
        badge(active ? '正在处理' : alert.review ? (alert.review.outcome === 'partial' ? '存在证据缺口' : '已有建议') :
          alert.status === 'investigating' ? '上次未完成' : '待研判',alert.review?.outcome === 'partial' ? 'orange' : 'neutral'));
      target.append(header);
      if (alert.review) target.append(renderReview(alert.review));
      else {
        target.append(note('依次读取日志 → 流量 → 资产 → 协议，再汇总缺项与建议。仅核对明确引用的材料。'));
        if (!active) target.append(primary('开始顺序研判',() => investigate(false)));
      }
      if (alert.review && !active && !alert.review.model_reporter) {
        target.append(disclosure('可选模型解释',note('点击后，系统会将告警摘要、引用材料和本机建议发送至已配置的模型服务。请先确认可外发这些材料。'),
          button('调用模型解释',() => investigate(true))));
      }
      target.append(decisions(alert));
      const download = node('a','button button-secondary','导出复核包');
      download.href = '/api/alerts/'+alert.id+'/export';
      download.download = 'alert-review-'+alert.id+'.json';
      target.append(group('aw-actions aw-footer',download,link('验证复核包 ↗',() => options.onAudit())),
        note('JSON 包含原告警、证据引用、研判和人工说明。已完成并通过校验的多 Agent 任务随包导出。校验只覆盖包内一致性。'));
    }

    function renderPaths() {
      const panel = node('section','card aw-paths');
      const paths = state.triage.attack_chains;
      panel.append(node('h2','','沿时间顺序核对通信'),note('前一步的目的地址与后一步的源地址相同，只能提示可能存在关联。良性运维也可能形成路径。选择任意一跳即可返回对应事件。'));
      if (state.triage.path_coverage?.truncated) panel.append(node('div','aw-warning','已达到路径搜索上限，当前仅显示部分候选。'));
      if (!paths.length) panel.append(note('当前范围没有符合条件的候选路径。'),button('查看演示场景',() => goTab('samples')));
      const page = state.pathPage = Math.max(0,Math.min(state.pathPage,Math.ceil(paths.length/pageSize)-1));
      for (const [index,path] of paths.slice(page*pageSize,(page+1)*pageSize).entries()) {
        const row = group('aw-path',group('aw-card-top',node('h3','',`${path.synthetic ? '演示 · ' : ''}候选 ${page*pageSize+index+1} · ${path.hops.length} 跳`),
          badge(`最高 ${path.max_score} 分`,'orange')));
        const steps = group('aw-steps');
        path.hops.forEach((hop,n) => {
          const incident = state.triage.incidents.find(item => item.id === path.incident_ids[n]);
          const step = button('',() => showQueue(incident.alert_ids[0]),'aw-step');
          step.append(group('aw-card-top',node('span','',`${n+1} · ${shortTime(hop.first_seen)}`),badge(hop.priority,tones[hop.priority])),
            node('strong','',`${hop.from} → ${hop.to}`),node('small','',hop.techniques.join(' · ') || '暂无技术映射'));
          steps.append(step);
        });
        row.append(steps);
        panel.append(row);
      }
      if (paths.length) panel.append(pager(page,paths.length,value => { state.pathPage = value;render();root.scrollIntoView({block:'start'}); }));
      root.append(panel);
    }
    function renderGateway() {
      const panel = node('section','card aw-gateway');
      panel.append(group('aw-card-top',node('h2','','旁路传感器接入'),link('演示网关告警',() => demoGateway('alert'))),
        note('传感器在旁路生成 Suricata EVE 日志。由你将文件送到本机可读目录，协证卫士按增量读取并同步上游已有告警。'),
        group('aw-flow',...['01  上游首报','02  封存 EVE 窗口','03  同步与补证','04  人工复核'].map(text => node('strong','',text))));
      const form = node('form','aw-feed-form');
      const path = control('EVE 文件绝对路径', node('input'));
      path.placeholder = '本机 EVE 文件绝对路径，如 /var/log/suricata/eve.json';
      path.required = true;
      const start = select('起始位置',[['end','只读新增行'],['beginning','从文件开头读']],'end');
      const interval = select('轮询间隔',[1,3,5,10,30,60].map(n => [n,`每 ${n} 秒`]),'3');
      const submit = node('button','button button-primary','接入并同步告警');
      submit.type = 'submit';
      form.append(path,start,interval,submit);
      form.addEventListener('submit',event => {
        event.preventDefault();
        mutate(async () => {
          const feed = await api('/api/traffic/feeds','POST',{format:'suricata_eve',path:path.value.trim(),
            start_position:start.value,poll_seconds:Number(interval.value),sync_alerts:true});
          if (feed.status === 'active') await api('/api/traffic/feeds/'+feed.id+'/poll','POST',{});
          await refresh();
        });
      });
      panel.append(form,note('持续来源最多 4 个。每个窗口最多保留最近 1,000 条记录且不超过 8 MiB。只有同一窗口中能匹配的独立会话才能补证。'));
      for (const item of arr(state.traffic.recovery_notices)) panel.append(node('div','aw-warning',item.message || item));
      for (const feed of arr(state.traffic.feeds).filter(f => f.format === 'suricata_eve' && !f.public_dataset)) {
        const active = feed.status === 'active';
        const box = group('aw-feed',group('aw-card-top',node('strong','',feed.path),
          badge(active ? '读取中' : feed.status === 'paused' ? '已暂停' : '需检查',active ? 'teal':'orange')));
        box.append(note(`每 ${feed.poll_seconds} 秒 · 窗口 ${feed.window_records} 行 · 去重 ${feed.duplicate_records} 行 · 已移出窗口 ${feed.window_omitted} 行 · 上次读取 ${stamp(feed.last_poll_at)}`));
        if (feed.error) box.append(node('div','aw-warning',feed.error));
        if (feed.alert_sync && feed.sync_alerts) box.append(note(receiptText(feed.alert_sync)));
        const call = (endpoint,payload={}) => mutate(async () => {
          await api('/api/traffic/feeds/'+feed.id+'/'+endpoint,'POST',payload);
          await refresh();
        });
        const actions = group('aw-actions',
          button(feed.sync_alerts ? '停止同步告警' : '同步当前和后续窗口',() => call('alert-sync',{enabled:!feed.sync_alerts})),
          button(active ? '暂停读取' : '恢复读取',() => call(active ? 'pause' : 'resume')));
        if (active) actions.append(link('立即读取',() => call('poll')));
        if (feed.last_analysis_id) actions.append(link('查看窗口 ↗',() => options.onTraffic(feed.last_analysis_id)));
        if (feed.alert_sync?.first_alert_id) actions.append(link('查看告警',() => showQueue(feed.alert_sync.first_alert_id)));
        box.append(actions);
        panel.append(box);
      }
      root.append(panel);
      const selectWindow = node('section','card aw-gateway');
      selectWindow.append(group('aw-card-top',node('h2','','从已封存窗口同步'),button('导入流量文件 ↗',() => options.onTraffic())),
        note('可选取最近 50 份分析中的 EVE 窗口。同一来源的相同事件只进入队列一次。单独导入的文件按完整文件摘要区分来源。'));
      const available = arr(state.traffic.analyses).filter(a => a.format === 'suricata_eve' &&
        !['alert_flow_selection','gateway_demo','public_paired_capture'].includes(a.source?.kind));
      if (!available.length) selectWindow.append(note('暂时没有可同步的 EVE 窗口。'));
      else {
        const el = select('选择 EVE 窗口',available.map(a => [a.id,`${a.filename} · ${stamp(a.created_at)} · ${a.id}`]),available[0].id);
        selectWindow.append(group('aw-window',el,primary('同步所选窗口',() => mutate(async () => {
          await receive(await api('/api/traffic/analyses/'+el.value+'/alerts','POST',{}));
        }))));
      }
      root.append(selectWindow);
      renderToken(root);
    }
    function renderDemos() {
      const box = node('section','card aw-empty');
      box.append(node('h2','','可重复的合成场景'),note('仅写入本机演示记录，演示和实际告警共用存储上限，分开聚合、评分、学习权重和查找路径。'),
        group('aw-actions',primary('演示网关告警',() => demoGateway('alert')),
          button('加载工控演示日',demoDay)));
      root.append(box);
      renderSamples(root);
    }
    function peerEditor(asset,assets) {
      const peers = assets.filter(other => !other.synthetic && other.id !== asset.id);
      if (!peers.length) return note('登记第二个设备后即可维护访问对象。');
      const previous = arr(asset.authorized_peers);
      const form = node('form','aw-peers');
      const choices = group('aw-peer-options');
      const entries = peers.map(peer => {
        const check = node('input');
        check.type = 'checkbox';
        check.checked = previous.includes(peer.id);
        const label = node('label','aw-check');
        label.append(check,node('span','',peer.name+' · '+peer.addresses.join('、')));
        choices.append(label);
        return {check,id:peer.id};
      });
      const submit = node('button','button button-secondary','保存访问对象');
      submit.type = 'submit';
      form.append(note('只登记本设备对其他设备的访问关系，最多 32 项。请先核实业务授权。'),choices,submit);
      form.addEventListener('submit', event => {
        event.preventDefault();
        const selected = entries.filter(o => o.check.checked).map(o => o.id);
        mutate(async () => {
          await api('/api/assets/'+asset.id+'/peers','POST',{previous,authorized_peers:selected});
          state.message = '已更新 '+asset.name+' 的本地登记表。历史研判保留当时的资产信息。';
          await refresh();
        });
      });
      return disclosure('维护访问对象',form);
    }

    function renderAssets(target){
      const assets=arr(state.status?.assets),card=node('section','card aw-assets'),heading=node('div','card-heading');
      heading.append(node('div','',''),badge(`${number(assets.length)} 个登记资产`,'neutral'));
      heading.firstChild.append(node('span','section-kicker','MANUAL ASSET GRAPH'),node('h2','','设备身份、区域与授权关系'));
      card.append(heading,note('访问关系有方向，仅供本地研判参考。缺少登记时需要查证授权。相同 IP 的设备不会自动合并。'));
      const list=node('div','aw-asset-list');
      const names = new Map(assets.map(a => [a.id,a.name]));
      for(const asset of [...assets].sort((a,b) => Number(!!a.synthetic)-Number(!!b.synthetic))){
        const item=node('article','aw-asset'),top=node('div','aw-card-top');
        top.append(node('strong','',(asset.synthetic ? '演示 · ' : '')+asset.name),badge(asset.criticality==='high'?'高重要性':asset.criticality==='medium'?'中重要性':'低重要性',asset.criticality==='high'?'orange':'neutral'));
        item.append(top,node('small','',`${asset.kind} · ${arr(asset.addresses).join('、')} · ${asset.zone}`),
                    node('p','',`协议：${arr(asset.protocols).join('、')||'未登记'}；已登记访问对象 ${number(arr(asset.authorized_peers).length)} 个`));
        if (arr(asset.authorized_peers).length) item.append(note('访问对象 · '+asset.authorized_peers.map(id => names.get(id)).join('、')));
        if (!asset.synthetic) item.append(peerEditor(asset,assets));
        list.append(item);
      }
      if(!assets.length)list.append(node('p','aw-note','尚无资产。可先运行固定模拟场景，或在下方登记少量设备。'));
      card.append(list);
      const form=node('form','aw-asset-form');
      const name=node('input'),address=node('input'),zone=node('input'),kind=node('select'),criticality=node('select'),protocol=node('label','aw-check'),submit=node('button','button button-secondary','登记资产');
      name.required=address.required=zone.required=true;name.maxLength=80;zone.maxLength=80;
      name.placeholder='资产名称';address.placeholder='IP 地址';zone.placeholder='网络区域';
      for(const [value,label] of [['device','普通设备'],['gateway','网关'],['server','服务器'],['workstation','工作站'],['controller','控制器'],['sensor','传感器']]){const option=node('option','',label);option.value=value;kind.append(option);}
      for(const [value,label] of [['medium','中'],['high','高'],['low','低']]){const option=node('option','',label);option.value=value;criticality.append(option);}
      const check=node('input');check.type='checkbox';check.checked=false;protocol.append(check,node('span','','支持 Modbus TCP'));submit.type='submit';
      form.append(control('资产名称',name),control('IP 地址',address),control('网络区域',zone),control('设备类型',kind),control('重要性',criticality),protocol,submit);
      form.addEventListener('submit',event=>{event.preventDefault();mutate(async()=>{await api('/api/assets','POST',{name:name.value,kind:kind.value,addresses:[address.value],zone:zone.value,criticality:criticality.value,protocols:check.checked?['modbus_tcp']:[]});await refresh();});});
      card.append(form);target.append(card);
    }

    function renderSamples(target){
      const card=node('section','card aw-samples'),heading=node('div','card-heading');
      heading.append(node('div','',''),badge('仅 Modbus TCP','blue'));heading.firstChild.append(node('span','section-kicker','BOUNDED ICS SAMPLES'),node('h2','','三个固定模拟场景'));
      card.append(heading,node('p','aw-note',state.samples.note||'固定样例只验证接线，不代表真实攻击。'));
      const grid=node('div','aw-sample-grid');
      for(const sample of arr(state.samples.scenarios)){
        const item=node('article','aw-sample');item.append(node('strong','',sample.name),node('p','',sample.description),node('small','',`${number(sample.device_count)} 个模拟设备`),
          button('运行并研判',()=>mutate(async()=>{const result=await api(`/api/alert-workbench/samples/${encodeURIComponent(sample.id)}`,'POST',{});showSelection(result.alert.id);await refresh();}),'button button-secondary'));grid.append(item);
      }
      card.append(grid);target.append(card);
    }

    function renderToken(target){
      const card=node('section','card aw-token'),head=node('div','aw-card-top');
      head.append(node('div','',''),badge(state.status?.ingest_configured?'已配置':'未配置',state.status?.ingest_configured?'teal':'orange'));
      head.firstChild.append(node('span','section-kicker','EXTERNAL ALERT WEBHOOK'),node('h2','','本地告警接口'));
      card.append(head,node('p','aw-note','轮换后令牌只显示一次。上游工具向 /api/alerts/ingest 发送 Bearer 令牌和 JSON 告警。'));
      const secret=node('pre','aw-secret');secret.hidden=true;
      card.append(button(state.status?.ingest_configured?'轮换接入令牌':'生成接入令牌',()=>mutate(async()=>{if(state.status.ingest_configured&&!confirm('轮换会立即停用旧令牌。是否继续？'))return;const result=await api('/api/alerts/rotate-token','POST',{});secret.textContent=`地址：${location.origin}${result.ingest_path}\nBearer 令牌：${result.ingest_token}`;secret.hidden=false;head.lastElementChild.replaceWith(badge('已配置','teal'));state.status.ingest_configured=true;card.querySelector('button').textContent='轮换接入令牌';await refresh(false);}), 'button button-secondary'),secret);
      target.append(card);
    }

    function renderIntel(target){
      const card=node('section','card aw-intel'),heading=node('div','card-heading');
      heading.append(node('div','',''),badge(`${number(arr(state.intel?.reports).length)} 份情报`,'neutral'));
      heading.firstChild.append(node('span','section-kicker','THREAT INTEL → KNOWLEDGE GRAPH'),node('h2','','威胁情报抽取'));
      card.append(heading,node('p','aw-note','规则抽取 IP、域名、URL、哈希、CVE 和 ATT&CK 编号；勾选模型后，模型提议的恶意软件、组织等实体必须在原文逐字出现才收录。'));
      const form=node('form','aw-intel-form'),title=node('input'),text=node('textarea'),modelLabel=node('label','aw-check'),model=node('input'),submit=node('button','button button-secondary','抽取并入图谱');
      title.placeholder='情报标题';title.maxLength=120;text.placeholder='粘贴非结构化情报原文（最多 64 KiB）';text.rows=5;model.type='checkbox';modelLabel.append(model,node('span','','使用已配置模型辅助'));submit.type='submit';
      form.append(control('情报标题',title),control('情报原文',text),modelLabel,submit);
      form.addEventListener('submit',event=>{event.preventDefault();mutate(async()=>{state.lastReport=await api('/api/intel','POST',{title:title.value||'未命名情报',text:text.value,use_model:model.checked});await refresh();});});
      card.append(form);
      const report=state.lastReport;
      if(report){
        const box=node('div','aw-intel-result');box.append(node('h3','',`${report.title} · ${report.method}`));
        const chips=node('div','aw-chips');for(const entity of arr(report.entities))chips.append(node('span',`aw-chip${entity.method==='proposer_verified'?' aw-chip-tech':''}`,`${entity.type}: ${entity.value}`));box.append(chips);
        if(arr(report.rejected).length){const r=node('ul','aw-suggestions');for(const item of report.rejected.slice(0,6))r.append(node('li','',`已拒绝 ${item.type||''} ${item.value||''}：${item.reason}`));box.append(r);}
        card.append(box);
      }
      for(const row of arr(state.intel?.reports).slice(0,5))card.append(node('p','aw-note',`${row.title} · ${row.method} · ${Object.entries(row.counts||{}).map(([k,v])=>`${k} ${v}`).join('，')||'无指标'}`));
      target.append(card);
    }


    function render() {
      const banner = node('div','aw-banner');
      banner.setAttribute('aria-live','polite');
      root.replaceChildren(banner);
      notices();
      if (!state.status) {
        if (!state.error) root.append(note('正在读取告警队列…'));
        return;
      }
      renderHeader();
      if (state.tab === 'queue') renderQueue();
      if (state.tab === 'paths') renderPaths();
      if (state.tab === 'gateway') renderGateway();
      if (state.tab === 'samples') renderDemos();
      if (state.tab === 'assets') {renderAssets(root);renderIntel(root);}
    }
    async function open() {
      if (!state.active) return;
      state.error = '';
      try { await refresh(); }
      catch (error) {state.error = str(error.message || error);render();}
    }
    refreshButton?.addEventListener('click',() => mutate(open));
    return {
      setActive(active) {
        state.active = active;
        clearTimeout(timer);
        if (active) {open();timer = setTimeout(checkChanges,5000);}
        else {
          state.reading++;
          root.querySelectorAll('.aw-secret').forEach(item => {item.hidden=true;item.textContent='';});
        }
      },
      refresh:open,receive,
      select:async id => {
        showSelection(id);
        await refresh();
        focusDetail();
      }
    };
  }
  return {setup,filtered,actionOf,cleanFilters};
});

