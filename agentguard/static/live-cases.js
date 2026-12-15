/* Live intake is a durable server workflow. This panel reads its actual journal;
 * polling never starts a run, and a historical replay is never advanced here. */
(function(root,factory){const api=factory();if(typeof module==='object'&&module.exports)module.exports=api;if(root)root.AgentLiveCases=api;})(typeof window!=='undefined'?window:null,function(){
  'use strict';
  const list=value=>Array.isArray(value)?value:[];
  const labels={active:'等待新日志',processing:'增量协作中',paused:'已暂停',attention:'需要处理',exhausted:'已达自动轮次上限'};
  const count=value=>typeof value==='number'&&Number.isFinite(value)?value.toLocaleString('zh-CN'):'—';
  const text=value=>value==null?'':String(value);
  function runIds(watch){return new Set([watch?.root_run_id,watch?.latest_run_id,watch?.active_run_id,...list(watch?.timeline).flatMap(row=>[row.run_id,row.previous_run_id,row.source_run_id])].filter(Boolean));}
  function stages(watch,run){
    const events=run?.id===watch?.latest_run_id||run?.id===watch?.active_run_id?list(run?.events):[];
    const delta=events.some(row=>row.kind==='live_delta_started');
    const granted=delta&&events.some(row=>row.kind==='evidence_received');
    const started=delta&&events.some(row=>row.kind==='task_started');
    const reviewed=delta&&events.some(row=>row.kind==='issue_reviewed'||row.kind==='review_completed');
    const reviewing=delta&&events.some(row=>row.kind==='model_call'&&row.actor==='critic');
    const complete=delta&&events.some(row=>row.kind==='live_delta_completed'),sealed=complete&&events.some(row=>row.kind==='run_completed');
    const pending=list(watch?.pending_analysis_ids).length>0;
    return [{label:'新日志到达',detail:'只读采集 / HTTP 推送',status:pending||delta?'done':'waiting'},
      {label:'关联已有案件',detail:'同主机 · 实体关系 · 去重',status:delta?'done':pending||watch?.status==='processing'?'active':'waiting'},
      {label:'追加证据',detail:'保留批次、原记录与摘要',status:granted?'done':delta?'active':'waiting'},
      {label:'Agent 增量分析',detail:'新证据 + 必要旧上下文',status:reviewing||reviewed||complete?'done':started?'active':'waiting'},
      {label:'交叉复核',detail:sealed?'本轮已封存，继续等待日志':complete?'本轮复核完成，等待封存':'对照前次问题再次检查',status:complete?'done':reviewing||reviewed?'active':'waiting'}];
  }
  function setup(options){
    const container=document.getElementById('live-case-cockpit');if(!container)return null;
    const state={watches:[],selected:null,ready:false,error:null,busy:false,active:false,reading:false,timer:null,follow:true,signature:'',lastAutoRun:null,notices:[],createLimit:'5',sources:[],scopeSource:'',scopeRun:null};
    const node=(tag,cls,content)=>{const item=document.createElement(tag);if(cls)item.className=cls;if(content!==undefined)item.textContent=text(content);return item;};
    const button=(label,cls,callback)=>{const item=node('button',cls,label);item.type='button';item.addEventListener('click',callback);return item;};
    const badge=(label,cls='neutral')=>node('span',`pill ${cls}`,label);
    const chosen=()=>state.watches.find(watch=>watch.id===state.selected)||null;
    const timestamp=value=>{if(!value)return '未登记';const date=new Date(value);return Number.isNaN(date.getTime())?text(value):date.toLocaleString('zh-CN',{month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false});};
    function openRun(id){if(!id)return;options.onRun(id).catch(error=>{state.error=error.message;render(true);});}
    function render(force=false){
      const currentRun=options.getRun();if(options.loadSources&&(state.scopeRun!==currentRun?.id||(state.scopeSource&&state.scopeSource!=='__all__'&&!state.sources.some(source=>source.id===state.scopeSource)))){state.scopeRun=currentRun?.id||null;state.scopeSource='';}
      if(options.loadSources&&!state.scopeSource){const analysisId=currentRun?.windows_case?.source?.analysis_id,match=state.sources.find(source=>source.last_analysis_id===analysisId||list(source.recent_batches).some(batch=>(batch.id||batch.analysis_id)===analysisId));if(match)state.scopeSource=match.id;}
      const watch=chosen(),run=options.getRun(),scope=run?.windows_case?.source,inv=run?.collaboration?.investigation;
      container.classList.toggle('has-live-watch',!!watch);
      const eligible=!!scope?.analysis_id&&!!inv&&!!run?.finished_at&&['completed','degraded'].includes(run.status)&&run.audit?.valid===true;
      const belongs=!!watch&&runIds(watch).has(run?.id),events=list(run?.events),latest=events.at(-1);
      const signature=JSON.stringify([state.watches,state.selected,state.ready,state.error,state.busy,state.follow,state.notices,state.sources,state.scopeSource,run?.id,run?.status,run?.audit?.valid,latest?.seq,options.isFollowing()]);
      if(!force&&signature===state.signature)return;state.signature=signature;
      const focused=document.activeElement?.id,createOpen=watch&&state.renderedWatchId!==watch.id?false:container.querySelector('.lc-create')?.open,journalOpen=container.querySelector('.lc-journal')?.open;state.renderedWatchId=watch?.id||null;
      const heading=node('div','lc-heading'),intro=node('div','lc-intro'),actions=node('div','lc-actions');
      intro.append(node('span','section-kicker','CONTINUOUS CASE INVESTIGATION'),node('h2','','持续案件协作'));intro.lastChild.id='live-case-title';
      intro.append(node('p','','新日志进入同一条调查链，按新增证据分派 Agent，再次交叉复核。'));
      actions.append(button('实时接入 ↗','text-button',()=>options.onIntake()),button('刷新','button button-secondary',()=>refresh()));
      heading.append(intro,actions);const content=[heading];
      if(state.error){const error=node('p','lc-error',`实时协作状态暂不可用：${state.error}`);error.setAttribute('role','alert');content.push(error);}
      if(state.notices.length){const notes=node('div','lc-recovery');for(const note of state.notices)notes.append(node('p','',typeof note==='string'?note:note.message||JSON.stringify(note)));content.push(notes);}
      const controls=node('div','lc-controls'),selector=node('label','lc-select','跟踪案件'),select=node('select');select.id='live-case-select';select.setAttribute('aria-label','选择持续跟踪案件');
      if(!state.watches.length){const option=node('option','',state.ready?'尚未启用案件跟踪':'正在读取持续案件');option.value='';select.append(option);}
      for(const item of state.watches){const option=node('option','',`${item.host||item.incident_id||item.root_run_id} · ${labels[item.status]||item.status}`);option.value=item.id;select.append(option);}select.value=state.selected||'';select.disabled=!state.watches.length;select.addEventListener('change',()=>{state.selected=select.value;state.lastAutoRun=chosen()?.latest_run_id||null;render(true);});selector.append(select);controls.append(selector);
      if(watch){
        const status=node('div','lc-watch-status');status.append(badge(labels[watch.status]||watch.status,watch.status==='processing'?'blue':watch.status==='active'?'teal':watch.status==='paused'?'neutral':'orange'),badge(watch.mode==='api'?'真实模型 API':'离线规则 · 无模型调用',watch.mode==='api'?'blue':'neutral'));controls.append(status);if(options.loadSources){const names=list(watch.source_ids).map(id=>state.sources.find(source=>source.id===id)?.name||id);status.append(badge(names.length?`限定来源：${names.join('、')}`:'历史配置 · 所有 Windows 接入源','neutral'));}
        const pause=button(watch.status==='paused'?'恢复跟踪':'暂停跟踪','button button-secondary',()=>mutate(watch.status==='paused'?'resume':'pause'));pause.id='live-case-toggle';pause.disabled=state.busy||watch.status==='exhausted';controls.append(pause);
      }
      const startDetails=node('details','lc-create');startDetails.open=createOpen??!watch;startDetails.append(node('summary','',watch?'跟踪当前查看的另一个案件':'启用当前案件的持续跟踪'));
      const createRow=node('div','lc-create-row'),limitLabel=node('label','','最多自动追加轮次'),limit=node('input');limit.id='live-case-limit';limit.type='number';limit.min='1';limit.max='20';limit.step='1';limit.value=state.createLimit;limit.addEventListener('input',()=>{state.createLimit=limit.value;});limitLabel.append(limit);
      const create=button('跟踪当前案件','button button-primary',()=>{if(!limit.checkValidity()){limit.reportValidity();return;}if(options.loadSources&&!state.scopeSource)return;mutate('create',{run_id:options.getRun()?.id,max_auto_runs:Number(limit.value),...(options.loadSources?{source_ids:state.scopeSource==='__all__'?[]:[state.scopeSource]}:{})});});create.id='live-case-create';create.disabled=state.busy||!eligible||(!!options.loadSources&&!state.scopeSource)||state.watches.some(item=>runIds(item).has(run?.id));
      if(options.loadSources){const sourceLabel=node('label','lc-source-picker','持续跟踪来源'),sourceSelect=node('select');sourceSelect.id='live-case-source';sourceSelect.setAttribute('aria-label','持续跟踪来源');const empty=node('option','','请选择 Windows 接入源');empty.value='';sourceSelect.append(empty);for(const source of state.sources){const option=node('option','',source.name||source.id);option.value=source.id;sourceSelect.append(option);}const all=node('option','','所有 Windows 接入源（明确选择）');all.value='__all__';sourceSelect.append(all);sourceSelect.value=state.scopeSource;sourceSelect.addEventListener('change',()=>{state.scopeSource=sourceSelect.value;render(true);});sourceLabel.append(sourceSelect);createRow.append(sourceLabel);}createRow.append(limitLabel,create);startDetails.append(createRow,node('p','lc-small',eligible?`从启用时起检查新提交的 Windows / Sysmon 批次；延续本案的${run.mode==='api'?'真实 API 模式及每轮预算':'离线规则模式'}。仅所选来源的同主机日志可关联此案，重复记录不再次调用模型。`:'先选择一项已完成且审计通过的 Windows 案件，即可跟踪后续日志。'));
      controls.append(startDetails);content.push(controls);
      if(watch){
        const stats=watch.stats||{},metrics=node('div','lc-metrics');
        for(const [label,value,note] of [['收到批次',stats.received_batches,'启用后的接入批次'],['新增证据',stats.new_records,'已提交增量研判'],['去重记录',stats.duplicate_records,'不重复分析'],['模型请求',stats.model_calls,'自动追加轮次累计']]){const card=node('div','lc-metric');card.append(node('span','',label),node('strong','',count(value)),node('small','',note));metrics.append(card);}content.push(metrics);
        const flowHeading=node('div','lc-flow-heading');flowHeading.append(node('strong','',watch.status==='processing'?'本轮增量协作进度':'最近一轮协作进度'),node('span','',watch.latest_result?.status==='skipped'?'最新批次未产生新证据 · 没有追加模型请求':watch.status==='active'?'持续监听已启用 · 等待后续采集批次':labels[watch.status]||watch.status));content.push(flowHeading);
        const flow=node('ol','lc-flow');flow.setAttribute('aria-label','实时日志进入案件闭环的实际进度');for(const [index,stage] of stages(watch,belongs&&options.isFollowing()?run:null).entries()){const step=node('li',`lc-stage ${stage.status}`);step.dataset.stage=String(index);step.dataset.status=stage.status;step.append(node('span','lc-stage-number',String(index+1).padStart(2,'0')),node('strong','',stage.label),node('small','',stage.detail));flow.append(step);}content.push(flow);
        const followRow=node('div','lc-follow-row'),followLabel=node('label','lc-follow'),followInput=node('input');followInput.type='checkbox';followInput.id='live-case-follow';followInput.checked=state.follow;followInput.addEventListener('change',()=>{state.follow=followInput.checked;render();});followLabel.append(followInput,document.createTextNode('跟随本案新增协作'));followRow.append(followLabel);
        const latestId=watch.active_run_id||watch.latest_run_id;if(latestId){const go=button(belongs&&latestId===run?.id?'当前最新协作 ↗':'查看最新协作 ↗','text-button',()=>openRun(latestId));go.id='live-case-latest';followRow.append(go);}
        followRow.append(node('span','lc-small',!options.isFollowing()?'下方正在历史回放；自动切换已暂停。':!belongs?'下方正在查看其他运行；不会自动切换。':watch.status==='processing'?'下方节点随本轮实际执行记录更新。':'下方保留已完成记录；新一轮启动后自动切换。'));content.push(followRow);
        const journal=node('details','lc-journal');journal.id='live-case-journal';journal.open=journalOpen??false;journal.append(node('summary','',`接入与去重记录 · 自动协作 ${count(stats.auto_runs)} / ${count(watch.max_auto_runs)} 轮`));
        const entries=list(watch.timeline).slice(-8).reverse();if(!entries.length)journal.append(node('p','lc-small','跟踪已登记，等待新的采集批次。不会自动重跑启用前的历史日志。'));
        for(const entry of entries){const row=node('article','lc-journal-row');row.dataset.eventKind=entry.kind||'';row.append(node('time','',timestamp(entry.timestamp)),node('strong','',entry.message||entry.kind||'状态更新'));const meta=node('div','lc-journal-meta');
          for(const [label,key] of [['批次','analysis_id'],['采集源','source_id']])if(entry[key])meta.append(node('code','',`${label} ${entry[key]}`));
          for(const id of list(entry.analysis_ids))meta.append(node('code','',`批次 ${id}`));
          if(entry.source_name)meta.append(node('span','',entry.source_name));
          if(entry.run_id)meta.append(entry.kind==='delta_reserved'?node('code','',`待发布运行 ${entry.run_id}`):button(`本轮 ${entry.run_id} ↗`,'text-button',()=>openRun(entry.run_id)));
          if(entry.previous_run_id||entry.source_run_id)meta.append(button(`前次 ${entry.previous_run_id||entry.source_run_id} ↗`,'text-button',()=>openRun(entry.previous_run_id||entry.source_run_id)));
          for(const [label,key] of [['新增','new_records'],['重复','duplicate_records'],['模型请求','model_calls']])if(typeof entry[key]==='number')meta.append(node('span','',`${label} ${count(entry[key])}`));
          if(meta.childNodes.length)row.append(meta);journal.append(row);
        }content.push(journal);
        if(watch.last_error)content.push(node('p','lc-error',typeof watch.last_error==='string'?watch.last_error:watch.last_error.message||JSON.stringify(watch.last_error)));
        journal.append(node('p','lc-small lc-boundary',`去除重复批次 ${count(stats.duplicate_batches)} · 无关批次 ${count(stats.unrelated_batches)} · 待处理批次 ${list(watch.pending_analysis_ids).length}。自动关联由本地宿主完成；只有新增证据触发增量任务。来源原文与前次运行均可追溯。`));
      }else content.push(node('p','lc-empty',state.ready?'跟踪启用后：日志到达 → 本地关联与去重 → Agent 增量分析 → 交叉复核。刷新本页只读取状态。':'正在连接持续案件服务。'));
      container.replaceChildren(...content);if(focused&&container.querySelector(`#${focused}`)){const restored=document.getElementById(focused);restored?.focus({preventScroll:true});}
    }
    async function refresh(){
      if(state.reading)return;state.reading=true;
      try{const [result,sources]=await Promise.all([options.api('/api/live-cases'),options.loadSources?options.loadSources():Promise.resolve(null)]);if(sources)state.sources=list(sources).filter(source=>source.format==='windows_event');state.watches=list(result.watches);state.notices=list(result.recovery_notices);state.ready=true;state.error=null;
        if(!state.watches.some(watch=>watch.id===state.selected)){state.selected=(state.watches.find(watch=>runIds(watch).has(options.getRun()?.id))||state.watches.find(watch=>['active','processing'].includes(watch.status))||state.watches[0])?.id||null;state.lastAutoRun=chosen()?.latest_run_id||null;}
        const watch=chosen(),next=watch?.active_run_id||watch?.latest_run_id,run=options.getRun();
        if(state.follow&&options.isFollowing()&&state.active&&next&&next!==run?.id&&next!==state.lastAutoRun&&runIds(watch).has(run?.id)){state.lastAutoRun=next;try{await options.onRun(next);}catch(error){state.lastAutoRun=null;throw error;}}
        render();
      }catch(error){state.error=error.message;render();}finally{state.reading=false;clearTimeout(state.timer);if(state.active)state.timer=setTimeout(refresh,state.error?7000:2200);}
    }
    async function mutate(action,payload={}){
      if(state.busy)return;state.busy=true;state.error=null;render();try{const result=await options.api(action==='create'?'/api/live-cases':`/api/live-cases/${encodeURIComponent(state.selected)}/${action}`,'POST',payload);if(result.watch){state.selected=result.watch.id;state.watches=[result.watch,...state.watches.filter(watch=>watch.id!==result.watch.id)];state.lastAutoRun=result.watch.latest_run_id||null;if(action==='create'&&container.querySelector('.lc-create'))container.querySelector('.lc-create').open=false;}await refresh();}catch(error){state.error=error.message;}finally{state.busy=false;render(true);}
    }
    const controller={render,refresh,suspendFollow(){state.follow=false;render(true);},selectWatch(id){if(!id)return;state.selected=id;state.lastAutoRun=null;refresh();},getWatches:()=>state.watches,setActive(active){state.active=active;clearTimeout(state.timer);if(active)refresh();}};render();return controller;
  }
  return {setup,stages,runIds};
});
