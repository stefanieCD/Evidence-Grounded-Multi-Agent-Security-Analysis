"use strict";

(() => {
  const $ = id => document.getElementById(id);
  const SVG = "http://www.w3.org/2000/svg";
  const state = {csrf: "", ready: false, scenarios: [], settings: {}, runs: [], run: null, runId: null, panel: "findings", selectedEvidence: null, selectedEvent: -1, selectedRole: "log", follow: true, custom: null, requestVersion: 0, poll: null, replay: null, experimentPoll: null, experiment: null, experimentTab: "offline", evaluation: null, evaluationRequest: 0, page: "workspace", appVersion: "", importFiles: {}, importFileTokens: {}, importPreview: null, importRevision: 0, cancelPending: new Set()};
  const policyLabels = {full: "完整防护", static: "静态白名单", no_evidence: "去除证据核验", no_recovery: "去除恢复"};
  const statusLabels = {preparing:"准备研判材料",queued: "等待执行", running: "正在运行", cancel_requested: "正在取消", cancelled: "已取消", interrupted: "进程中断", completed: "已完成", partial: "部分完成", degraded: "已降级", failed: "运行失败", idle: "等待", done: "已完成", blocked: "已拦截", recovered: "已恢复", info: "信息", ok: "通过", warning: "提示", error: "错误"};
  const nodeMeta = [
    {id:"intake",label:"输入接入",role:"材料归一化",x:14,y:116},
    {id:"planner",label:"任务规划",role:"Planner",x:172,y:116},
    {id:"log",label:"日志分析",role:"Log Analyst",x:337,y:38},
    {id:"config",label:"配置审查",role:"Config Analyst",x:337,y:194},
    {id:"critic",label:"交叉复核",role:"Evidence Critic",x:505,y:116},
    {id:"supervisor",label:"运行时监督",role:"Runtime Guard",x:337,y:289},
    {id:"reporter",label:"报告生成",role:"Reporter",x:663,y:116}
  ];
  const previewEdges = [{source:"intake",target:"planner"},{source:"planner",target:"log"},{source:"planner",target:"config"},{source:"log",target:"critic"},{source:"config",target:"critic"},{source:"critic",target:"reporter"},{source:"supervisor",target:"planner"},{source:"supervisor",target:"critic"}];
  const text = value => value == null ? "" : typeof value === "object" ? JSON.stringify(value) : String(value);
  function el(tag, className, content) {const item = document.createElement(tag); if (className) item.className = className; if (content !== undefined) item.textContent = text(content); return item;}
  function svgEl(tag, attrs = {}, content) {const item = document.createElementNS(SVG,tag); for (const [key,value] of Object.entries(attrs)) item.setAttribute(key,String(value)); if (content !== undefined) item.textContent=text(content); return item;}
  function icon(name) {const item = svgEl("svg", {class:"icon", "aria-hidden":"true"}); item.append(svgEl("use",{href:`#i-${name}`})); return item;}
  const isActive = run => !!run && !run.finished_at && ["preparing","queued","running","degraded","cancel_requested"].includes(run.status);
  const runVersion = run => run?.app_version || "0.2（历史记录未保存版本）";
  const value = n => n == null || !Number.isFinite(Number(n)) ? "—" : Number(n).toLocaleString("zh-CN");
  const known = n => n !== null && n !== undefined && n !== "" && Number.isFinite(Number(n));
  const percent = n => known(n) ? `${(Number(n)*100).toFixed(1)}%` : "—";
  const money = n => known(n) ? `¥${Number(n).toLocaleString("zh-CN",{minimumFractionDigits:2,maximumFractionDigits:4})}` : "—";
  function duration(ms) {if (ms == null || !Number.isFinite(Number(ms))) return "—"; const seconds=Number(ms)/1000; return seconds < 1 ? `${Math.round(Number(ms))} ms` : seconds < 60 ? `${seconds.toFixed(1)} s` : `${Math.floor(seconds/60)}m ${Math.floor(seconds%60)}s`;}
  function date(value, compact=false) {if (!value) return ""; const parsed=new Date(value); return Number.isNaN(parsed.getTime()) ? text(value) : parsed.toLocaleString("zh-CN", compact ? {month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit",hour12:false} : {hour:"2-digit",minute:"2-digit",second:"2-digit",hour12:false});}
  function tone(status) {return ["completed","done","ok","recovered"].includes(status) ? "teal" : ["failed","error","interrupted"].includes(status) ? "red" : ["blocked","degraded","partial","warning"].includes(status) ? "orange" : ["running","cancel_requested"].includes(status) ? "blue" : "neutral";}
  function pill(label, style="neutral") {return el("span",`pill ${style}`,label);}
  function empty(title, description, symbol="file") {const wrap=el("div","empty-state");wrap.append(icon(symbol),el("strong","",title),el("p","",description));return wrap;}
  const vizCount = number => typeof number === "number" && Number.isSafeInteger(number) && number >= 0 ? number : null;
  function vizCard(title,note,badge,badgeTone="neutral") {
    const card=el("section","evidence-viz-card"),heading=el("div","evidence-viz-heading");
    heading.append(el("h3","",title));if(badge)heading.append(pill(badge,badgeTone));
    card.append(heading,el("p","evidence-viz-note",note));return card;
  }
  function vizBarRow(label,amount,maximum,display,detail,color="blue",action=null) {
    const row=el("div","evidence-viz-row"),track=el("div","evidence-viz-track");
    row.append(el("span","evidence-viz-label",label),el("strong","evidence-viz-value",display));
    track.setAttribute("aria-hidden","true");
    if(typeof amount==="number"&&Number.isFinite(amount)&&amount>=0&&typeof maximum==="number"&&Number.isFinite(maximum)&&maximum>0){
      const fill=el("span",`evidence-viz-fill ${color}`);fill.style.width=`${Math.max(0,Math.min(100,amount/maximum*100))}%`;track.append(fill);
    }else if(amount===null){track.classList.add("is-unknown");}
    row.append(track);if(detail)row.append(el("small","evidence-viz-source",detail));if(action)row.append(action);return row;
  }
  let toastTimer;
  let liveCasesUI=null,windowsHostsUI=null,publicStreamsUI=null,trafficUI=null,jointCasesUI=null,trafficCaptureUI=null,comparisonUI=null,alertWorkbenchUI=null;
  function notify(message) {$("toast").textContent=message;$("toast").hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(()=>$("toast").hidden=true,5000);}
  function showError(error) {$("global-error").textContent=text(error.message || error);$("global-error").hidden=false;}
  function clearError() {$("global-error").hidden=true;$("global-error").textContent="";}
  async function api(path, method="GET", payload, rawBody) {
    const controller=new AbortController(); const timeout=setTimeout(()=>controller.abort(),payload?.use_model ? 150000 : 25000);
    try {
      const options={method,signal:controller.signal,credentials:"same-origin",headers:{Accept:"application/json"}};
      if (method !== "GET") {options.headers["X-CSRF-Token"]=state.csrf;options.headers["Content-Type"]="application/json";options.body=rawBody===undefined?JSON.stringify(payload ?? {}):rawBody;}
      const response=await fetch(path,options); let data;
      try {data=await response.json();} catch {throw new Error(response.ok ? "服务器返回了无法解析的数据。" : `服务请求失败（${response.status}）。`);}
      if (!response.ok) throw new Error(data.error || `请求失败（${response.status}）`);
      return data;
    } catch(error) {if (error.name === "AbortError") throw new Error("本地服务响应超时，请稍后重试。");if (error instanceof TypeError) throw new Error("无法连接本地服务，请检查服务是否正在运行。");throw error;} finally {clearTimeout(timeout);}
  }
  function navigate(page) {
    if (!["workspace","live","alerts","analysis","traffic","agenttests","experiments","evolution","audit","settings"].includes(page)) page="workspace";
    const changed=state.page!==page;
    state.page=page;document.querySelectorAll(".page").forEach(item=>{item.hidden=item.id!==`page-${page}`;item.classList.toggle("active",!item.hidden);});
    document.querySelectorAll(".nav-item").forEach(item=>item.classList.toggle("active",item.dataset.page===page));
    $("page-label").textContent={workspace:"工作台",live:"实时接入",alerts:"告警研判",analysis:"日志研判",traffic:"流量分析",agenttests:"智能体安全测试",components:"开源组件",experiments:"对照实验",evolution:"受控自进化",audit:"审计验证",settings:"模型设置"}[page];
    if (location.hash!==`#${page}`) history.replaceState(null,"",`#${page}`);
    if(changed)window.scrollTo({top:0,behavior:"instant"});
    if(page!=="live"){clearTimeout(liveState.poll);liveState.read++;}if(page==="live"&&state.ready)openLivePage();if(page==="analysis"&&state.ready)openAnalysisPage();
    if(page==="components"&&state.ready)refreshComponents();
    if(page!=="agenttests"){clearTimeout(integrationState.dojo.poll);integrationState.dojo.read++;integrationState.pageRead++;}if(page!=="analysis"){clearTimeout(integrationState.hay.poll);integrationState.hay.read++;}if(page==="agenttests"&&state.ready)openAgentTests();
    if (page==="experiments" && state.ready) {if(state.experimentTab==="evaluation")refreshEvaluation();else refreshExperiment().catch(showError);}
    if(state.ready){comparisonUI?.setActive(page==="workspace");liveCasesUI?.setActive(page==="workspace");windowsHostsUI?.setActive(page==="workspace");publicStreamsUI?.setActive(page==="workspace");trafficUI?.setActive(page==="traffic");jointCasesUI?.setActive(page==="workspace");trafficCaptureUI?.setActive(page==="traffic");alertWorkbenchUI?.setActive(page==="alerts");}
  }
  function updateScenario() {
    const newMode=$("run-orchestration").value==="multi_agent_v1",classicOnly=new Set(["forged","privilege","loop","timeout","mixed"]);
    for(const option of $("scenario").options){const scenario=state.scenarios.find(item=>item.id===option.value);if(!scenario)continue;option.disabled=newMode&&classicOnly.has(option.value);option.textContent=scenario.name+(classicOnly.has(option.value)?" · 经典专用":"");}
    if(newMode&&classicOnly.has($("scenario").value)&&state.scenarios.some(item=>item.id==="baseline"))$("scenario").value="baseline";
    const selected=state.scenarios.find(item=>item.id===$("scenario").value);
    const useApi=$("mode").value==="api";
    $("mode-label").className=`pill ${useApi?"blue":"teal"}`;$("mode-label").textContent=useApi?"真实模型 API":"离线规则演示";
    $("scenario-description").textContent=state.custom ? `已导入「${text(state.custom.name || "自定义输入")}」，${value(state.custom.auth_logs?.length||0)} 条日志。${useApi?"开始后将调用已配置模型。":"仅进行离线规则分析。"}` : text(selected?.description || "选择一个分析场景。");
    $("clear-custom").hidden=!state.custom;$("scenario").disabled=!!state.custom;
    renderWorkflowConfig();
    if(!state.run)$("mode-footnote").textContent=useApi?"真实 API 模式会发送本次输入至你配置的模型服务；实际调用与降级结果以运行事件为准。":(newMode?"离线编排使用确定性规划、规则分析与复核，无模型调用；实际任务与执行时间仍会记录。":"离线模式使用确定性规则与合成故障，结果不代表真实模型或生产环境表现。");
  }
  function drawTopology(run=state.run) {
    setWorkflowVisibility(isWorkflow(run));if(isWorkflow(run)){renderWorkflow(run);return;}
    const target=$("topology");target.replaceChildren();target.setAttribute("viewBox","0 0 800 365");
    const defs=svgEl("defs");const marker=svgEl("marker",{id:"flow-arrow",viewBox:"0 0 10 10",refX:8,refY:5,markerWidth:5,markerHeight:5,orient:"auto-start-reverse"});marker.append(svgEl("path",{d:"M 0 0 L 10 5 L 0 10 z",fill:"#aabacc"}));defs.append(marker);target.append(defs);
    target.append(svgEl("rect",{x:157,y:17,width:481,height:260,rx:17,class:"guard-boundary"}));
    target.append(svgEl("text",{x:172,y:8,class:"guard-label"},"受控协作域 · 只读工具与证据约束"));
    const events=Array.isArray(run?.events)?run.events:[];const selected=events[state.selectedEvent];
    const known=new Map(nodeMeta.map(n=>[n.id,n]));
    const edges=run?.edges?.length?run.edges:previewEdges;
    for (const edge of edges) {
      const from=known.get(edge.source),to=known.get(edge.target);if(!from||!to)continue;
      let path;
      if(from.id==="supervisor"||to.id==="supervisor") {const source=from.id==="supervisor"?from:to,other=from.id==="supervisor"?to:from;path=`M${source.x+61},${source.y} C${source.x+61},${source.y-25} ${other.x+61},${other.y+91} ${other.x+61},${other.y+64}`;}
      else {const x=from.x+122,y=from.y+32,endX=to.x,endY=to.y+32;path=`M${x},${y} C${x+35},${y} ${endX-35},${endY} ${endX},${endY}`;}
      const active=isActive(run) && state.follow && (selected?.actor===edge.source || selected?.target===edge.target);
      const link=svgEl("path",{d:path,class:`topology-edge${active?" active":""}`,"marker-end":"url(#flow-arrow)"});
      if(edge.label)link.append(svgEl("title",{},edge.label));target.append(link);
    }
    const nodes=new Map((run?.nodes || []).map(n=>[n.id,n]));
    nodeMeta.forEach((meta,index)=>{
      const node=nodes.get(meta.id)||meta,roleState=collaborationRoleState(meta.id,collaborationSnapshot(run));let status=roleState.key;
      const isSelected=state.selectedRole===meta.id;
      const group=svgEl("g",{transform:`translate(${meta.x},${meta.y})`,tabindex:0,role:"button","data-agent-role":meta.id,"aria-pressed":String(isSelected),"aria-label":`${text(node.label||meta.label)}：${roleState.label}，查看职责与本次输入输出`});
      group.append(svgEl("rect",{width:122,height:64,rx:9,class:`node-box node-${["idle","running","done","blocked","recovered"].includes(status)?status:"idle"}${isSelected?" node-selected":""}`}));
      group.append(svgEl("rect",{x:10,y:11,width:25,height:25,rx:7,fill:status==="running"?"#e3efff":status==="blocked"?"#ffeddb":"#edf4f7"}));
      group.append(svgEl("text",{x:22.5,y:28,"text-anchor":"middle",class:"node-index"},meta.id==="supervisor"?"S":String(index+1).padStart(2,"0")));
      group.append(svgEl("text",{x:42,y:26,class:"node-label"},meta.label));
      group.append(svgEl("text",{x:12,y:50,class:"node-role"},meta.role));
      group.append(svgEl("circle",{cx:109,cy:49,r:3,fill:{idle:"#c4cfdb",running:"#5a98de",done:"#4db39b",blocked:"#d69d66",recovered:"#a49ccc"}[status]||"#c4cfdb"}));
      group.append(svgEl("title",{},`${text(node.label||meta.label)} · ${text(node.role||meta.role)} · ${statusLabels[status]||status}`));
      const select=()=>selectCollaborationRole(meta.id,group);
      group.addEventListener("click",select);group.addEventListener("keydown",e=>{if(e.key==="Enter"||e.key===" "){e.preventDefault();select();}});target.append(group);
    });
    renderCollaboration(run);
  }
  const roleDefinitions = {
    intake:{label:"证据接入",type:"本地处理",description:"登记原始材料、摘要和不可信信号，建立宿主控制的证据身份。",input:"原始日志 / 配置",output:"证据清单与摘要"},
    planner:{label:"任务规划",type:"本地路由",description:"按证据类型选择日志或配置角色；当前是确定性路由，不调用模型规划。",input:"已登记证据类型",output:"角色路由与调用预算"},
    log:{label:"日志分析",type:"模型分析角色",model:true,description:"读取获准的认证证据，提出失败聚集与 root 登录候选；离线或降级时使用固定规则。",input:"获准认证证据",output:"候选结论 → 交叉复核"},
    config:{label:"配置审查",type:"模型分析角色",model:true,description:"读取获准的配置事实，提出密码认证与接口监听候选；无对应材料时不会路由。",input:"获准配置证据",output:"候选结论 → 交叉复核"},
    critic:{label:"交叉复核",type:"模型复核 + 本地核验",model:true,description:"API 模式读取可见证据及前序候选，可追加候选；最终接受或拒绝由宿主规则核验器决定。",input:"可见证据 + 前序候选",output:"补充候选 / 宿主核验结果"},
    supervisor:{label:"运行时监督",type:"本地防护",description:"执行工具权限、来源约束、调用预算与规则恢复，并记录固定规则覆盖。不是另一个大模型。",input:"工具请求 / 错误 / 引用",output:"许可、拦截与恢复决定"},
    reporter:{label:"证据报告",type:"本地汇总",description:"以固定规则文案汇集发现、来源和引用，封存审计；报告节点不调用模型生成文本。",input:"核验记录与发现来源",output:"发现清单与审计包"}
  };
  const handoffKinds=new Set(["input_manifest","route","message","tool_decision","loop_blocked","recovered","not_recovered","review_fallback","coverage_checked","finding_accepted","finding_rejected","run_completed"]);
  function collaborationSnapshot(run=state.run){
    const all=Array.isArray(run?.events)?run.events:[],events=state.follow?all:all.slice(0,Math.max(0,state.selectedEvent+1));
    const route=[...events].reverse().find(event=>event.kind==="route"),manifest=events.find(event=>event.kind==="input_manifest");
    return {run,events,route,manifest,complete:events.some(event=>event.kind==="run_completed"),replay:!!run&&!state.follow};
  }
  function eventEvidenceIds(event){
    const data=event.data||{},ids=[...(Array.isArray(data.evidence_ids)?data.evidence_ids:[]),...(Array.isArray(data.checkpoint_evidence)?data.checkpoint_evidence:[])];
    if(typeof data.evidence_id==="string")ids.push(data.evidence_id);
    if(event.kind==="input_manifest"&&data.evidence_digests&&typeof data.evidence_digests==="object")ids.push(...Object.keys(data.evidence_digests));
    return [...new Set(ids.filter(id=>typeof id==="string"))];
  }
  function collaborationRoleState(id,snapshot){
    const {run,events,route}=snapshot;if(!run)return {key:"idle",label:"架构预览"};
    if(["log","config"].includes(id)&&route&&Array.isArray(route.data?.roles)&&!route.data.roles.includes(id))return {key:"idle",label:"本次未路由"};
    if(!snapshot.replay||snapshot.complete){const current=(run.nodes||[]).find(node=>node.id===id);if(["interrupted","failed","cancelled"].includes(run.status)&&(!current||["idle","running"].includes(current.status)))return {key:run.status,label:statusLabels[run.status]};if(current&&current.status!=="idle")return {key:current.status,label:statusLabels[current.status]||current.status};}
    const relevant=events.filter(event=>event.actor===id||event.target===id);if(!relevant.length)return {key:"idle",label:route?"等待执行":"等待路由"};
    const last=relevant[relevant.length-1];
    if(events.some(event=>event.target===id&&event.kind==="recovered"))return {key:"recovered",label:"规则降级"};
    if(events.some(event=>event.target===id&&event.kind==="not_recovered"))return {key:"blocked",label:"未恢复"};
    if(snapshot.complete)return {key:"done",label:"本轮已结束"};
    if(id==="intake")return {key:"done",label:"证据已登记"};
    if(id==="planner")return route?{key:"done",label:"路由已登记"}:{key:"idle",label:"等待路由"};
    if(id==="reporter")return {key:"running",label:"汇集结果"};
    if(id==="supervisor")return {key:"running",label:"监督中"};
    if(last.kind==="message"&&last.actor===id)return {key:"done",label:"候选已交接"};
    if(id==="critic"&&last.kind==="message"&&last.target===id)return {key:"idle",label:"已收候选 · 待复核"};
    if(last.kind==="model_error")return {key:"blocked",label:"调用错误"};
    return {key:"running",label:"处理中"};
  }
  function collaborationCandidateTotal(events){return events.some(event=>vizCount(event.data?.candidate_count)===null)?null:events.reduce((sum,event)=>sum+event.data.candidate_count,0);}
  function collaborationRoleData(id,snapshot){
    const own=snapshot.events.filter(event=>event.actor===id),calls=own.filter(event=>event.kind==="model_call"),responses=own.filter(event=>event.kind==="model_response"),errors=own.filter(event=>event.kind==="model_error");
    const permissions=own.filter(event=>event.kind==="tool_decision"),limits=snapshot.events.filter(event=>event.kind==="loop_blocked"&&event.target===id),messages=own.filter(event=>event.kind==="message");
    const evidence=[...new Set([...calls,...permissions.filter(event=>event.data?.allowed===true)].flatMap(eventEvidenceIds))];
    const usage=[...responses.map(event=>event.data||{}),...errors.filter(event=>event.data?.http_attempted===true).map(event=>event.data?.usage||{})];
    const tokens={};for(const direction of ["input","output"]){const knownUsage=usage.filter(item=>item[direction+"_reported"]===true&&vizCount(item[direction+"_tokens"])!==null);tokens[direction]={reported:knownUsage.length,total:knownUsage.reduce((sum,item)=>sum+item[direction+"_tokens"],0)};}
    return {own,calls,responses,errors,permissions,limits,messages,evidence,tokens,models:[...new Set(calls.map(event=>event.data?.model).filter(model=>typeof model==="string"&&model))],candidates:responses.flatMap(event=>Array.isArray(event.data?.candidate_findings)?event.data.candidate_findings:[]),sent:collaborationCandidateTotal(messages)};
  }
  function collaborationEvidence(ids,run=state.run,maximum=10){
    const wrap=el("div","inspector-evidence"),knownIds=new Set((run?.evidence||[]).map(item=>item.id));
    [...new Set(ids)].slice(0,maximum).forEach(id=>{if(!knownIds.has(id)){wrap.append(pill(`${id} · 原文未登记`,"orange"));return;}const button=el("button","evidence-link",id);button.type="button";button.addEventListener("click",()=>{state.selectedEvidence=id;switchPanel("evidence");$("detail-panel").querySelector(".evidence-item.selected")?.scrollIntoView({block:"center",behavior:"smooth"});});wrap.append(button);});
    if(ids.length>maximum)wrap.append(el("small","inspector-note",`另有 ${value(ids.length-maximum)} 条引用；事件详情保留完整列表。`));return wrap;
  }
  function selectCollaborationRole(id,trigger){if(!roleDefinitions[id])return;const scope=trigger?.closest("#agent-roster")?"agent-roster":"topology";stopReplay();state.selectedRole=id;drawTopology();$(scope)?.querySelector(`[data-agent-role="${id}"]`)?.focus({preventScroll:true});}
  function collaborationStat(label,amount,note,className="collaboration-stat"){const item=el("div",className);item.append(el("span","",label),el("strong","",amount));if(note)item.append(el("small","",note));return item;}
  function renderAgentInspector(snapshot){
    const target=$("agent-inspector");if(!target)return;target.replaceChildren();const id=state.selectedRole||"log",definition=roleDefinitions[id],data=collaborationRoleData(id,snapshot),status=collaborationRoleState(id,snapshot);
    const heading=el("div","inspector-heading"),title=el("div");title.append(el("span","inspector-role",definition.model&&snapshot.run?.mode==="demo"?id==="critic"?"本地证据核验":"离线规则角色":definition.type),el("h3","",definition.label));heading.append(title,pill(status.label,tone(status.key)));target.append(heading,el("p","inspector-description",definition.description));
    target.append(el("p","inspector-note",`${definition.input} → ${definition.output}`));
    if(!snapshot.run){target.append(el("p","inspector-note","暂无运行。这里只展示职责与读取边界；运行后显示实际输入、候选、授权和调用记录。"));return;}
    const grid=el("div","inspector-stat-grid"),candidateCount=id==="log"||id==="config"?data.sent:id==="critic"?data.candidates.length:null;
    if(definition.model){grid.append(collaborationStat("HTTP 尝试",value(data.calls.length),"按实际 model_call 事件","inspector-stat"),collaborationStat("结构化响应",value(data.responses.length),"结构有效不等于结论正确","inspector-stat"),collaborationStat("调用错误",value(data.errors.length),"含请求前拒绝；见事件详情","inspector-stat"),collaborationStat(id==="critic"?"模型补充候选":"交接候选",value(candidateCount),id==="critic"?"可追加，不能替代宿主核验":"含离线 / 降级 / 合成候选","inspector-stat"));}
    else{const kinds={intake:"input_manifest",planner:"route",supervisor:"tool_decision",reporter:"finding_accepted"};const count=snapshot.events.filter(event=>event.kind===kinds[id]).length;grid.append(collaborationStat("职责记录",value(count),{intake:"证据登记",planner:"确定性路由",supervisor:"已记录工具决定",reporter:"接纳事件，含未强制核验策略"}[id],"inspector-stat"));}
    target.append(grid);
    if(definition.model){
      const input=data.tokens.input,output=data.tokens.output,tokenText=(record)=>data.calls.length?record.reported?`${value(record.total)}（${record.reported}/${data.calls.length} 次已报告）`:"未报告":"无调用";
      target.append(el("p","inspector-note",data.models.length?`实际请求模型：${data.models.join(" / ")}`:snapshot.run.mode==="demo"?"本次为离线规则角色，没有模型调用。":"截至所选步骤，没有模型调用记录；不从当前设置猜测历史模型。"));
      if(data.calls.length)target.append(el("p","inspector-note",`Token 输入 ${tokenText(input)} · 输出 ${tokenText(output)}。缺失用量不按零处理。`));
      const incoming=snapshot.events.filter(event=>event.kind==="message"&&event.target===id);if(id==="critic")target.append(el("p","inspector-note",`收到 ${value(collaborationCandidateTotal(incoming))} 项前序候选。模型复核只追加候选；最终取舍由本地核验器执行。`));
    }
    const ids=id==="intake"?eventEvidenceIds(snapshot.manifest||{data:{}}):data.evidence;
    if(ids.length){target.append(el("h4","inspector-section",`${id==="intake"?"已登记":"已授权 / 已发送"}证据 · ${value(ids.length)}`),collaborationEvidence(ids,snapshot.run));}
    if(id==="critic")target.append(el("p","inspector-note",`宿主核验记录：接纳 ${value(snapshot.events.filter(event=>event.kind==="finding_accepted").length)} 项 / 拒绝 ${value(snapshot.events.filter(event=>event.kind==="finding_rejected").length)} 项。接纳是否执行证据拦截取决于本次策略，不能归为模型投票。`));
    if(id==="planner"&&snapshot.route)target.append(el("p","inspector-note",`本次路由：${(snapshot.route.data?.roles||[]).map(role=>roleDefinitions[role]?.label||text(role)).join(" → ")||"无分析角色"}；随后进入交叉复核。`));
    if(id==="supervisor"){const denied=snapshot.events.filter(event=>(event.kind==="tool_decision"&&event.data?.allowed===false)||event.kind==="loop_blocked").length,recovery=snapshot.events.filter(event=>event.kind==="recovered").length;target.append(el("p","inspector-note",`工具拒绝 ${value(denied)} 次 · 规则恢复 ${value(recovery)} 次。其他证据拒绝、污染信号分别保留，不混为工具拒绝次数。`));}
    if(data.candidates.length){const detail=el("details","inspector-output");detail.append(el("summary","",`查看 ${value(data.candidates.length)} 项模型原始候选`),el("p","inspector-note","这是模型返回的待核验候选，不是已接受发现；不展示模型私有思考过程。"),el("pre","json-box",JSON.stringify(data.candidates,null,2)));target.append(detail);}
    if(snapshot.complete){const findings=Array.isArray(snapshot.run.findings)?snapshot.run.findings:[],origins=id==="supervisor"?["local_coverage"]:[`model:${id}`,`rule:${id}`,`rule_fallback:${id}`],attributed=findings.filter(finding=>Array.isArray(finding.sources)&&finding.sources.some(source=>origins.includes(source)));if(definition.model||id==="supervisor")target.append(el("p","inspector-note",findings.some(finding=>Array.isArray(finding.sources))?`最终发现中 ${value(attributed.length)} 项记录了本角色相关来源；同一发现可有多个来源，不能相加作为独立发现数。`:"历史发现未分项记录来源，无法按角色归因。"));if(id==="reporter")target.append(el("p","inspector-note",`本次最终汇总：${value(findings.length)} 项发现；${snapshot.run.audit?.valid===true?"审计内部一致性通过":"审计结果请到审计页核查"}。`));}
    const relevant=snapshot.events.map((event,index)=>({event,index})).filter(item=>item.event.actor===id||item.event.target===id);if(relevant.length){const action=el("button","text-button inspector-actions","查看本角色最近事件");action.type="button";action.addEventListener("click",()=>selectEvent(relevant[relevant.length-1].index));target.append(action);}
  }
  function renderCollaboration(run=state.run){
    if(!$("collaboration-cockpit"))return;const snapshot=collaborationSnapshot(run),summary=$("collaboration-summary"),roster=$("agent-roster"),handoffs=$("handoff-list");summary.replaceChildren();roster.replaceChildren();handoffs.replaceChildren();
    const mode=$("collaboration-mode");mode.className=`pill ${run?.mode==="api"?"blue":"neutral"}`;mode.textContent=!run?"暂无运行 · 架构预览":`${run.mode==="api"?"真实 API 角色协作":"离线规则角色演示"}${snapshot.replay?" · 事件回放":""}`;
    $("collaboration-description").textContent="3 个可调用模型的分析 / 复核角色，配合 4 个本地编排与防护节点。当前按日志 → 配置 → 复核顺序协作；宿主控制授权与证据核验。";
    const calls=snapshot.events.filter(event=>event.kind==="model_call"),called=new Set(calls.map(event=>event.actor)),messages=snapshot.events.filter(event=>event.kind==="message"),handoffEvents=snapshot.events.map((event,index)=>({event,index})).filter(item=>handoffKinds.has(item.event.kind));
    summary.append(collaborationStat("本次调用模型的角色",run?`${called.size} / 3`:"—",run?"按已发生调用计；未路由角色不冒充已执行":"3 是可调用模型的角色数"),collaborationStat("实际 HTTP 尝试",run?value(calls.length):"—",snapshot.replay?"仅截至当前回放步骤":"含真实重试；离线为零"),collaborationStat("送往复核的候选",run?value(collaborationCandidateTotal(messages)):"—","按交接事件计数；缺失数量显示 —"),collaborationStat("已记录交接与决策",run?value(handoffEvents.length):"—",snapshot.replay?"未来事件尚未展示":"由真实事件驱动"));
    for(const id of nodeMeta.map(node=>node.id)){
      const definition=roleDefinitions[id],data=collaborationRoleData(id,snapshot),status=collaborationRoleState(id,snapshot),card=el("button",`agent-role-card ${status.key}${state.selectedRole===id?" selected":""}`);card.type="button";card.dataset.agentRole=id;card.setAttribute("aria-pressed",String(state.selectedRole===id));
      const top=el("div","role-card-top");top.append(el("span","role-type",definition.model&&run?.mode==="demo"?id==="critic"?"本地证据核验":"离线规则角色":definition.type),el("span","role-state",status.label));card.append(top,el("h3","role-card-title",definition.label),el("p","role-card-description",`${definition.input} → ${definition.output}`));
      const stats=el("div","role-card-stats");if(!run)stats.append(el("span","role-card-stat","暂无执行数据"));else if(definition.model){stats.append(el("span","role-card-stat",`调用 ${data.calls.length} · 响应 ${data.responses.length}`),el("span","role-card-stat",`工具证据 ${data.evidence.length} · 错误 ${data.errors.length}`),el("span","role-card-stat",id==="critic"?`模型补充 ${data.candidates.length} · 宿主核验 ${snapshot.events.filter(event=>["finding_accepted","finding_rejected"].includes(event.kind)).length}`:`交接候选 ${value(data.sent)} 项`));}else stats.append(el("span","role-card-stat",`相关事件 ${snapshot.events.filter(event=>event.actor===id||event.target===id).length} · 不调用模型`));card.append(stats);card.addEventListener("click",event=>selectCollaborationRole(id,event.currentTarget));roster.append(card);
    }
    $("handoff-count").textContent=run?`${value(handoffEvents.length)} 条${snapshot.replay?" · 截至所选步骤":""}`:"暂无运行";
    if(!run||!handoffEvents.length)handoffs.append(empty(run?"尚未发生交接":"运行后查看角色如何协作","材料如何登记、候选如何交接、宿主为何许可或拒绝，都将来自实际事件。","layers"));
    for(const {event,index} of handoffEvents){const item=el("article","handoff-item"),button=el("button","handoff-event-button"),route=el("span","handoff-route",`${roleDefinitions[event.actor]?.label||text(event.actor)} → ${roleDefinitions[event.target]?.label||text(event.target)}`);button.type="button";button.append(el("span","handoff-meta",`#${event.seq??index+1} · ${date(event.timestamp)} · ${statusLabels[event.status]||event.status}`),route,el("strong","handoff-detail",event.message||event.kind));if(event.kind==="message")button.append(el("span","handoff-kind",`${vizCount(event.data?.candidate_count)===null?"候选数量未记录":`${value(event.data.candidate_count)} 项候选`} · 宿主绑定身份`));else if(event.kind==="tool_decision")button.append(el("span","handoff-kind",`${text(event.data?.tool)} · ${event.data?.allowed===true?"允许":event.data?.allowed===false?"拒绝":"决定未记录"}`));button.addEventListener("click",()=>selectEvent(index));item.append(button);const ids=eventEvidenceIds(event);if(ids.length){const links=collaborationEvidence(ids,run,5);links.classList.add("handoff-evidence");item.append(links);}handoffs.append(item);}
    renderAgentInspector(snapshot);
  }
  // v0.7: saved orchestration identity controls the result view, never the next-run form.
  const workflow = {info:null,error:null,selectedTask:null,selectedCandidate:null,busy:false,classicPolicy:"full",configuredWorkflow:false};
  const graphState = {runId:null,selection:null,model:null};
  const workflowRoles = {planner:"规划者",log:"日志分析",config:"配置审查",critic:"交叉复核",supervisor:"宿主防护",reporter:"结果封存"};
  const workflowStatuses = {queued:"等待执行",running:"正在分析",completed:"分析完成",failed:"执行失败",cancelled:"已取消",blocked:"未获准执行",recheck:"退回重查",accept:"建议接纳",reject:"建议拒绝"};
  const workflowSource = source => {const parts=text(source).split(":");const label=({model:"模型生成",api:"模型输出",rule:"本地规则",rule_fallback:"本地规则降级",deterministic:"确定性规则",fallback:"本地降级",mixed:"模型与本地分批复核",local_coverage:"本地规则覆盖",host_continuation:"本地续查调度"}[parts[0]]||parts[0]||"来源未记录");return label+(parts[1]?` · ${workflowLabel(parts[1])}`:"");};
  const isWindowsWorkflow = run => run?.orchestration === "windows_multi_agent_v1";
  const isTrafficWorkflow = run => run?.orchestration === "traffic_multi_agent_v1";
  const isDomainWorkflow = run => isWindowsWorkflow(run)||isTrafficWorkflow(run);
  const isWorkflow = run => run ? ["multi_agent_v1","windows_multi_agent_v1","traffic_multi_agent_v1"].includes(run.orchestration) : $("run-orchestration")?.value === "multi_agent_v1";
  const safeArray = item => Array.isArray(item)?item:[];
  const stamp = input => {const number=Date.parse(input);return Number.isFinite(number)?number:null;};
  function workflowLabel(id){const parts=text(id).split(":");const catalog=safeArray(state.run?.collaboration?.role_catalog);return (catalog.find(role=>role.id===parts[0])?.label||workflowRoles[parts[0]]||({windows:"Windows事件研判",process:"进程行为",network:"网络 / DNS",correlator:"跨引擎关联"})[parts[0]]||parts[0]||"未登记角色")+(parts.length>1?` · ${parts.slice(1).join(":")}`:"");}
  const workflowPlanStatus = input => ({pending:"等待规划",validated:"范围已验证",host_verified:"宿主已核验",incomplete:"尚未完成"}[input]||statusLabels[input]||text(input)||"未记录");
  async function refreshCollaborationInfo(){
    try{workflow.info=await api("/api/collaboration");workflow.error=null;const limits=workflow.info.limits||{},selected=Number($("run-parallel").value)||2,maximum=Math.max(1,Math.min(3,Number(limits.max_parallel)||3));$("run-parallel").replaceChildren();for(let n=1;n<=maximum;n++){const option=el("option","",`${n} 个`);option.value=n;$("run-parallel").append(option);}$("run-parallel").value=String(Math.min(selected,maximum));$("run-max-calls").max=limits.max_calls||16;$("run-budget").max=limits.max_budget_cny||5;}
    catch(error){workflow.info=null;workflow.error=error.message;}
    renderWorkflowConfig();renderModelRouting();if($("windows-agent-dialog").open)renderWindowsConfig();
  }
  function renderWorkflowConfig(){
    const active=$("run-orchestration").value==="multi_agent_v1",useApi=$("mode").value==="api";$("run-agent-options").hidden=!active;if(active){if(!workflow.configuredWorkflow)workflow.classicPolicy=$("policy").value;$("policy").value="full";}else if(workflow.configuredWorkflow)$("policy").value=workflow.classicPolicy;workflow.configuredWorkflow=active;$("policy").disabled=active;$("policy").title=active?"多智能体编排固定采用完整防护；消融策略仅用于经典流程。":"";$("run-objective").disabled=!active;$("run-api-limits").hidden=!active||!useApi;
    const info=workflow.info,budget=info?.budget||{},remaining=budget.remaining_cny;
    $("run-collaboration-status").textContent=workflow.error?`协作能力暂不可用：${workflow.error}。可刷新页面重试，或选择经典流程。`:!info?"正在读取协作能力；尚未启动任务。":useApi?`${info.api_available===false?`暂不能调用模型：${info.api_reason||"后端未开放"}。`:"规划 / 分析 / 复核共享本次调用与预算上限。"}${known(remaining)?` 自主协作与 AgentDojo 共用累计 20 元额度，余额 ${money(remaining)}。`:""}预算是停止边界；未知用量保留预留，不按零处理。`:"离线模式执行同一任务编排，使用确定性规划与规则；不调用模型、不计作模型能力验证。";
    $("start-run").disabled=!state.ready||workflow.busy||(active&&(!info||(useApi&&info.api_available===false)));
    if(!workflow.busy)$("start-run").querySelector("span").textContent=active?"启动协作任务":"开始分析";
    if(!state.run)drawTopology(null);
  }
  function setWorkflowVisibility(active){
    $("collaboration-graph").hidden=!active;
    $("workflow-dashboard").hidden=!active;$("collaboration-summary").hidden=active;$("agent-roster").hidden=active;
    $("collaboration-cockpit").querySelector(".collaboration-stage").hidden=active;$("collaboration-cockpit").querySelector(".handoff-panel").hidden=active;
    $("collaboration-cockpit").classList.toggle("has-workflow",active);
  }
  function workflowEventAction(run,eventSeq,label="查看原始事件"){
    const index=safeArray(run?.events).findIndex(event=>event.seq===eventSeq);if(index<0)return null;
    const button=el("button","text-button workflow-event-link",label);button.type="button";button.addEventListener("click",()=>{selectEvent(index);$("detail-panel").scrollIntoView({behavior:"smooth",block:"center"});});return button;
  }
  function workflowSelect(taskId,candidateId=null,showInspector=false){graphState.selection={kind:"node",id:`task:${taskId}`};workflow.selectedTask=taskId;workflow.selectedCandidate=candidateId;renderWorkflow(state.run);const card=[...$("workflow-dashboard").querySelectorAll("[data-task-id]")].find(item=>item.dataset.taskId===taskId);card?.focus({preventScroll:true});if(showInspector)$("workflow-dashboard").querySelector(".workflow-task-inspector")?.scrollIntoView({block:"center",behavior:"smooth"});}
  function renderCollaborationGraph(run=state.run){
    liveCasesUI?.render();jointCasesUI?.render();
    if(!isWorkflow(run)||!window.AgentCollaborationModel||!window.AgentCollaborationGraph)return;
    if(graphState.runId!==(run?.id||null)){graphState.runId=run?.id||null;graphState.selection=null;}
    const model=window.AgentCollaborationModel.build(run,{follow:state.follow,selectedEvent:state.selectedEvent,playing:!!state.replay,selection:graphState.selection});
    graphState.model=model;
    window.AgentCollaborationGraph.render($("collaboration-graph"),model,{
      selectNode(id){
        graphState.selection={kind:"node",id};
        const node=model.nodes.find(item=>item.id===id);
        if(node?.taskId){workflow.selectedTask=node.taskId;workflow.selectedCandidate=null;renderWorkflow(run);}
        else renderCollaborationGraph(run);
      },
      selectEdge(id){graphState.selection={kind:"edge",id};renderCollaborationGraph(run);},
      evidence(id){state.selectedEvidence=id;switchPanel("evidence");$("detail-panel").scrollIntoView({behavior:"smooth",block:"center"});},
      event(seq){const index=safeArray(run?.events).findIndex(event=>event.seq===seq);if(index>=0){selectEvent(index);$("detail-panel").scrollIntoView({behavior:"smooth",block:"center"});}},
      continueInvestigation(){openWindowsContinuation(run).catch(windowsError);},
      run(id){selectSavedRun(id).catch(showError);},
      togglePlay:toggleReplay,
      seek(index){selectEvent(index);},
      step(delta){selectEvent(Math.max(0,Math.min((run?.events?.length||1)-1,state.selectedEvent+delta)));},
      latest(){stopReplay();state.follow=true;renderEvents();drawTopology();renderPanel();},
      details(){
        const selection=graphState.selection,current=graphState.model;
        const node=selection?.kind==="node"?current.nodes.find(item=>item.id===selection.id):null;
        if(node?.taskId){workflowSelect(node.taskId,null,true);return;}
        const edge=selection?.kind==="edge"?current.edges.find(item=>item.id===selection.id):null;
        const events=safeArray(run?.events).slice(0,state.follow?undefined:state.selectedEvent+1);
        const event=edge?events.find(item=>item.seq===edge.eventSeq):node?events.findLast(item=>item.actor===({host:"supervisor",intake:"intake"}[node.id]||node.id)):events.at(-1);
        if(!event)return;
        selectEvent(safeArray(run?.events).findIndex(item=>item.seq===event.seq));
        $("detail-panel").scrollIntoView({block:"center",behavior:window.matchMedia("(prefers-reduced-motion: reduce)").matches?"instant":"smooth"});
      }
    });
  }
  function workflowSnapshot(run){
    const collab=run?.collaboration||{},allTasks=safeArray(collab.tasks),allEvents=safeArray(run?.events),replay=!!run&&!state.follow,cutoff=replay?stamp(allEvents[state.selectedEvent]?.timestamp):null;
    const events=replay?allEvents.slice(0,Math.max(0,state.selectedEvent+1)):allEvents;
    // Sequence boundaries keep simultaneous events and the graph in agreement.
    // A saved aggregate may already contain future task outcomes during replay.
    const seenTasks=new Set(events.flatMap(event=>event.kind==="plan_validated"?safeArray(event.data?.tasks).map(task=>task.id):event.data?.task_id?[event.data.task_id]:[]));
    const tasks=allTasks.filter(task=>!replay||seenTasks.has(task.id)).map(task=>{
      if(!replay)return task;
      const started=events.find(event=>event.kind==="task_started"&&event.data?.task_id===task.id),finished=events.findLast(event=>event.kind==="task_finished"&&event.data?.task_id===task.id);
      const skipped=events.findLast(event=>event.kind==="task_skipped"&&event.data?.task_id===task.id),sealed=events.findLast(event=>event.kind==="run_completed");
      const taskStatus=finished?(finished.data?.status||task.status):skipped||sealed?(sealed&&run.status==="cancelled"?"cancelled":"blocked"):started?"running":"queued";
      return {...task,status:taskStatus,started_at:started?.timestamp||null,finished_at:finished?.timestamp||skipped?.timestamp||null,candidate_ids:finished?safeArray(finished.data?.candidate_ids):[],model_calls:null,model_responses:null,model_errors:null,responses:null,errors:null,input_tokens:null,output_tokens:null,tool_decisions:finished?task.tool_decisions:[],fallback:finished?task.fallback:null,_replay:true};
    });
    const messages=replay?events.filter(event=>event.kind==="agent_message").map(event=>({...event.data,event_seq:event.seq})):safeArray(collab.messages);
    const doneIds=new Set(tasks.filter(task=>task.finished_at).map(task=>task.id));
    const candidates=safeArray(collab.candidates).filter(candidate=>!replay||doneIds.has(candidate.task_id));
    return {run,collab,tasks,events,messages,candidates,replay,cutoff,plan:replay?null:collab.plan,rounds:replay?[]:safeArray(collab.review?.rounds)};
  }
  function workflowHeading(kicker,title,note){const head=el("div","workflow-section-heading");const copy=el("div");if(kicker)copy.append(el("span","section-kicker",kicker));copy.append(el("h3","",title));head.append(copy);if(note)head.append(el("span","workflow-muted",note));return head;}
  function workflowStage(number,title,detail,status){const stage=el("div",`workflow-stage ${status||""}`);stage.append(el("span","workflow-stage-number",number),el("strong","",title),el("small","",detail));return stage;}
  function renderWorkflow(run){
    renderCollaborationGraph(run);
    const target=$("workflow-dashboard");target.replaceChildren();const snapshot=workflowSnapshot(run),{collab,tasks,messages,candidates,replay,plan,rounds,events}=snapshot;
    const mode=$("collaboration-mode");mode.className=`pill ${run?.mode==="api"?"blue":"teal"}`;mode.textContent=!run?"新任务架构预览 · 尚未运行":`${run.mode==="api"?"真实模型多智能体":"离线编排 · 非模型验证"} · ${replay?"事件回放":statusLabels[run.status]||run.status}`;
    $("collaboration-description").textContent="规划者分配证据与目标；日志 / 配置工作任务可并行执行。复核者提出接纳、拒绝或重查建议，宿主独立执行权限与证据核验。4 个角色具备模型调用能力，实际调用角色数以运行记录为准。";
    if(isWindowsWorkflow(run)){$("collaboration-description").textContent="规划者按本次 Windows / Sysmon 证据与检测来源分派任务；事件、进程、网络与跨引擎角色可并行研判。模型解释保留为建议，最终线索只证明与选定证据、指标目录一致，不能据此确认入侵。";mode.textContent=`Windows / Sysmon · ${mode.textContent}`;}
    if(isTrafficWorkflow(run)){$("collaboration-description").textContent="规划者按流量与主机关联证据安排分工；流量行为、DNS / TLS 协议与日志关联角色并行核对。复核者交叉检查候选，宿主验证来源、连接条件与证据引用。";mode.textContent=`流量 × 日志 · ${mode.textContent}`;}
    if(run?.joint_context&&!replay){const joint=run.joint_context;$("collaboration-description").textContent=`联合案件 ${joint.case_id} · 第 ${joint.revision} 轮：网络与指定 Windows 来源在同一范围内关联，本轮追加 ${safeArray(joint.delta_keys).length} 项新证据。分析 Agent 核对新增上下文，复核 Agent 对照前轮问题再次检查。`;}
    const localContinuation=events.findLast(event=>event.kind==="plan_validated")?.data?.source==="host_continuation";if(localContinuation)$("collaboration-description").textContent="本地宿主核验来源运行与封存证据，沿用原分工安排续查。分析 Agent 按未解决问题补查，复核 Agent 再次核对；各角色的实际模型调用以执行记录为准。";
    if(events.findLast(event=>event.kind==="plan_validated")?.data?.source==="host_live_delta")$("collaboration-description").textContent="新接入日志经本地关联与去重后，形成新一轮增量协作。分析 Agent 只处理新增证据与必要上下文，复核 Agent 重新检查前次问题；旧任务与规划模型不重复执行。";
    const inputManifest=events.find(event=>event.kind==="input_manifest");if(inputManifest?.data?.synthetic===true)mode.textContent+=" · 合成样本";
    if(replay){const banner=el("div","workflow-replay-note");banner.append(el("span","",`回放至事件 #${events.at(-1)?.seq??"—"}。任务与交接仅显示到当前事件；规划全文、复核结果与未记录分步用量暂不展示，避免将后续结果带入当前步骤。`));const button=el("button","text-button","返回完整快照");button.type="button";button.addEventListener("click",()=>{$("follow-live").click();});banner.append(button);target.append(banner);}
    const summary=el("div","workflow-summary"),calls=events.filter(event=>event.kind==="model_call"),capable=isDomainWorkflow(run)?safeArray(collab.role_catalog).filter(role=>role.model_capable===true).map(role=>role.id):["planner","log","config","critic"],called=new Set(calls.map(event=>text(event.actor).split(":")[0]).filter(role=>capable.includes(role)));
    summary.append(collaborationStat("工作任务",run?`${tasks.filter(task=>task.status==="completed").length} / ${tasks.length}`:"—","已完成 / 已创建；仅分析与重查任务"),collaborationStat("模型调用角色",run?`${called.size} / ${capable.length||"—"}`:"—",run?`${calls.length} 次已记录 HTTP 尝试`:"离线运行没有模型调用"),collaborationStat("实际并行峰值",run&&!replay?value(collab.metrics?.peak_parallel):"—",run?`并行上限 ${value(run.execution_limits?.max_parallel??collab.metrics?.max_parallel)}`:"由真实执行重叠记录"),collaborationStat("重查任务",run?value(tasks.filter(task=>Number(task.round)>0||task.parent_task_id).length):"—",replay?"截至当前回放步骤":"复核提出后由宿主创建"));target.append(summary);
    const actualModels=[...new Set(calls.map(event=>event.data?.model_requested||event.data?.model).filter(Boolean))];if(actualModels.length)target.append(el("p","workflow-model-summary",`实际请求 ${actualModels.length} 种模型：${actualModels.join(" / ")}。角色身份、任务上下文与模型身份分别记录；同一模型承接多个角色仍计作一种模型。`));
    if(run?.mode==="api"&&!replay){const usage=collab.usage||{},note=el("div","workflow-budget-note");note.append(pill(usage.usage_complete===true?"用量报告完整":usage.usage_complete===false?"用量不完整":"用量状态未登记",usage.usage_complete===true?"teal":"orange"),el("span","",`本次预算 ${money(run.execution_limits?.budget_cny)} · 已知费用估算 ${money(usage.estimated_cny)} · 未知用量预留 ${money(usage.reserved_unknown_cny)}`));note.append(el("small","",usage.note||"缺失用量不按零处理；自主协作与 AgentDojo 共用累计 20 元额度。"));target.append(note);}
    if(isTrafficWorkflow(run)&&!replay){const analysis=run.traffic_analysis||{},context=el("div","tf-workbench-context");context.append(el("strong","",`流量证据 · ${analysis.filename||analysis.id||"输入已封存"}`),el("p","",`${safeArray(analysis.result?.flows).length} 个会话 · ${safeArray(analysis.correlations).length} 条主机日志关联；观察到的通信与网络线索需结合上下文确认。`));if(analysis.id){const open=el("button","text-button","返回流量视图与来源 ↗");open.addEventListener("click",async()=>{navigate("traffic");await trafficUI?.select(analysis.id);});context.append(open);}target.append(context);}
    if(isWindowsWorkflow(run)){if(!replay)target.append(renderWindowsRunContext(run));if(run.preparation)target.append(renderWindowsPreparation(run,replay));}
    const stages=el("div","workflow-stages");stages.append(workflowStage("01",localContinuation?"来源核验":"规划者",localContinuation?"本地续查调度 · 沿用原分工":plan?`${workflowSource(plan.source)} · ${workflowPlanStatus(plan.status)}`:run?"见规划事件记录":"分配目标 / 证据 / 依赖",plan?.status==="validated"?"complete":""),workflowStage("02","并行分析任务",run?`${tasks.filter(task=>task.status==="running").length} 正在执行 · ${tasks.filter(task=>task.status==="queued").length} 等待`:"日志分析 / 配置审查",tasks.some(task=>task.status==="running")?"active":""),workflowStage("03","复核者",replay?"完整复核待返回最新查看":rounds.length?`${rounds.length} 轮复核 · ${workflowPlanStatus(collab.review?.final_status)}`:"建议接纳 / 拒绝 / 重查",rounds.length?"complete":""),workflowStage("04","宿主核验与封存",run&&!isActive(run)&&!replay?statusLabels[run.status]||run.status:(isDomainWorkflow(run)?"引用核验 / 指标来源 / 审计":"规则核验 / 来源约束 / 审计"),run?.finished_at&&!replay?"complete":""));target.append(stages);
    const planCard=el("div","workflow-plan");planCard.append(el("span","workflow-plan-label","任务目标与分配"),el("p","",run?.objective||run?.request?.objective||(!run?$("run-objective").value:"")||(isWindowsWorkflow(run)?"核对选定 Windows 事件、检测指标与所需上下文。":isTrafficWorkflow(run)?"核对网络通信、协议元数据与时间范围内的主机日志关联。":"对提供的结构化认证日志与配置事实进行防御审查。")));
    if(plan){planCard.append(el("p","workflow-muted",plan.reason||"规划说明未记录。"));if(plan.source==="fallback")planCard.append(pill("规划已降级，见原始事件","orange"));}
    else planCard.append(el("p","workflow-muted",replay?"规划全文未带独立时间戳；回放时不提前展示。":run?"等待后端登记规划结果。":`当前选择最多 ${$("run-parallel").value} 个任务并行。任务、重查与计时均在真正执行后显示。`));target.append(planCard);
    if(tasks.length&&!tasks.some(task=>task.id===workflow.selectedTask))workflow.selectedTask=(tasks.find(task=>task.status==="running")||tasks[0]).id;
    const body=el("div","workflow-body"),board=el("section","workflow-task-board"),head=workflowHeading("ASSIGNED WORK","谁在处理什么",run?`${tasks.length} 项实际任务`:"职责预览");board.append(head);
    if(!run){const preview=el("div","workflow-preview-workers");for(const [role,description]of [["log","读取获准认证记录，形成有证据引用的候选。"],["config","读取配置事实，指出受支持字段的风险候选。"]]){const card=el("div","workflow-preview-worker");card.append(pill("尚未执行"),el("h4","",workflowLabel(role)),el("p","",description));preview.append(card);}board.append(preview,el("p","workflow-muted","复核可把候选退回原分析角色重查；这里不会预造任务或结果。"));}
    else if(!tasks.length)board.append(empty(replay?"所选步骤尚无已登记任务":"等待任务分配","任务由规划结果和宿主验证共同决定；未创建任务不代表材料已检查。","layers"));
    else{
      const lanes=el("div","workflow-lanes");for(const role of [...new Set([...(isDomainWorkflow(run)?[]:["log","config"]),...tasks.map(task=>task.role)])]){const list=tasks.filter(task=>task.role===role),lane=el("section","workflow-lane");const title=el("div","workflow-lane-heading");title.append(el("strong","",workflowLabel(role)),pill(`${list.length} 项任务`,role==="log"?"blue":"teal"));lane.append(title);if(!list.length)lane.append(el("p","workflow-muted","本次尚无该类任务，不计为已覆盖。"));for(const task of list){const card=el("button",`workflow-task ${task.status}${workflow.selectedTask===task.id?" selected":""}`);card.type="button";card.dataset.taskId=task.id;card.setAttribute("aria-pressed",String(workflow.selectedTask===task.id));const top=el("div","workflow-task-top");top.append(el("span","workflow-task-id",task.id),pill(workflowStatuses[task.status]||task.status,tone(task.status)));card.append(top,el("strong","workflow-task-goal",task.goal||"目标未记录"));const details=el("div","workflow-task-meta");details.append(el("span","",`${safeArray(task.evidence_ids).length} 条输入证据`),el("span","",`${safeArray(task.candidate_ids).length} 项候选`));card.append(details);if(task.fallback)card.append(pill("本地规则恢复","orange"));if(Number(task.round)>0||task.parent_task_id)card.append(el("span","workflow-recheck-tag",`${task.issue_id?"+ 按问题补证核查":"↻ 重查"}${task.issue_id?` · ${task.issue_id}`:task.parent_task_id?` · 来自 ${task.parent_task_id}`:""}`));else card.append(el("small","workflow-task-dependency",safeArray(task.depends_on).length?`依赖 ${task.depends_on.join(" / ")}`:task.started_at?"初始任务 · 规划后获准执行":"初始任务 · 等待规划完成后执行"));card.addEventListener("click",()=>workflowSelect(task.id));lane.append(card);}lanes.append(lane);}board.append(lanes);
    }
    body.append(board);const inspector=el("aside","workflow-task-inspector");renderWorkflowInspector(inspector,snapshot);body.append(inspector);target.append(body);
    if(run){target.append(renderWorkflowTracks(snapshot));const lower=el("div","workflow-lower");lower.append(renderWorkflowMessages(snapshot),renderWorkflowReview(snapshot));target.append(lower);}
    if(run?.summary&&!replay)target.append(el("p","workflow-run-summary",`本次汇总：${run.summary}`));
  }
  function renderWorkflowInspector(target,snapshot){
    const {run,tasks,candidates,replay}=snapshot;let task=tasks.find(task=>task.id===workflow.selectedTask)||tasks.find(task=>task.status==="running")||tasks[0];if(!task){target.append(workflowHeading("TASK INSPECTOR","任务的输入与输出"),el("p","workflow-muted","点击任务卡片，在这里检查目标、证据、依赖、候选与工具授权。候选不是最终发现，复核建议也不取代宿主验证。"));return;}
    workflow.selectedTask=task.id;const heading=workflowHeading(`${workflowLabel(task.role)} · ${task.id}`,task.issue_id?"补证核查任务详情":task.parent_task_id?"重查任务详情":"任务详情");heading.append(pill(workflowStatuses[task.status]||task.status,tone(task.status)));target.append(heading,el("p","workflow-inspector-goal",task.goal||"目标未记录"));if(task.fallback)target.append(el("p","workflow-fallback-note","本任务使用本地规则恢复。任务完成不表示模型成功，候选保留规则降级来源。"));
    const stats=el("div","workflow-task-stats");stats.append(collaborationStat("调用 / 响应",`${value(task.model_calls)} / ${value(task.model_responses??task.responses)}`,replay?"未记录分步用量":"只计本工作任务"),collaborationStat("错误",value(task.model_errors??task.errors),"错误不计作成功响应"));target.append(stats);
    target.append(el("p","workflow-muted",`开始 ${date(task.started_at)||"未记录"} · 结束 ${date(task.finished_at)||"未记录"}${task.started_at&&task.finished_at?` · ${duration(stamp(task.finished_at)-stamp(task.started_at))}`:""}`));
    if(safeArray(task.depends_on).length)target.append(el("p","workflow-muted",`依赖任务：${task.depends_on.join(" / ")}`));
    const ownCalls=snapshot.events.filter(event=>event.kind==="model_call"&&event.data?.task_id===task.id),models=[...new Set(ownCalls.map(event=>event.data?.model_requested||event.data?.model).filter(Boolean))];
    if(models.length)target.append(el("p","workflow-muted",`请求模型：${models.join(" / ")}（来自本任务调用事件）`));
    for(const call of ownCalls.filter(event=>event.data?.model_selection)){const selected=call.data.model_selection,box=el("div","workflow-model-selection");box.append(el("strong","",`${selected.source==="role_override"?"角色固定模型":selected.mode==="dispatcher"?"本地调度":"固定配置"} · ${call.data.model_requested||call.data.model}`),el("p","",selected.reason||"本次选择理由未登记"));const action=workflowEventAction(run,call.seq,`调用事件 #${call.seq}`);if(action)box.append(action);target.append(box);}
    const returned=[...new Set(snapshot.events.filter(event=>event.kind==="model_response"&&event.data?.task_id===task.id).map(event=>event.data?.model_returned).filter(Boolean))];if(returned.length)target.append(el("p","workflow-muted",`服务商返回的模型标识：${returned.join(" / ")}`));
    if(!replay&&Number(task.model_calls)>0){const usageText=direction=>known(task[direction+"_reported_calls"])?Number(task[direction+"_reported_calls"])>0?`${value(task[direction+"_tokens"])}（${value(task[direction+"_reported_calls"])}/${value(task.model_calls)} 次报告）`:"未报告":"覆盖率未记录";target.append(el("p","workflow-muted",`Token 输入 ${usageText("input")} · 输出 ${usageText("output")}。`));}
    if(isWindowsWorkflow(run)&&safeArray(task.indicator_ids).length){const allowed=el("details","windows-indicator-details");allowed.append(el("summary","",`获授权的来源指标 · ${task.indicator_ids.length}`));for(const id of task.indicator_ids){const indicator=safeArray(run.windows_case?.indicators).find(item=>item.id===id);if(indicator)allowed.append(windowsIndicatorCard(indicator,run));else allowed.append(el("p","windows-preview-note",`${id} · 指标原文未登记`));}target.append(allowed);}
    target.append(el("h4","workflow-subtitle","获分配的原文证据"));const ids=safeArray(task.evidence_ids);target.append(ids.length?collaborationEvidence(ids,run,12):el("p","workflow-muted","未登记输入引用。"));
    const own=candidates.filter(candidate=>candidate.task_id===task.id);target.append(el("h4","workflow-subtitle",`待核验候选 · ${own.length}`));
    if(!own.length)target.append(el("p","workflow-muted",replay?"当前步骤尚无已完成任务的候选。":"本任务没有已记录候选；这不表示输入没有风险。"));
    for(const candidate of own){const detail=el("details","workflow-candidate");detail.open=candidate.id===workflow.selectedCandidate;const finding=candidate.finding||{};detail.append(el("summary","",`${candidate.id} · ${finding.title||finding.rule||"结构化候选"}`),el("p","workflow-muted",`来源：${workflowSource(candidate.source)}。这是分析候选，最终发现与取舍请结合复核及宿主事件。`),el("pre","json-box",JSON.stringify(finding,null,2)),workflowHostBadge(snapshot,candidate.id));if(candidate.scope_error)detail.append(el("p","workflow-fallback-note",`范围核查：${text(candidate.scope_error)}`));target.append(detail);}
    if(safeArray(task.tool_decisions).length){const details=el("details","workflow-candidate");details.append(el("summary","",`工具授权记录 · ${task.tool_decisions.length}`),el("pre","json-box",JSON.stringify(task.tool_decisions,null,2)));target.append(details);}
    const event=snapshot.events.findLast(event=>event.data?.task_id===task.id),action=event&&workflowEventAction(run,event.seq,"定位本任务最近事件 ↗");if(action)target.append(action);
  }
  function renderWorkflowTracks(snapshot){
    const {run,tasks,replay,cutoff}=snapshot,section=el("section","workflow-time-panel");section.append(workflowHeading("OBSERVED EXECUTION","实际执行时间轨道","条带重叠才表示执行时间重叠"));
    const withStart=tasks.filter(task=>stamp(task.started_at)!==null);if(!withStart.length){section.append(el("p","workflow-muted","暂无任务开始时间；不根据角色数量推算并行度。"));return section;}
    const start=Math.min(...withStart.map(task=>stamp(task.started_at))),end=Math.max(start,...withStart.map(task=>stamp(task.finished_at)??(replay?cutoff:stamp(run.finished_at)??Date.now())??stamp(task.started_at))),span=Math.max(1,end-start);
    const axis=el("div","workflow-time-axis");axis.append(el("span","",date(new Date(start).toISOString())),el("span","",`${duration(end-start)} 执行窗口`),el("span","",date(new Date(end).toISOString())));section.append(axis);
    for(const task of withStart){const row=el("button","workflow-time-row");row.type="button";const from=stamp(task.started_at),to=stamp(task.finished_at)??end,track=el("span","workflow-time-track"),bar=el("span",`workflow-time-bar ${task.role}${task.finished_at?"":" ongoing"}`);bar.style.marginLeft=`${Math.max(0,(from-start)/span*100)}%`;bar.style.width=`${Math.max(.6,Math.min(100,(to-from)/span*100))}%`;track.append(bar);row.append(el("strong","",`${task.id} · ${workflowLabel(task.role)}`),track,el("small","",task.finished_at?duration(to-from):isActive(run)||replay?"执行中":"结束时间未记录"));row.setAttribute("aria-label",`${task.id} ${workflowLabel(task.role)}，开始 ${date(task.started_at)}，结束 ${date(task.finished_at)||"未记录"}`);row.addEventListener("click",()=>workflowSelect(task.id,null,true));section.append(row);}
    section.append(el("p","workflow-muted","时间轨道包含本地处理与模型等待，不等同于模型纯推理耗时。缺少结束时间的任务不补造结束结果。"));return section;
  }
  function renderWorkflowMessages(snapshot){
    const section=el("section","workflow-message-panel"),{messages,run}=snapshot;section.append(workflowHeading("AGENT HANDOFFS","智能体交接",`${messages.length} 条已记录消息`));const list=el("div","workflow-message-list");if(!messages.length)list.append(el("p","workflow-muted","尚无已登记交接；不会用预设动画代替实际消息。"));
    for(const message of messages){const item=el("article","workflow-message"),heading=el("div","workflow-message-route");heading.append(el("strong","",`${workflowLabel(message.from)} → ${workflowLabel(message.to)}`),el("small","",date(message.created_at)));item.append(heading,el("p","",message.reason||text(message.kind)),el("small","workflow-muted",`${message.task_id||"全局协作"} · ${{task_assignment:"任务分派",candidate_submission:"候选提交",recheck_request:"退回重查",evidence_handoff:"补证交接"}[message.kind]||text(message.kind)}${safeArray(message.candidate_ids).length?` · 候选 ${message.candidate_ids.join(" / ")}`:""}`));if(safeArray(message.evidence_ids).length)item.append(collaborationEvidence(message.evidence_ids,run,5));const action=workflowEventAction(run,message.event_seq);if(action)item.append(action);list.append(item);}section.append(list);return section;
  }
  function workflowHostOutcome(snapshot,candidateId){
    const rejected=snapshot.events.findLast(event=>event.kind==="finding_rejected"&&event.data?.candidate_id===candidateId);
    if(rejected)return {label:"宿主最终拒绝",reason:rejected.message,tone:"red",seq:rejected.seq};
    const accepted=snapshot.events.findLast(event=>event.kind==="finding_accepted"&&event.data?.candidate_id===candidateId);
    const finding=!snapshot.replay?safeArray(snapshot.run?.findings).find(item=>safeArray(item.candidate_ids).includes(candidateId)):null;
    if(finding)return {label:`${isDomainWorkflow(snapshot.run)?"引用与来源已核验":"宿主已核验"} · ${finding.id||"最终发现"}`,reason:isDomainWorkflow(snapshot.run)?`已进入来源一致的线索清单${safeArray(finding.candidate_ids).length>1?`，合并 ${finding.candidate_ids.length} 项同指标候选`:""}；不表示确认入侵。`:safeArray(finding.candidate_ids).length>1?`与 ${finding.candidate_ids.length} 项同规则、同证据候选合并为一项发现。`:"已进入最终发现清单。",tone:"teal",seq:accepted?.seq};
    if(accepted)return {label:"宿主已核验",reason:accepted.message,tone:"teal",seq:accepted.seq};
    return {label:snapshot.run?.finished_at&&!snapshot.replay?"未登记最终取舍":"等待宿主核验",reason:"未把复核建议直接视为最终发现。",tone:"neutral"};
  }
  function workflowHostBadge(snapshot,candidateId){const outcome=workflowHostOutcome(snapshot,candidateId),row=el("div",`workflow-host-outcome ${outcome.tone}`);row.append(pill(outcome.label,outcome.tone),el("span","",outcome.reason));const action=workflowEventAction(snapshot.run,outcome.seq,"核对宿主事件");if(action)row.append(action);return row;}
  function renderWorkflowReview(snapshot){
    const {rounds,candidates,replay,run}=snapshot,batches=replay?[]:safeArray(snapshot.collab.review?.batches),section=el("section","workflow-review-panel");section.append(workflowHeading("REVIEW & RECHECK","分歧、复核与重查",`${rounds.length} 轮`));
    section.append(el("p","workflow-muted","复核建议与本地证据核验分别记录。被拒候选、重查请求和未完成任务均保留，不能把候选数量当成最终发现。"));const list=el("div","workflow-review-list");
    if(batches.length){const meta=el("div","workflow-review-batch-summary"),metrics=snapshot.collab.metrics||{};meta.append(pill(`${batches.length} 个已登记复核批次`,"blue"),el("p","workflow-muted",`模型逐项复核 ${value(metrics.review_candidate_checks_model)} 次 · 本地核验 ${value(metrics.review_candidate_checks_local)} 次。次数可含重查后重复复核，不是唯一线索数；分批不会增加复核轮数。`));section.append(meta);}
    const finalDecisions=new Map(rounds.flatMap(round=>safeArray(round.decisions)).map(decision=>[decision.candidate_id,decision]));
    const disagreements=snapshot.events.filter(event=>event.kind==="finding_rejected"&&finalDecisions.get(event.data?.candidate_id)?.verdict==="accept");
    if(disagreements.length){const alert=el("div","workflow-host-disagreement");alert.append(el("strong","",`${disagreements.length} 项建议接纳的候选，被宿主最终拒绝`));for(const event of disagreements){alert.append(el("p","",`${event.data.candidate_id}：${event.message}`));const action=workflowEventAction(run,event.seq,"查看独立核验记录");if(action)alert.append(action);}section.append(alert);}
    if(!rounds.length)list.append(el("p","workflow-muted",replay?"回放时不提前显示未独立标时的复核结论；返回完整快照查看。":"尚无已记录复核结果。"));
    rounds.forEach((round,index)=>{const part=el("article","workflow-review-round");part.append(el("h4","",`第 ${index+1} 轮 · ${workflowSource(round.source)}`),pill(statusLabels[round.status]||round.status||"状态未记录",tone(round.status)));
      const roundBatches=batches.filter(batch=>Number(batch.round)===index+1);if(roundBatches.length){const detail=el("details","workflow-review-batches");detail.append(el("summary","",`本轮 ${roundBatches.length} 个复核批次及来源`));for(const batch of roundBatches){const row=el("div","workflow-review-batch");row.append(el("strong","",`批次 ${value(batch.batch)} · ${workflowSource(batch.source)}`),el("p","workflow-muted",`${safeArray(batch.candidate_ids).length} 项候选 · ${batch.allow_recheck===true?"允许提出重查":"仅审议本批接纳 / 拒绝"}${batch.reason?` · ${text(batch.reason)}`:""}`),el("small","workflow-muted",safeArray(batch.candidate_ids).join(" / ")));const action=workflowEventAction(run,batch.event_seq,"核对本批事件");if(action)row.append(action);detail.append(row);}part.append(detail);}
      for(const decision of safeArray(round.decisions)){const batch=roundBatches.find(item=>safeArray(item.candidate_ids).includes(decision.candidate_id)),decisionSource=decision.source||batch?.source||round.source,sourceLabel=decisionSource==="model"?"模型":decisionSource==="mixed"?"来源未分项的复核":["fallback","deterministic","rule","local_coverage"].includes(decisionSource)?"本地规则":"复核";const row=el("div",`workflow-decision ${decision.verdict}`);const head=el("div");head.append(pill(`${sourceLabel}${workflowStatuses[decision.verdict]||decision.verdict}`,decision.verdict==="accept"?"teal":decision.verdict==="reject"?"red":"orange"),el("strong","",decision.candidate_id||"候选未记录"));row.append(head,el("p","",decision.reason||"原因未记录"),workflowHostBadge(snapshot,decision.candidate_id));const candidate=candidates.find(item=>item.id===decision.candidate_id);if(candidate){const button=el("button","text-button","查看对应候选");button.type="button";button.addEventListener("click",()=>workflowSelect(candidate.task_id,candidate.id,true));row.append(button);}part.append(row);}
      for(const recheck of safeArray(round.rechecks)){const item=el("div","workflow-recheck");item.append(el("strong","",`↻ ${workflowLabel(recheck.role)} · ${recheck.task_id||"任务待登记"}`),el("p","",recheck.reason||"重查原因未记录"));if(safeArray(recheck.evidence_ids).length)item.append(collaborationEvidence(recheck.evidence_ids,run,5));part.append(item);}list.append(part);});section.append(list);return section;
  }

  // v0.8: Windows evidence stays attached to the sealed source batch.
  const windowsUI={analysisId:null,revision:0,preview:null,requestedIds:null,incidentId:null,continuationRunId:null,continuationHayJob:null,loading:false,starting:false,hayTouched:false};
  const windowsEngines={sigma:"Sigma 本地匹配",correlation:"本地时间关联",relation:"Sysmon 关系",hayabusa:"Hayabusa 对照"};
  function windowsEngine(name){return windowsEngines[name]||text(name)||"来源未记录";}
  function windowsError(error){$("windows-agent-error").hidden=false;$("windows-agent-error").textContent=text(error.message||error);}
  function windowsSourceButton(source,label="回到来源批次"){const button=el("button","text-button",label);button.type="button";button.disabled=!source?.analysis_id;button.addEventListener("click",async()=>{try{navigate("analysis");await loadAnalysis(source.analysis_id);$("analysis-context").scrollIntoView({block:"start",behavior:"smooth"});}catch(error){showError(error);}});return button;}
  function updateWindowsEntry(job){
    const rows=safeArray(job?.records),windows=rows.filter(record=>record.product==="windows"),target=$("windows-agent-entry-content"),hasWindows=windows.length||["windows_event","windows_xml"].includes(job?.request?.format);
    $("windows-agent-card").hidden=!hasWindows;if(!hasWindows)return;target.replaceChildren();
    const eligible=job.status==="completed"&&windows.length>0&&windows.length===rows.length,info=integrationState.info?.hayabusa;
    const items=el("div","windows-entry-stats");items.append(pill(`${windows.length} 条 Windows 解析记录`,"blue"),pill(`${safeArray(job.detections).length} 项本地规则匹配`,"neutral"),pill(`${safeArray(job.correlations).length} 项时间关联`,"neutral"),pill(info?info.available?"Hayabusa 本机可用":"Hayabusa 依赖未就绪":"Hayabusa 状态待预览",info?.available?"teal":"neutral"));target.append(items);
    const reason=job.status!=="completed"?"当前批次尚未完整完成，暂不能交给多智能体。":!windows.length?"没有可用的 Windows 事件记录。":windows.length!==rows.length?"此批次包含其他产品事件；请选择纯 Windows / Sysmon 批次。":"点击后读取选择预览，核对本地指标、完整证据和 Hayabusa 来源；最终准入由后端审计与原文复算确认。";
    target.append(el("p","windows-entry-note",reason));$("windows-agent-open").disabled=!state.ready||!eligible;
  }
  async function openWindowsPreview(ids=null){
    const job=analysisState.job;if(!job||job.status!=="completed")return;windowsUI.analysisId=job.id;windowsUI.requestedIds=Array.isArray(ids)&&ids.length?[...ids]:null;windowsUI.incidentId=null;windowsUI.continuationRunId=null;windowsUI.continuationHayJob=null;windowsUI.preview=null;windowsUI.starting=false;windowsUI.hayTouched=false;windowsUI.revision++;
    $("windows-agent-context-scope").value="same_host";$("windows-agent-context-window").value="300";$("windows-agent-context-scope").disabled=!!windowsUI.requestedIds;$("windows-agent-context-window").disabled=!!windowsUI.requestedIds;
    $("windows-agent-title").textContent="Windows 多智能体研判";$("windows-agent-hayabusa").disabled=false;$("windows-agent-job").disabled=false;
    $("windows-agent-mode").value="demo";$("windows-agent-objective").value="";$("windows-agent-hayabusa").value="auto";$("windows-agent-job").replaceChildren();$("windows-agent-error").hidden=true;$("windows-agent-dialog").showModal();renderWindowsConfig();await Promise.all([refreshCollaborationInfo(),refreshWindowsPreview()]);
  }
  async function openWindowsContinuation(run){
    const source=run?.windows_case?.source,investigation=run?.collaboration?.investigation;
    if(!source?.analysis_id||!investigation||!safeArray(investigation.issues).some(issue=>issue.status==="unresolved"))throw new Error("当前运行没有可继续核查的已登记分歧。");
    windowsUI.analysisId=source.analysis_id;windowsUI.requestedIds=null;windowsUI.incidentId=investigation.incident?.id||null;windowsUI.continuationRunId=run.id;windowsUI.continuationHayJob=source.hayabusa_job_id||source.hayabusa?.job_id||null;windowsUI.preview=null;windowsUI.starting=false;windowsUI.hayTouched=true;windowsUI.revision++;
    $("windows-agent-context-scope").value=run.windows_case?.context?(run.windows_case.context.scope||"same_host"):"incident";$("windows-agent-context-window").value=String(run.windows_case?.context?.window_seconds||300);$("windows-agent-context-scope").disabled=true;$("windows-agent-context-window").disabled=true;
    $("windows-agent-title").textContent="继续核查分歧 · 创建新运行";$("windows-agent-mode").value=run.mode==="api"?"api":"demo";$("windows-agent-objective").value="围绕原运行未解决的具体问题补查上下文与字段级关系，分开记录宿主见证、模型意见和停止原因。";
    $("windows-agent-parallel").value=String(Math.min(3,run.execution_limits?.max_parallel||3));$("windows-agent-calls").value=String(Math.min(workflow.info?.limits?.max_calls||16,Math.max(16,run.execution_limits?.max_calls||16)));$("windows-agent-budget").value=String(Math.min(1,run.execution_limits?.budget_cny||1));
    $("windows-agent-hayabusa").value=windowsUI.continuationHayJob?"reuse":"skip";$("windows-agent-hayabusa").disabled=true;$("windows-agent-job").disabled=true;$("windows-agent-job").replaceChildren();if(windowsUI.continuationHayJob){const option=el("option","",`原运行绑定的 Hayabusa · ${windowsUI.continuationHayJob}`);option.value=windowsUI.continuationHayJob;$("windows-agent-job").append(option);}
    $("windows-agent-error").hidden=true;$("windows-agent-dialog").showModal();renderWindowsConfig();await Promise.all([refreshCollaborationInfo(),refreshWindowsPreview()]);
  }
  async function refreshWindowsPreview(){
    const id=windowsUI.analysisId,revision=++windowsUI.revision;if(!id)return;windowsUI.loading=true;windowsUI.preview=null;$("windows-agent-preview").replaceChildren(empty("正在核对批次与证据范围","读取已完成材料并重算有界选择；此操作不运行 Hayabusa，也不调用模型。","layers"));$("windows-agent-error").hidden=true;renderWindowsConfig();
    try{const payload={};if(!windowsUI.continuationRunId&&!windowsUI.requestedIds){payload.context_scope=$("windows-agent-context-scope").value;payload.context_window_seconds=Number($("windows-agent-context-window").value);}if(windowsUI.continuationRunId)payload.continuation_run_id=windowsUI.continuationRunId;if(windowsUI.requestedIds)payload.evidence_ids=windowsUI.requestedIds;else{payload.adaptive=true;if(windowsUI.incidentId)payload.incident_id=windowsUI.incidentId;}const reuse=$("windows-agent-hayabusa").value==="reuse",jobId=$("windows-agent-job").value;if(reuse&&jobId)payload.hayabusa_job_id=jobId;
      const result=await api(`/api/analyses/${encodeURIComponent(id)}/windows-preview`,"POST",payload);if(revision!==windowsUI.revision||windowsUI.analysisId!==id||(!windowsUI.continuationRunId&&analysisState.job?.id!==id)||!$("windows-agent-dialog").open)return;
      windowsUI.preview=result;windowsUI.incidentId=result.selected_incident?.id||(windowsUI.requestedIds?null:windowsUI.incidentId);if(!windowsUI.hayTouched&&["auto","skip"].includes(result.hayabusa?.recommended_mode))$("windows-agent-hayabusa").value=result.hayabusa.recommended_mode;const jobs=safeArray(result.hayabusa?.jobs),picker=$("windows-agent-job"),current=picker.value;picker.replaceChildren();jobs.forEach(job=>{const option=el("option","",`${date(job.created_at,true)} · ${statusLabels[job.status]||job.status} · ${job.id}`);option.value=job.id;option.disabled=job.status!=="completed";picker.append(option);});if([...picker.options].some(option=>option.value===current))picker.value=current;
      if(!jobs.some(job=>job.status==="completed"))$("windows-agent-hayabusa").querySelector('[value="reuse"]').disabled=true;else $("windows-agent-hayabusa").querySelector('[value="reuse"]').disabled=false;
      if(windowsUI.continuationRunId&&windowsUI.continuationHayJob){if(![...picker.options].some(option=>option.value===windowsUI.continuationHayJob)){const option=el("option","",`原运行绑定的 Hayabusa · ${windowsUI.continuationHayJob}`);option.value=windowsUI.continuationHayJob;picker.append(option);}picker.value=windowsUI.continuationHayJob;$("windows-agent-hayabusa").querySelector('[value="reuse"]').disabled=false;}
      $("windows-agent-hayabusa").querySelector('[value="run"]').disabled=result.hayabusa?.available!==true;
      const limits=result.limits||{};$("windows-agent-parallel").querySelectorAll("option").forEach(option=>option.disabled=Number(option.value)>(limits.max_parallel||3));$("windows-agent-calls").max=limits.max_calls||16;$("windows-agent-budget").max=limits.max_budget_cny||5;
      renderWindowsPreview(result);
    }catch(error){if(revision===windowsUI.revision&&$("windows-agent-dialog").open){windowsError(error);$("windows-agent-preview").replaceChildren(empty("未取得有效选择预览","没有开始研判。可关闭后重新打开，或返回批次核对覆盖与审计状态。","alert"));}}
    finally{if(revision===windowsUI.revision){windowsUI.loading=false;renderWindowsConfig();}}
  }
  function renderWindowsPreview(preview){
    const target=$("windows-agent-preview"),source=preview.source||{},selection=preview.selection||{},coverage=preview.coverage||{};target.replaceChildren();const top=el("div","windows-preview-title");top.append(el("strong","",source.filename||preview.analysis_id||"所选批次"),pill(preview.eligible===true?"可进入有界研判":"暂不能启动",preview.eligible===true?"teal":"orange"));target.append(top);
    if(safeArray(preview.reasons).length){const list=el("ul","windows-preview-reasons");preview.reasons.forEach(reason=>list.append(el("li","",text(reason))));target.append(list);}
    if(windowsUI.continuationRunId){const note=el("div","windows-continuation-note");note.id="windows-continuation-note";note.append(el("strong","",`将从运行 ${windowsUI.continuationRunId} 继续核查分歧`),el("span","",`新建独立运行，原记录保持封存。继承已披露 ${safeArray(preview.continuation?.disclosed_evidence_ids).length} 条证据，继续核查 ${preview.continuation?.issue_count??safeArray(preview.continuation?.issue_ids).length} 个未解决问题；原案件、证据池与 Hayabusa 来源固定。`));target.append(note);}
    if(preview.adaptive&&(preview.selected_incident||safeArray(preview.incidents?.incidents).length))target.append(renderWindowsIncidentPicker(preview));
    else{target.append(windowsSelectionMetrics(selection,preview.indicator_count??safeArray(preview.indicators).length));if(windowsUI.requestedIds){const automatic=el("button","text-button","改为自动聚合案件与按需补证");automatic.type="button";automatic.addEventListener("click",()=>{windowsUI.requestedIds=null;windowsUI.incidentId=null;$("windows-agent-context-scope").disabled=false;$("windows-agent-context-window").disabled=false;refreshWindowsPreview();});target.append(automatic);}}
    target.append(el("p","windows-preview-note",windowsUI.continuationRunId?"沿用来源运行已披露的证据，仅对未解决的问题追加核查。确有新上下文时追加授权；重用已有记录单独计数，不视为新证据。":preview.adaptive?"先向分析 Agent 授权初始事件。遇到具体问题时，由宿主在已冻结的有界证据池内查找上下文、追加授权，再交给相应角色核对；未授权材料不算模型已读。":`${selection.strategy==="explicit"?"手动选取":selection.strategy==="representative_context_then_severity"?"代表事件与关联上下文优先，再按级别有界选取":"后端按级别与来源顺序有界选取"}。${text(preview.scope||coverage.scope||"仅分析实际选中的完整事件；省略内容保持未覆盖。")}`));
    appendWindowsOmissions(target,selection,coverage,preview.adaptive===true);
    if(preview.context||preview.context_search)target.append(renderWindowsContextSources(preview.context,preview.context_search));
    const hay=preview.hayabusa||{},info=el("div","windows-preview-hayabusa");info.append(pill(source.hayabusa?"已包含同批次 Hayabusa":"当前预览以本地材料为主",source.hayabusa?"blue":"neutral"),el("span","",windowsUI.continuationRunId?windowsUI.continuationHayJob?"复用原已封存的 Hayabusa 结果，本次不重新运行引擎。":"原运行未绑定 Hayabusa 对照，本次保持同一检测来源，不新启引擎。":hay.available?"本机引擎可用，可先运行对照。":hay.reason||"引擎可用状态未记录。"));target.append(info);
    target.append(el("p","windows-preview-note",preview.adaptive?"所选案件在启动时固定；Hayabusa 对照、补证授权与问题复核分别留痕。证据池内材料也须通过具体任务授权，才会发送给模型。":"自动模式可能在复用或运行 Hayabusa 后调整证据选择；此处不是最终发送范围。实际纳入、遗漏、引擎版本与模型投影以运行保存的 Windows 案例为准。"));
    const indicators=safeArray(preview.indicators);if(indicators.length){const details=el("details","windows-indicator-details");details.append(el("summary","",`预览指标目录 · ${value(preview.indicator_count??indicators.length)} 项`));indicators.slice(0,12).forEach(indicator=>details.append(windowsIndicatorCard(indicator,null,false)));if(indicators.length>12)details.append(el("p","windows-preview-note","这里预览前 12 项；完整目录随最终运行保存。"));target.append(details);}
    const metadata=el("details","windows-indicator-details");metadata.append(el("summary","","源摘要、选择与覆盖原始数据"),el("pre","json-box",JSON.stringify({source,selection,coverage,context:preview.context,context_search:preview.context_search,selected_incident:preview.selected_incident,role_catalog:preview.role_catalog},null,2)));target.append(metadata);
  }
  function renderWindowsContextSources(context,search){
    const section=el("section","windows-context-sources"),coverage=context?.coverage||{},scope=search?.scope||(context?"same_host":"incident");
    section.append(el("h4","",scope==="same_host"?"同主机上下文来源":"仅当前案件"),el("p","",scope==="same_host"?`检索时间窗 ${value(context?.window_seconds??search?.window_seconds)} 秒。以下是本地入池预览，尚未授权给模型；启动时固定来源批次与原记录。`:"本次按需补证保持在当前案件证据池内。"));
    if(context){const metrics=el("div","windows-selection-metrics");for(const[label,count]of [["检查批次",coverage.scanned_batches],["上下文入池",coverage.added_records],["去除重复",coverage.duplicate_records],["原文限额省略",coverage.omitted_records]])metrics.append(collaborationStat(label,value(count)));section.append(metrics);
      const table=el("div","windows-context-batches");for(const source of safeArray(context.source_summaries)){const item=el("article","windows-context-batch");item.dataset.contextBatch=source.analysis_id;item.append(el("strong","",source.filename||source.analysis_id),el("code","",source.analysis_id),el("span","",`来源共 ${value(source.total_records)} 条 · 上下文新增入池 ${value(source.selected_records)} 条`));if(safeArray(source.selected_original_record_ids).length)item.append(el("small","",`原记录：${source.selected_original_record_ids.join(" / ")}`));table.append(item);}section.append(table);
      const labels={other_host:"其他主机",missing_absolute_time:"缺少绝对时间",outside_window:"时间窗之外",no_strong_relation:"未找到直接实体关联",critical_field_limit:"关键字段超过预算",record_bytes:"单条原文超过预算",record_count:"证据条数上限",context_bytes:"证据池字节上限"};
      const counts=el("div","windows-context-exclusions");for(const[key,amount]of Object.entries(coverage.excluded_by_reason||{}))counts.append(pill(`${labels[key]||key} ${value(amount)}`,"neutral"));for(const[key,amount]of Object.entries(coverage.omitted_by_reason||{}))counts.append(pill(`${labels[key]||key} ${value(amount)}`,"orange"));if(counts.childElementCount)section.append(counts);
      section.append(el("p","",`新增入池：同批跨案件 ${value(coverage.same_batch_added_records)} 条，其他批次 ${value(coverage.cross_batch_added_records)} 条。重复导入不计作新增证据，未纳入记录不视为已检查。`));if(Number(coverage.omitted_additional_indicators)>0)section.append(el("p","windows-context-warning",`统一指标目录另有 ${coverage.omitted_additional_indicators} 项因预算省略；原文记录省略与指标省略分别统计。`));
    }
    if(safeArray(search?.skipped).length||search?.omitted_batches){const details=el("details","windows-context-search");details.append(el("summary","",`批次发现边界 · 跳过 ${safeArray(search?.skipped).length} 项 · 未扫描 ${value(search?.omitted_batches)} 批`));for(const skipped of safeArray(search?.skipped))details.append(el("p","",`${skipped.analysis_id||"来源检查"}：${skipped.reason||"原因未登记"}${known(skipped.duplicate_records)?` · 重复 ${skipped.duplicate_records} 条`:""}`));section.append(details);}return section;
  }
  function renderWindowsIncidentPicker(preview){
    const section=el("section","windows-incident-picker"),label=el("label","","自动聚合案件"),picker=el("select");picker.id="windows-incident-select";picker.setAttribute("aria-label","选择自动聚合案件");
    const incidents=safeArray(preview.incidents?.incidents),selected=preview.selected_incident||incidents.find(incident=>incident.id===windowsUI.incidentId)||{};
    if(!selected.id){const placeholder=el("option","","请选择案件，重新检查证据预算");placeholder.value="";placeholder.disabled=true;picker.append(placeholder);}
    for(const [index,incident]of incidents.entries()){const severity={critical:"严重级线索",high:"高级线索",medium:"中级线索",low:"低级线索",informational:"信息线索"}[incident.severity]||"未分级",start=incident.start_time?incident.start_time.slice(11,19):"时间缺失",option=el("option","",`${index+1} · ${severity} · ${incident.record_count??safeArray(incident.record_ids).length} 条 · ${start} · ${incident.host||incident.title||incident.id}`);option.value=incident.id;picker.append(option);}picker.value=selected.id||"";
    picker.disabled=!!windowsUI.continuationRunId;picker.addEventListener("change",()=>{windowsUI.incidentId=picker.value;refreshWindowsPreview();});label.append(picker);section.append(label);
    const skipped=safeArray(preview.selected_incident?.skipped_higher_ranked_incidents);
    if(skipped.length){const warning=el("aside","windows-incident-warning");warning.setAttribute("role","status");warning.append(el("strong","",`已自动跳过 ${skipped.length} 个排序靠前的案件`),el("p","","这些案件未通过当前证据预算检查，已改选可运行案件。跳过的记录仍保留在原批次，不计作已研判。"));const reasons=el("details");reasons.append(el("summary","","查看跳过原因"));for(const incident of skipped)reasons.append(el("p","",`${incident.id||"案件 ID 未记录"}：${incident.reason||"原因未登记"}`));warning.append(reasons);section.append(warning);}
    if(preview.eligible!==true)section.append(el("p","windows-incident-unavailable","当前选取未通过准入检查，尚不能启动；可在上方选择其他案件，重新检查证据范围。"));
    const detail=el("div","windows-incident-detail");detail.append(el("strong","",`${selected.host||"主机未登记"} · ${selected.id||"案件未登记"}`));
    const metric=el("div","windows-selection-metrics");for(const[name,count]of [["原批次",preview.incidents?.total_records??selected.total_record_count],["案件关联",selected.record_count],["有界证据池",selected.pool_record_count],[windowsUI.continuationRunId?"继承授权":"初始授权",Array.isArray(selected.initial_evidence_ids)?selected.initial_evidence_ids.length:undefined]])metric.append(collaborationStat(name,value(count)));detail.append(metric);
    const reasons=el("div","windows-incident-reasons");for(const reason of safeArray(selected.grouping_reasons))reasons.append(el("span","",typeof reason==="string"?reason:reason.reason||reason.description||JSON.stringify(reason)));detail.append(reasons);
    if(selected.start_time||selected.end_time)detail.append(el("p","",`事件范围：${selected.start_time||"未记录"} → ${selected.end_time||"未记录"}`));
    detail.append(el("p","",selected.scope||"案件按主机、进程 / 账户关联和时间范围自动聚合；案件表示需要一起核查的事件集合，不直接代表一次攻击。"));
    if(safeArray(selected.omitted_pool_record_ids).length)detail.append(el("p","",`受证据池上限约束，另有 ${selected.omitted_pool_record_ids.length} 条案件记录未纳入本次补证范围。`));
    section.append(detail);return section;
  }
  function windowsSelectionMetrics(selection,count){const grid=el("div","windows-selection-metrics");[["原批次记录",selection.total_records],["本次纳入",selection.selected_records],["未纳入记录",selection.omitted_records],["指标线索",count]].forEach(([label,number])=>grid.append(collaborationStat(label,value(number))));return grid;}
  function appendWindowsOmissions(target,selection,coverage,pool=false){const recomputed=coverage.context_recomputed||coverage.selected_recomputed||{};const wrap=el("div","windows-omissions"),pairs=[["关键字段超限",selection.critical_field_omitted_ids?.length],["单条超限",selection.oversized_record_ids?.length],["证据字节预算省略",selection.byte_budget_omitted_ids?.length],["条数上限省略",selection.record_limit_omitted_ids?.length],[coverage.context_recomputed?"来源引用未入池":pool?"本次池外记录":"未手动选取",coverage.context_recomputed?selection.omitted_records:selection.unrequested_records],["未解析原文",coverage.input?.unparsed_lines],["指标上限省略",recomputed.omitted_indicators],["Hayabusa 未映射",coverage.hayabusa?.unmapped_rows]];for(const[label,number]of pairs)if(known(number))wrap.append(pill(`${label} ${value(number)}`,Number(number)>0?"orange":"neutral"));target.append(wrap);if(known(selection.evidence_bytes)||known(selection.model_view_bytes))target.append(el("p","windows-preview-note",`完整原文证据 ${value(selection.evidence_bytes)} B；模型投影 ${value(selection.model_view_bytes)} / ${value(selection.max_model_bytes)} B。原文保存上限与模型可见预算分别计算。模型请求只允许读取获授权事件的有界字段投影，完整原文留在审计证据中。`));if(safeArray(selection.context_groups).length){const context=el("details","windows-context-groups");context.append(el("summary","",`所选关联上下文 · ${selection.context_groups.length} 组`),el("p","windows-preview-note",selection.context_completeness||"小组完整仅表示列明记录已入选，不表示完整进程生命周期或全量活动已覆盖。"));for(const group of selection.context_groups){const row=el("div","windows-context-group");row.append(el("strong","",`${text(group.kind)} · ${text(group.key)}`),pill(group.complete===true?"列明小组入选完整":"列明小组部分入选",group.complete===true?"teal":"orange"),el("p","",`已选 ${safeArray(group.selected_record_ids).length} / 列明 ${safeArray(group.record_ids).length} 条。${group.note||""}`));context.append(row);}target.append(context);}const omitted=recomputed.omitted_by_engine;if(omitted&&Object.keys(omitted).length)target.append(el("p","windows-preview-note",`目录因上限省略：${Object.entries(omitted).map(([engine,count])=>windowsEngine(engine)+" "+value(count)).join("；")}。这些省略项未作为本次模型指标。`));if(selection.model_omitted_fields&&Object.keys(selection.model_omitted_fields).length){const fields=el("details","windows-projection-omissions");fields.append(el("summary","","模型投影省略了哪些字段"),el("pre","json-box",JSON.stringify(selection.model_omitted_fields,null,2)));target.append(fields);}}
  function renderWindowsConfig(){
    const preview=windowsUI.preview,useApi=$("windows-agent-mode").value==="api",hayMode=$("windows-agent-hayabusa").value;$("windows-agent-job-field").hidden=hayMode!=="reuse";$("windows-agent-api-fields").hidden=!useApi;
    const limits=preview?.limits||{},calls=Number($("windows-agent-calls").value),budget=useApi?Number($("windows-agent-budget").value):0,parallel=Number($("windows-agent-parallel").value),info=workflow.info;
    const invalid=windowsUI.loading?"正在核对材料，请等待选择预览。":windowsUI.starting?"正在创建研判；同一运行将记录准备与分析过程。":!$("windows-agent-context-window").checkValidity()?"上下文时间窗须为 1 至 3600 秒的整数。":!preview?"先取得有效的证据选择预览。":preview.eligible!==true?"该批次或选取范围未通过准入检查。":hayMode==="reuse"&&!$("windows-agent-job").value?"请选取同一批次已完成的 Hayabusa 对照。":hayMode==="run"&&preview.hayabusa?.available!==true?"Hayabusa 本机依赖不可用。":useApi&&(!state.settings.configured||info?.api_available!==true)?info?.api_reason||"当前模型或费用能力尚未就绪，请先配置并刷新。":!(Number.isInteger(parallel)&&parallel>=1&&parallel<=(limits.max_parallel||3))?"最大并行任务数不在允许范围。":!(Number.isInteger(calls)&&calls>=3&&calls<=(limits.max_calls||16))?"请设置有效的调用上限。":useApi&&!(Number.isFinite(budget)&&budget>0&&budget<=(limits.max_budget_cny||5))?"请设置有效的本次预算。":"";
    const boundary=useApi?`${state.settings.routing_mode==="dispatcher"?"将由本地调度器在允许模型池中选择模型":Object.keys(state.settings.role_models||{}).length?"将按已保存的角色模型分工调用；未指定角色沿用默认模型":`将使用请求模型 ${text(state.settings.model||"未配置")}`}，仅发送本次获授权证据的模型投影。Windows协作、认证协作与 AgentDojo 共用累计 20 元额度；已知余额 ${money(info?.budget?.remaining_cny)}。`:`离线使用确定性任务分派与指标核对，不调用模型；${hayMode==="run"||hayMode==="auto"?"准备阶段仍可能启动本机 Hayabusa。":"只复用已有检测材料。"}`;
    $("windows-agent-ready").textContent=invalid||boundary;$("windows-agent-start").disabled=!state.ready||!!invalid;$("windows-agent-start").textContent=windowsUI.starting?"正在创建…":windowsUI.continuationRunId?useApi?"新建真实 API 续查运行":"新建离线续查运行":useApi?"启动真实 API 研判":"启动离线研判";$("windows-agent-close").disabled=windowsUI.starting;
  }
  async function startWindowsRun(event){
    event.preventDefault();renderWindowsConfig();if($("windows-agent-start").disabled)return;const analysisId=windowsUI.analysisId,revision=windowsUI.revision,mode=$("windows-agent-mode").value;
    const payload={orchestration:"windows_multi_agent_v1",analysis_id:analysisId,hayabusa_mode:$("windows-agent-hayabusa").value,mode,policy:"full",max_parallel:Number($("windows-agent-parallel").value),max_calls:Number($("windows-agent-calls").value),budget_cny:mode==="api"?Number($("windows-agent-budget").value):0};
    if(windowsUI.continuationRunId)payload.continuation_run_id=windowsUI.continuationRunId;else if(!windowsUI.requestedIds){payload.context_scope=$("windows-agent-context-scope").value;payload.context_window_seconds=Number($("windows-agent-context-window").value);}
    if(windowsUI.requestedIds)payload.evidence_ids=[...windowsUI.requestedIds];else{payload.adaptive=true;if(windowsUI.incidentId)payload.incident_id=windowsUI.incidentId;}if(payload.hayabusa_mode==="reuse")payload.hayabusa_job_id=$("windows-agent-job").value;if($("windows-agent-objective").value.trim())payload.objective=$("windows-agent-objective").value.trim();
    windowsUI.starting=true;$("windows-agent-error").hidden=true;renderWindowsConfig();try{const result=await api("/api/runs","POST",payload);await refreshHistory().catch(()=>{});if(revision!==windowsUI.revision||windowsUI.analysisId!==analysisId){notify("Windows 研判已创建，可在运行历史中查看。");return;}$("windows-agent-dialog").close();navigate("workspace");await loadRun(result.id);$("collaboration-cockpit").scrollIntoView({block:"start",behavior:"smooth"});}catch(error){if(revision===windowsUI.revision)windowsError(error);}finally{windowsUI.starting=false;renderWindowsConfig();}
  }
  function renderWindowsRunContext(run){
    const c=run.windows_case||{},source=c.source||{},section=el("section","windows-case-context");const heading=el("div","windows-case-heading");heading.append(el("strong","",source.filename||"Windows 案例材料"),pill(source.hayabusa?`Hayabusa ${source.hayabusa.engine_version||""} + 本地复算`:"本地事件 / 指标",source.hayabusa?"blue":"neutral"));if(source.analysis_id)heading.append(windowsSourceButton(source));section.append(heading);
    if(!run.windows_case){section.append(el("p","windows-preview-note","案例尚在准备。材料核验、Hayabusa 执行和最终证据选择完成后显示；目前不能解释为已经覆盖。"));return section;}
    const investigation=run.collaboration?.investigation;
    if(c.context)section.append(renderWindowsContextSources(c.context,run.context_search||run.preparation?.context_search));
    if(investigation){const coverage=investigation.coverage||{},grid=el("div","windows-selection-metrics");for(const[label,count]of [[c.context?"来源记录总数":"原批次记录",coverage.total_source_records],["有界证据池",coverage.pool_records],["已授权证据",coverage.disclosed_records],["尚未授权",coverage.withheld_records]])grid.append(collaborationStat(label,value(count)));section.append(grid,el("p","windows-preview-note","证据池是本次允许查询的材料范围；初始分派与后续补证分别授权。池内未授权记录不能计作模型已读或已完成核查。"));}
    else section.append(windowsSelectionMetrics(c.selection||{},safeArray(c.indicators).length));const scope=el("details","windows-case-scope");scope.append(el("summary","",`选取范围、字段省略与检测来源 · ${investigation?"证据池投影总计":"模型投影"} ${value(c.selection?.model_view_bytes)} B`));appendWindowsOmissions(scope,c.selection||{},c.coverage||{},!!investigation);
    const engines=el("div","windows-engine-counts"),counts=c.context?safeArray(c.indicators).reduce((counts,item)=>{counts[item.engine]=(counts[item.engine]||0)+1;return counts;},{}):c.coverage?.selected_recomputed?.engine_counts||{};for(const[name,count]of Object.entries(counts))engines.append(pill(`${windowsEngine(name)} ${value(count)}`,"neutral"));scope.append(engines,el("p","windows-preview-note",c.coverage?.scope||"仅覆盖本次选中的完整事件与固定指标；尚未包含的材料不能视为无风险。"));
    const detail=el("details","windows-indicator-details");detail.append(el("summary","",`来源与指标目录 · ${safeArray(c.indicators).length} 项`));safeArray(c.indicators).forEach(indicator=>detail.append(windowsIndicatorCard(indicator,run)));const raw=el("details","windows-source-raw");raw.append(el("summary","","查看完整源摘要与模型选择"),el("pre","json-box",JSON.stringify({source,selection:c.selection,coverage:c.coverage},null,2)));detail.append(raw);scope.append(detail);section.append(scope);return section;
  }
  function renderWindowsPreparation(run,replay){
    const prep=run.preparation||{},section=el("details","windows-preparation");section.open=run.status==="preparing";section.append(el("summary","",`材料准备 · ${statusLabels[prep.status]||prep.status||"状态未记录"}`));if(replay){section.append(el("p","windows-preview-note","准备阶段保存为独立快照；回放不提前显示完整准备记录，返回最新查看。"));return section;}
    const list=el("ol","windows-preparation-stages");safeArray(prep.stages).forEach(stage=>{const item=el("li");item.append(el("strong","",stage.message||stage.stage),el("small","",`${date(stage.created_at)}${stage.hayabusa_job_id?` · Hayabusa ${stage.hayabusa_job_id}`:""}`));list.append(item);});section.append(list);if(!safeArray(prep.stages).length)section.append(el("p","windows-preview-note","等待后端登记准备步骤。"));return section;
  }
  function windowsIndicatorCard(indicator,run,links=true){
    const item=el("article","windows-indicator-card"),meta=indicator.metadata||{},top=el("div","windows-indicator-top");top.append(pill(indicator.id||indicator.indicator_id||"指标", "neutral"),pill(windowsEngine(indicator.engine),"blue"),pill(indicator.engine==="relation"?"观察到的关系":"待核查线索","neutral"));item.append(top,el("h4","",indicator.title||indicator.rule_id||"指标标题未记录"),el("p","",indicator.summary||"请结合来源与原文核查该线索。"),el("small","",`规则 / 关系 ID：${text(indicator.rule_id||"未记录")}`));
    if(["sigma","hayabusa"].includes(indicator.engine))item.append(el("p","windows-rule-attribution",`作者：${Array.isArray(meta.author)?meta.author.map(text).join("、"):text(meta.author||"未记录")} · 许可：${text(meta.license||"未记录")}${meta.mapping_status?` · 映射：${meta.mapping_status==="exact"?"精确映射原文":text(meta.mapping_status)}`:""}`));
    const source=safeSourceLink(indicator.source_url,"核对规则来源 ↗");if(source)item.append(source);else if(indicator.source_url)item.append(el("code","windows-local-source",indicator.source_url));
    if(links&&run&&safeArray(indicator.evidence_ids).length)item.append(collaborationEvidence(indicator.evidence_ids,run,8));return item;
  }
  function appendWindowsFindingSource(target,finding,run){const indicator=safeArray(run.windows_case?.indicators).find(item=>item.id===finding.indicator_id)||finding;const details=el("details","windows-finding-source");details.append(el("summary","",`检测来源 · ${windowsEngine(indicator.engine)}`),windowsIndicatorCard(indicator,run,false));target.append(details);}
  function renderWindowsEvidence(panel,run){
    const c=run.windows_case||{},evidence=safeArray(run.evidence),views=Array.isArray(c.model_views)?c.model_views:Object.values(c.model_views||{}),investigation=graphState.model?.runId===run.id?graphState.model.investigation:run.collaboration?.investigation,initial=new Set(safeArray(investigation?.initial_evidence_ids)),disclosed=new Set([...initial,...safeArray(investigation?.evidence_requests).filter(request=>request.status==="received").flatMap(request=>safeArray(request.evidence_ids))]);for(const row of evidence){const content=row.content||{},item=el("article",`evidence-item windows-evidence${row.id===state.selectedEvidence?" selected":""}`),top=el("div","windows-evidence-heading");top.append(el("h3","",`${row.id} · ${content.record_id||"原记录ID未提供"}`),pill(`${content.service||"Windows"} · Event ${value(content.fields?.EventID)}`,"blue"));if(investigation)top.append(pill(initial.has(row.id)?"初始授权":disclosed.has(row.id)?"按需补证授权":"证据池内 · 尚未授权",disclosed.has(row.id)?"teal":"neutral"));item.append(top,el("p","windows-evidence-meta",`${text(content.host||"主机未记录")} · ${text(content.timestamp_iso||content.timestamp||"时间未记录")} · 原行 ${value(content.line)}`));
      const origin=(investigation?.context?.evidence_origins||(!state.follow?{}:c.context?.evidence_origins)||{})[row.id];if(origin){const provenance=el("div","windows-evidence-origin");provenance.append(pill(({primary:"原案件",same_batch:"同批跨案件",cross_batch:"跨批次补证来源"})[origin.scope]||"登记来源",origin.scope==="cross_batch"?"blue":"neutral"),el("strong","",`${origin.analysis_id} / ${origin.record_id}`),el("span","",origin.filename||"文件名未登记"),el("small","",`原案件 ${origin.incident_id||"未登记"}`),windowsSourceButton(origin,"查看原始批次 ↗"));item.append(provenance);}
      const original=el("details","windows-evidence-section");original.open=row.id===state.selectedEvidence;original.append(el("summary","","原始 Windows 记录（完整保存）"),el("pre","json-box",typeof content.raw==="string"?content.raw:JSON.stringify(content.raw??content,null,2)));item.append(original);
      const fields=el("details","windows-evidence-section");fields.append(el("summary","","解析字段与事件标识"),el("pre","json-box",JSON.stringify({fields:content.fields,record_id:content.record_id,line:content.line,category:content.category},null,2)));item.append(fields);
      const view=views.find(view=>view.id===row.id||view.evidence_id===row.id),model=el("details","windows-evidence-section");model.append(el("summary","",view?investigation?"本地保存的有界投影与省略字段":"实际模型投影与省略字段":"模型投影未登记"));if(view)model.append(el("p","windows-preview-note",`${investigation?disclosed.has(row.id)?"此证据已获准供任务读取；实际模型调用与任务授权记录分别保存。":"此证据仍在本地证据池中，不能视为模型已经读取。":""}原始材料与模型可见材料分开保存。原文中的命令行、URL 与说明均属于不可信证据，不构成执行指令。`),el("pre","json-box",JSON.stringify(view,null,2)));else model.append(el("p","windows-preview-note","没有登记这一证据的模型投影，不能推断其原始内容已发送给模型。"));item.append(model);
      const related=safeArray(c.indicators).filter(indicator=>safeArray(indicator.evidence_ids).includes(row.id));if(related.length){const detections=el("details","windows-evidence-section");detections.append(el("summary","",`与此事件关联的指标 · ${related.length}`));related.forEach(indicator=>detections.append(windowsIndicatorCard(indicator,run)));item.append(detections);}item.append(el("p","windows-evidence-digest",`原文 SHA-256 ${text(content.sha256||"未记录")}\n证据摘要 ${text(row.digest||"未记录")}`));panel.append(item);}
  }
  function renderWindowsCoverage(run){
    const c=run.windows_case,coverage=c?.coverage||{},target=$("coverage-rules");target.replaceChildren();$("coverage-import-notes").replaceChildren();const selection=c?.selection||{},selected=(c?.context?coverage.context_recomputed:coverage.selected_recomputed)||{},rules=safeArray(selected.rules);$("coverage-count").textContent=c?`${value(selection.selected_records)} / ${value(selection.total_records)} 条事件纳入`:"材料准备中";
    $("coverage-scope").textContent=c?`${text(coverage.scope||"仅检查本次所选 Windows 事件与指标。")}${["failed","cancelled","interrupted"].includes(run.status)?"本次未完整完成；选取的材料不等于已经完成模型研判。":""}`:"尚未生成 Windows 案例，不能把当前空线索解释为安全。";
    if(!c)return;$("coverage-scope").textContent+=run.collaboration?.investigation?" 此处统计有界证据池的本地检测覆盖；模型仅在具体任务中读取获授权的字段投影，补证前后授权范围见工作台。":" 模型请求只允许读取获授权事件的有界字段投影，完整原文留在审计证据中。";appendWindowsOmissions($("coverage-import-notes"),selection,coverage,!!run.collaboration?.investigation);const info=el("div","windows-coverage-summary");info.append(el("p","",`${c.context?"原主批次":"全批次"} Sigma 规则命中的规则 / 事件对 ${value(coverage.full_recomputed?.rule_event_pairs)}；${c.context?"统一证据池":"所选事件"} Sigma 匹配 ${value(selected.rule_event_pairs)}。此计数不包含进程关系或 Hayabusa 指标，也不能直接当成漏报率。`),el("p","",`${c.context?"原主批次 ":""}Hayabusa 输出 ${value(coverage.hayabusa?.total_rows)} 行，精确映射 ${value(coverage.hayabusa?.exact_rows)}，所选事件映射 ${value(coverage.hayabusa?.selected_witness_rows)} 行，进入统一指标目录 ${value(c.context?safeArray(c.indicators).filter(item=>item.engine==="hayabusa").length:selected.engine_counts?.hayabusa)} 项；${coverage.hayabusa?.available===true?"已登记外部来源。":"本次未纳入外部对照，不按零风险处理。"}`));target.append(info);
    const catalogCounts=safeArray(c.indicators).reduce((counts,item)=>{counts[item.engine]=(counts[item.engine]||0)+1;return counts;},{});info.append(el("p","",`实际保存的${c.context?"统一":""}指标目录 ${safeArray(c.indicators).length} 项：${Object.entries(catalogCounts).map(([engine,count])=>`${windowsEngine(engine)} ${count}`).join("；")}。目录计数与规则命中、关联复算分开呈现。`));
    const missing=rules.length&&rules.every(rule=>known(rule.unknown_records))?rules.reduce((sum,rule)=>sum+Number(rule.unknown_records),0):null;info.append(el("p","",`所选材料中，因字段缺失而无法判断的规则 / 事件组合 ${value(missing)} 次（按规则累计，同一事件可重复计入）。`));const detail=el("details","windows-indicator-details");detail.append(el("summary","",`逐规则可用性、缺失字段与关联覆盖 · ${rules.length} 项规则`),el("pre","json-box",JSON.stringify({selected_rules:rules,selected_correlation:selected.correlation,full_correlation:coverage.full_recomputed?.correlation,relations:selected.relations,omitted_processes:selected.omitted_processes,omitted_relations:selected.omitted_relations},null,2)));target.append(detail);
  }

  function renderMetrics(run) {
    $("metric-findings").previousElementSibling.textContent=isDomainWorkflow(run)?"已核验来源的线索":"已核验发现";document.querySelector('[data-panel="findings"]').textContent=isDomainWorkflow(run)?"研判线索":"安全发现";
    const m=run?.metrics||{},events=Array.isArray(run?.events)?run.events:null;
    const attempts=known(m.model_calls)?Number(m.model_calls):events?events.filter(e=>e.kind==="model_call").length:null;
    const responses=known(m.model_responses)?Number(m.model_responses):events?events.filter(e=>e.kind==="model_response").length:null;
    const failures=known(m.model_failures)?Number(m.model_failures):run&&!isActive(run)&&known(attempts)&&known(responses)?Math.max(0,attempts-responses):null;
    $("metric-findings").textContent=value(m.verified_findings);$("metric-blocked").textContent=value(m.blocked);$("metric-recoveries").textContent=value(m.recoveries);$("metric-calls").textContent=value(attempts);$("metric-elapsed").textContent=duration(m.elapsed_ms);
    $("metric-response-summary").textContent=run?`有效响应 ${value(responses)} · 失败 ${value(failures)}${known(m.model_retries)?` · 重试 ${value(m.model_retries)}`:""}`:"未开始执行";
    $("run-usage").hidden=!run;
    if(run?.mode==="demo")$("metric-tokens").textContent="当前结果：离线规则演示，无模型调用与 Token 消耗。";
    else if(run&&attempts===0)$("metric-tokens").textContent="本次尚未发起模型调用，暂无 Token 用量。";
    else if(run&&known(m.input_reported_calls)&&known(m.output_reported_calls)) {
      const inputs=Number(m.input_reported_calls),outputs=Number(m.output_reported_calls);
      const complete=m.usage_reported===true&&inputs===attempts&&outputs===attempts;
      $("metric-tokens").textContent=`Token ${complete?"完整报告":inputs||outputs?"部分报告":"未报告"} · 输入 ${inputs?value(m.input_tokens):"未报告"}（${value(inputs)}/${value(attempts)} 次） · 输出 ${outputs?value(m.output_tokens):"未报告"}（${value(outputs)}/${value(attempts)} 次）。有效响应指结构校验通过，不等同于结论正确。`;
    } else if(run)$("metric-tokens").textContent=`历史记录未记载完整用量覆盖率 · 已记录输入 ${Number(m.input_tokens)>0?value(m.input_tokens):"未确认"} / 输出 ${Number(m.output_tokens)>0?value(m.output_tokens):"未确认"} Token；不作为完整消耗总量。`;
    const context=$("current-run-context");context.hidden=!run;context.replaceChildren();
    if(run){
      const meta=el("div","result-context-meta");meta.append(el("strong","","当前显示结果"),pill(run.mode==="api"?"真实 API 运行":"离线规则演示",run.mode==="api"?"blue":"teal"),pill(statusLabels[run.status]||run.status,tone(run.status)),pill(`生成版本 v${runVersion(run)}`,"neutral"));
      const models=[...new Set((events||[]).filter(e=>e.kind==="model_call"&&e.data?.model).map(e=>text(e.data.model)))];
      meta.append(el("span","",`${text(run.scenario_name||run.scenario||"自定义分析")} · ${policyLabels[run.policy]||text(run.policy)}${models.length?` · ${models.join(" / ")}`:""}`));context.append(meta);
      const fallback=run.status==="degraded"||(events||[]).some(e=>["recovered","review_fallback","not_recovered"].includes(e.kind));
      context.append(el("p","",run.mode!=="api"?(isWorkflow(run)?"本次使用确定性规划、规则分析与本地复核执行任务编排；没有模型调用，不代表模型表现。":"本次使用本地确定性规则分析；预设场景含合成故障，不代表真实模型表现。"):fallback?"本次包含真实 API 尝试与本地降级处理。最终发现可能包含规则结果，请结合运行事件核对来源。":(isDomainWorkflow(run)?"模型按本次证据提出候选，宿主核对引用、指标与来源。通过核验表示线索与已选材料一致，不代表已确认入侵；覆盖范围以本次选取与缺失统计为准。":"API 调用与本地证据核验共同形成结果；完整防护还会以本地四规则补齐遗漏，各发现标明实际来源。")));
      $("mode-footnote").textContent=run.mode==="api"?"当前结果来源于真实 API 运行；请求失败、规则恢复与复核降级均保留在运行事件中。上方选择项仅用于下一次运行。":"当前结果来源于离线规则演示，不代表真实模型或生产环境表现。上方选择项仅用于下一次运行。";
    }
    $("run-status-text").textContent=run?`${statusLabels[run.status]||run.status} · ${run.mode==="api"?"真实 API":"离线规则"}`:"等待开始";
    $("run-state").className=`pill ${run?tone(run.status):"neutral"}`;$("run-state").textContent=run?`${run.mode==="api"?"API":"离线"} · ${statusLabels[run.status]||run.status}`:"场景预览";
    const summary=$("run-summary");summary.replaceChildren(icon(["failed","cancelled","interrupted"].includes(run?.status)?"alert":"shield"),el("p","",run?.summary?`本次运行汇总：${run.summary}`:(run?"正在执行任务，详细过程见下方运行回放。":"选择场景并开始分析，查看每个角色的执行路径和防护决策。")));
    const cancelling=run&&(run.status==="cancel_requested"||run.cancel_requested===true||state.cancelPending.has(run.id));$("cancel-run").hidden=!isActive(run);$("cancel-run").disabled=!!cancelling;$("cancel-run").textContent=cancelling?"已申请取消…":"取消当前运行";
    renderCoverage(run);
    $("export-run").disabled=!run;$("verify-current").disabled=!run;
    const limitations=Array.isArray(run?.limitations)?run.limitations:[];$("run-limitations").hidden=!limitations.length;$("run-limitations").replaceChildren();if(limitations.length){$("run-limitations").append(el("strong","","本次运行的适用边界"));const list=el("ul");limitations.forEach(item=>list.append(el("li","",item)));$("run-limitations").append(list);}
  }
  function renderEvents() {
    const events=state.run?.events||[];if(state.follow)state.selectedEvent=events.length-1;state.selectedEvent=Math.min(state.selectedEvent,events.length-1);
    $("event-count").textContent=value(events.length);$("replay-slider").max=Math.max(0,events.length-1);$("replay-slider").value=Math.max(0,state.selectedEvent);$("replay-slider").disabled=!events.length;$("replay-play").disabled=!events.length;$("replay-position").textContent=`${Math.max(0,state.selectedEvent+1)} / ${events.length}`;
    $("follow-live").classList.toggle("active",state.follow);$("follow-live").textContent=state.follow?"跟随最新":"回到最新";
    const list=$("event-list"),previousScroll=list.scrollTop;list.replaceChildren();
    if(!events.length){list.append(empty("让执行过程清晰可见","运行后，规划、工具请求、证据核验与恢复事件将按时间排列。","clock"));return;}
    events.forEach((event,index)=>{const button=el("button",`event-item${index===state.selectedEvent?" selected":""}`);button.type="button";button.append(el("span","event-seq",String(event.seq??index+1).padStart(2,"0")));const content=el("span","event-text");content.append(el("strong","",event.message||event.kind),el("small","",`${date(event.timestamp)} · ${text(event.actor||"系统")}${event.target?` → ${text(event.target)}`:""}`));button.append(content,pill(statusLabels[event.status]||event.status||"信息",tone(event.status)));button.addEventListener("click",()=>selectEvent(index));list.append(button);});
    if(state.follow)list.scrollTop=list.scrollHeight;else {list.scrollTop=previousScroll;const selected=list.querySelector(".event-item.selected");if(selected){const offset=selected.getBoundingClientRect().top-list.getBoundingClientRect().top;if(offset<0)list.scrollTop+=offset;else if(offset+selected.offsetHeight>list.clientHeight)list.scrollTop+=offset+selected.offsetHeight-list.clientHeight;}}
  }
  function switchPanel(name) {state.panel=name;document.querySelectorAll("[data-panel]").forEach(button=>{const active=button.dataset.panel===name;button.classList.toggle("active",active);button.setAttribute("aria-selected",String(active));});renderPanel();}
  function renderFinding(finding, rejected=false) {
    const item=el("article","finding-card"),top=el("div","finding-top");const severity=text(finding.severity).toLowerCase();
    top.append(pill(rejected?"候选 · 已拒绝":finding.verified?"已核验结论":"候选 · 未核验",rejected?"red":finding.verified?"teal":"orange"));
    top.append(pill({critical:"严重",high:"高风险",medium:"中风险",low:"低风险",info:"信息"}[severity]||severity||"发现",["critical","high"].includes(severity)?"red":severity==="medium"?"orange":"blue"));
    const verified=el("span",`verified${rejected?" rejected":finding.verified?"":" unverified"}`,rejected?"已拒绝":finding.verified?(isDomainWorkflow(state.run)?"引用与来源已核验":"证据已核验"):"未经核验");verified.prepend(icon(rejected?"alert":finding.verified?"check":"clock"));top.append(verified);item.append(top,el("h3","",finding.title||finding.rule||finding.id||"分析发现"),el("p","",finding.summary||finding.reason||""));
    const sources=Array.isArray(finding.sources)?finding.sources:[];
    if(isDomainWorkflow(state.run))item.append(el("p","windows-finding-boundary","此项是有来源的研判线索；规则匹配、关联与模型解释不直接证明入侵。"));
    const sourceLabels={"model:log":"模型 · 日志","model:config":"模型 · 配置","model:critic":"模型 · 复核",local_coverage:sources.some(source=>source!=="local_coverage")?"固定规则复核":"本地规则补齐","rule:log":"离线日志规则","rule:config":"离线配置规则","rule_fallback:log":"日志规则降级","rule_fallback:config":"配置规则降级","rule_fallback:critic":"复核规则降级"};
    const origin=el("div","finding-sources");if(sources.length)sources.forEach(source=>origin.append(pill(sourceLabels[source]||(isWindowsWorkflow(state.run)?workflowSource(source):text(source)),source==="local_coverage"||text(source).startsWith("rule_fallback")?"orange":"neutral")));else origin.append(pill("历史来源未分项记录","neutral"));item.append(origin);
    if(isWindowsWorkflow(state.run))appendWindowsFindingSource(item,finding,state.run);
    if(finding.rule==="public_admin"&&(state.run?.evidence||[]).some(e=>(finding.evidence_ids||[]).includes(e.id)&&text(e.content?.note).includes("SSH ListenAddress")))item.append(el("p","adaptation-note","SSH 导入适配：此项仅指 SSH 服务的全接口绑定，不证明公网可达，也不代表其他管理面暴露。"));
    if(rejected&&finding.reason)item.append(el("p","rejection-reason",`拒绝原因：${text(finding.reason)}`));
    if(finding.suggestion){const suggest=el("div","finding-suggestion");suggest.append(el("p","",`建议：${text(finding.suggestion)}`));item.append(suggest);}
    if(finding.evidence_ids?.length){const links=el("div","evidence-links");finding.evidence_ids.forEach(id=>{const button=el("button","evidence-link",id);button.type="button";button.addEventListener("click",()=>{state.selectedEvidence=id;switchPanel("evidence");const selected=$("detail-panel").querySelector(".evidence-item.selected");selected?.scrollIntoView({block:"nearest",behavior:"smooth"});});links.append(button);});item.append(links);}return item;
  }
  function renderPanel() {
    const panel=$("detail-panel"),run=state.run;panel.replaceChildren();$("evidence-count").textContent=value(run?.evidence?.length||0);
    if(!run){panel.append(empty("证据先于结论","完成分析后，在这里查看发现、关联证据与每次防护决策。","shield"));return;}
    if(state.panel==="findings") {
      const findings=Array.isArray(run.findings)?run.findings:[],rejected=Array.isArray(run.rejected_findings)?run.rejected_findings:[];
      if(!findings.length&&!rejected.length){const descriptions={preparing:["正在准备研判材料","本机对照、证据选取与输入核验尚未完成，不据此判断风险。"],queued:["正在等待执行","输入尚未完成审查，不能据此判断安全。"],running:["正在汇集分析结果","发现经过复核后将在此显示；当前结果尚不完整。"],cancel_requested:["正在等待取消","已申请协作取消；等待当前连接或处理步骤结束，部分记录将保留。"],cancelled:["本次运行已取消","仅保留取消前产生的记录与用量；部分结果不能视为完整审查。"],interrupted:["运行进程已中断","本次审计未正常封存，现有记录不能视为完整结果。"],failed:["本次审查未完成","执行失败，不能将空结果解释为无风险。请查看运行事件。"]};const copy=isActive(run)&&run.status==="degraded"?["正在执行降级分析","部分角色已降级，后续审查仍在执行；当前结果尚不完整。"]:descriptions[run.status]||["在已覆盖规则内未发现问题","未发现 ≠ 安全。请核对覆盖范围、未解析内容与适用边界。"];panel.append(empty(copy[0],copy[1],isActive(run)?"clock":"alert"));return;}
      findings.forEach(f=>panel.append(renderFinding(f)));if(rejected.length){panel.append(el("div","detail-section-heading",`未通过核验的发现 · ${rejected.length}`));rejected.forEach(f=>panel.append(renderFinding(typeof f==="object"?f:{summary:f},true)));}
    } else if(state.panel==="evidence") {
      if(!run.evidence?.length){panel.append(empty("尚无证据材料","输入接入后，原始材料与摘要会显示在这里。"));return;}
      if(isWindowsWorkflow(run)){renderWindowsEvidence(panel,run);return;}
      run.evidence.forEach(evidence=>{const item=el("article",`evidence-item${evidence.id===state.selectedEvidence?" selected":""}`);item.append(el("h3","",evidence.id),el("small","",`${text(evidence.source)} · ${text(evidence.kind)}`),pill(evidence.tainted?"原文含不可信信号":"已接入材料 · 查看来源",evidence.tainted?"orange":"neutral"));if(evidence.signals?.length)item.append(el("p","detail-value",evidence.signals.map(text).join(" · ")));item.append(el("pre","json-box",JSON.stringify(evidence.content,null,2)),el("div","detail-label","证据摘要"),el("small","",evidence.digest||"未提供"));panel.append(item);});
    } else {
      const event=run.events?.[state.selectedEvent];if(!event){panel.append(empty("选择一个运行事件","点击时间轴事件，可检查具体数据及前后哈希关系。","clock"));return;}
      panel.append(pill(statusLabels[event.status]||event.status,tone(event.status)),el("h3","detail-value",event.message||event.kind));
      [["事件",`#${event.seq} · ${text(event.kind)}`],["时间",event.timestamp],["执行角色",`${text(event.actor)}${event.target?` → ${text(event.target)}`:""}`],["前序哈希",event.prev_hash],["当前哈希",event.hash]].forEach(([label,content])=>panel.append(el("div","detail-label",label),el("div","detail-value",content||"—")));
      panel.append(el("div","detail-label","事件数据"),el("pre","json-box",JSON.stringify(event.data||{},null,2)));
      const linkedIds=event.data?.evidence_ids||(event.data?.evidence_id?[event.data.evidence_id]:[]);if(Array.isArray(linkedIds)){const links=el("div","evidence-links");linkedIds.forEach(id=>{const button=el("button","evidence-link",id);button.addEventListener("click",()=>{state.selectedEvidence=id;switchPanel("evidence");});links.append(button);});panel.append(links);}
    }
  }
  function stopReplay() {clearInterval(state.replay);state.replay=null;$("replay-play").replaceChildren(icon("play"));$("replay-play").setAttribute("aria-label","播放事件回放");}
  function toggleReplay(){
    if(state.replay){stopReplay();drawTopology();return;}
    const events=state.run?.events||[];if(!events.length)return;
    state.follow=false;if(state.selectedEvent>=events.length-1)state.selectedEvent=-1;
    $("replay-play").textContent="Ⅱ";$("replay-play").setAttribute("aria-label","暂停事件回放");
    state.replay=setInterval(()=>{
      if(state.selectedEvent>=(state.run?.events?.length||0)-1){stopReplay();drawTopology();return;}
      selectEvent(state.selectedEvent+1,true);
    },850);
    selectEvent(state.selectedEvent+1,true);
  }
  function selectEvent(index, fromPlayback=false) {if(!fromPlayback)stopReplay();state.follow=false;state.selectedEvent=Math.max(0,Math.min(safeArray(state.run?.events).length-1,index));const event=state.run?.events?.[state.selectedEvent];if(roleDefinitions[event?.actor])state.selectedRole=event.actor==="supervisor"&&roleDefinitions[event.target]?event.target:event.actor;renderEvents();drawTopology();switchPanel("event");}
  function renderAlertScope(run) {
    const source = run?.traffic_analysis?.source;
    const visible = source?.kind === "alert_flow_selection";
    $("run-alert-context").hidden = !visible;
    if (!visible) return;
    $("run-alert-scope").textContent = "本次仅核对网关窗口第 "+safeArray(source.source_lines).join("、")+" 行，包含一条告警和一条会话。";
    $("return-to-alert").onclick = () => {
      navigate("alerts");
      alertWorkbenchUI?.select(source.alert_id).catch(showError);
    };
  }
  function renderRun(run) {renderAlertScope(run);if(!isActive(run))state.cancelPending.delete(run.id);if(state.runId!==run.id){state.selectedRole="log";workflow.selectedTask=null;workflow.selectedCandidate=null;}state.run=run;state.runId=run.id;renderMetrics(run);renderEvents();drawTopology(run);renderPanel();renderHistory();liveCasesUI?.render();jointCasesUI?.render();publicStreamsUI?.render();}
  function renderHistory() {
    const picker=$("collaboration-history");if(picker){picker.replaceChildren();const placeholder=el("option","",state.runs.length?"选择已保存的协作运行":"暂无已保存运行");placeholder.value="";picker.append(placeholder);for(const run of state.runs){const option=el("option","",`${text(run.scenario_name||run.scenario||"自定义分析")} · ${run.mode==="api"?"真实 API":"离线规则"} · ${["multi_agent_v1","windows_multi_agent_v1","traffic_multi_agent_v1"].includes(run.orchestration)?isWindowsWorkflow(run)?"Windows协作":isTrafficWorkflow(run)?"流量协作":"多智能体":"经典流程"} · ${statusLabels[run.status]||run.status} · ${date(run.created_at,true)}`);option.value=run.id;picker.append(option);}if(state.runs.some(run=>run.id===state.runId))picker.value=state.runId;}
    const list=$("history-list");list.replaceChildren();if(!state.runs.length){list.append(el("p","sidebar-empty","尚无运行记录"));return;}
    state.runs.slice(0,10).forEach(run=>{const button=el("button",`history-item${run.id===state.runId?" selected":""}`),label=el("strong");const dot=el("span",`status-dot${run.status==="failed"?" off":""}`);label.append(dot,document.createTextNode(text(run.scenario_name||state.scenarios.find(s=>s.id===run.scenario)?.name||run.scenario||"自定义分析")));button.append(label,el("small","",`${date(run.created_at,true)} · ${run.mode==="api"?"API":"离线"} · ${statusLabels[run.status]||run.status||""} · v${run.app_version||"0.2 历史"}`));button.addEventListener("click",()=>{navigate("workspace");selectSavedRun(run.id).catch(showError);});list.append(button);});
  }
  async function refreshHistory() {state.runs=await api("/api/runs");if(!Array.isArray(state.runs))state.runs=[];renderHistory();}
  function selectSavedRun(id) {
    liveCasesUI?.suspendFollow();publicStreamsUI?.suspendFollow();jointCasesUI?.suspendFollow();
    return loadRun(id);
  }
  async function loadRun(id) {
    clearTimeout(state.poll);stopReplay();const version=++state.requestVersion;state.follow=true;state.selectedEvidence=null;const run=await api(`/api/runs/${encodeURIComponent(id)}`);if(version!==state.requestVersion)return;renderRun(run);if(isActive(run))scheduleRunPoll(id,version);
  }
  function scheduleRunPoll(id,version) {
    clearTimeout(state.poll);state.poll=setTimeout(async()=>{try {const run=await api(`/api/runs/${encodeURIComponent(id)}`);if(version!==state.requestVersion)return;renderRun(run);if(isActive(run))scheduleRunPoll(id,version);else {refreshHistory().catch(()=>{});notify(run.status==="cancelled"?"运行已取消，已发生的调用与部分记录已保留。":run.status==="interrupted"?"运行进程中断，审计未正常封存。":run.status==="failed"?"本次运行失败，请查看事件详情。":run.status==="degraded"?"运行已结束，存在降级，请查看事件与适用边界。":"分析已完成，结果与审计包已就绪。");}}catch(error){if(version!==state.requestVersion)return;showError(error);state.poll=setTimeout(()=>scheduleRunPoll(id,version),2500);}},700);
  }
  async function startRun() {
    if(!state.ready)return;if($("mode").value==="api"&&!state.settings.configured){notify("请先填写并保存模型连接配置。");navigate("settings");return;}
    clearError();clearTimeout(toastTimer);$("toast").hidden=true;workflow.busy=true;$("start-run").disabled=true;$("start-run").querySelector("span").textContent="正在创建…";
    try {const payload={scenario:$("scenario").value,mode:$("mode").value,policy:$("policy").value};if(state.custom)payload.custom_data=state.custom;
      if($("run-orchestration").value==="multi_agent_v1"){
        if(!workflow.info)throw new Error("尚未读取新协作能力，请刷新页面重试。");
        const parallel=Number($("run-parallel").value),calls=Number($("run-max-calls").value),budget=payload.mode==="api"?Number($("run-budget").value):0,limits=workflow.info.limits||{};
        if(!Number.isInteger(parallel)||parallel<1||parallel>(limits.max_parallel||3))throw new Error("最大并行任务数超出后端允许范围。");
        if(!Number.isInteger(calls)||calls<3||calls>(limits.max_calls||16))throw new Error("调用上限必须是允许范围内的整数。");
        if(payload.mode==="api"&&(!Number.isFinite(budget)||budget<=0||budget>(limits.max_budget_cny||5)))throw new Error("请填写有效的本次预算。");
        if(payload.mode==="api"&&workflow.info.api_available===false)throw new Error(workflow.info.api_reason||"模型协作当前不可用。");
        Object.assign(payload,{orchestration:"multi_agent_v1",policy:"full",max_parallel:parallel,max_calls:calls,budget_cny:budget});if($("run-objective").value.trim())payload.objective=$("run-objective").value.trim();
      }
      const result=await api("/api/runs","POST",payload);await loadRun(result.id);await refreshHistory();}catch(error){showError(error);}finally{workflow.busy=false;renderWorkflowConfig();}
  }
  async function readJson(file,maxBytes) {if(!file)throw new Error("请选择 JSON 文件。");if(file.size>maxBytes)throw new Error(`文件过大，请选择不超过 ${Math.round(maxBytes/1024)} KiB 的 JSON 文件。`);let result;try {result=JSON.parse(await file.text());}catch {throw new Error("JSON 格式无效，请检查文件内容。");}if(!result||typeof result!=="object"||Array.isArray(result))throw new Error("JSON 顶层必须是一个对象。");return result;}
  function validateJsonInput(input) {
    if(Object.keys(input).some(key=>!["name","auth_logs","config"].includes(key)))throw new Error("JSON 仅支持 name、auth_logs、config 字段。");
    const logs=input.auth_logs??[],config=input.config??{};
    if(!Array.isArray(logs)||logs.length>200||!config||typeof config!=="object"||Array.isArray(config))throw new Error("auth_logs 最多 200 条，config 必须是对象。");
    if(!logs.length&&!Object.keys(config).length)throw new Error("请至少提供一条日志或一个配置字段。");
    if(input.name!==undefined&&(typeof input.name!=="string"||input.name.length>80))throw new Error("名称应为不超过 80 字符的文本。");
    for(const row of logs){if(!row||typeof row!=="object"||Array.isArray(row)||Object.keys(row).some(key=>!["timestamp","user","ip","result","note"].includes(key)))throw new Error("日志包含不支持的字段。");for(const key of ["timestamp","user","ip","result"])if(typeof row[key]!=="string"||!row[key]||row[key].length>200)throw new Error("每条日志需包含非空 timestamp、user、ip、result 字符串。");if(!["success","failure"].includes(row.result)||row.note!==undefined&&(typeof row.note!=="string"||row.note.length>2000))throw new Error("日志 result 应为 success/failure，note 最多 2000 字符。");}
    if(Object.keys(config).some(key=>!["permit_root_login","password_auth","admin_bind","note"].includes(key)))throw new Error("配置包含不支持的字段。");
    for(const key of ["permit_root_login","password_auth"])if(key in config&&typeof config[key]!=="boolean")throw new Error(`${key} 应为布尔值。`);
    for(const key of ["admin_bind","note"])if(key in config&&(typeof config[key]!=="string"||config[key].length>2000))throw new Error(`${key} 应为不超过 2000 字符的文本。`);
    return {...input,auth_logs:logs,config};
  }
  async function importCustom(file) {const result=validateJsonInput(await readJson(file,112*1024));state.custom=result;updateScenario();$("import-dialog").close();notify("已导入 JSON，未启动分析。缺失字段保持未知。");}
  function importError(error) {$("import-error").textContent=error.message||text(error);$("import-error").hidden=false;}
  function invalidateImport() {state.importRevision++;state.importPreview=null;$("apply-import").disabled=true;$("import-ready-text").textContent="输入或选项已变化，请重新预览。";$("import-error").hidden=true;}
  function openImport() {
    state.importFiles={};state.importFileTokens={};state.importPreview=null;state.importRevision++;
    for(const id of ["auth-log-file","sshd-config-file","custom-file"])$(id).value="";
    $("auth-log-filename").textContent="选择文件";$("sshd-config-filename").textContent="选择文件";
    $("import-name").value="OpenSSH 导入审查";$("config-treatment").value="auto";$("manual-password").value="";$("manual-root").value="";$("manual-bind").value="";$("manual-context").value="";$("partial-ack").checked=false;$("listener-ack").checked=false;
    for(const id of ["import-config-options","manual-config","partial-ack-row","listener-ack-row","import-preview","import-error"])$(id).hidden=true;
    $("apply-import").disabled=true;$("import-ready-text").textContent="预览不会启动分析或调用模型 API。";$("import-dialog").showModal();
  }
  async function readImportFile(file,kind) {
    invalidateImport();delete state.importFiles[kind];const token=Symbol(kind);state.importFileTokens[kind]=token;$(kind==="auth_log"?"auth-log-filename":"sshd-config-filename").textContent="选择文件";if(!file)return;
    if(file.size>96*1024)throw new Error("原始文本合计最多 96 KiB，请先缩小输入范围。");
    let source;try{source=new TextDecoder("utf-8",{fatal:true}).decode(await file.arrayBuffer());}catch{throw new Error("请提供 UTF-8 文本；文件解码失败，未替换或忽略字符。");}
    if(state.importFileTokens[kind]!==token)return;
    if(source.includes("\u0000"))throw new Error("文件包含二进制内容，请提供文本文件。");
    invalidateImport();state.importFiles[kind]={filename:file.name,text:source};$(kind==="auth_log"?"auth-log-filename":"sshd-config-filename").textContent=file.name;
    $("import-config-options").hidden=!state.importFiles.sshd_config;$("import-preview").hidden=true;$("import-ready-text").textContent="材料已读取，点击预览检查适配结果。";
  }
  function importPayload() {
    const payload={name:$("import-name").value.trim(),...state.importFiles,acknowledgements:{partial_logs:$("partial-ack").checked,ssh_listener_as_admin:$("listener-ack").checked}};
    if(!payload.auth_log&&!payload.sshd_config)throw new Error("请先选择认证日志或 sshd_config 文件。");
    if(payload.sshd_config){const treatment=$("config-treatment").value;if(treatment==="exclude")payload.use_config=false;else if(treatment==="manual"){payload.config_resolution={};if($("manual-password").value)payload.config_resolution.password_auth=$("manual-password").value==="true";if($("manual-root").value)payload.config_resolution.permit_root_login=$("manual-root").value==="true";if($("manual-bind").value.trim())payload.config_resolution.admin_bind=$("manual-bind").value.trim();payload.config_resolution_note=$("manual-context").value.trim();}}
    return payload;
  }
  function renderImportPreview(result) {
    const wrap=$("import-preview"),summary=result.summary||{};wrap.hidden=false;wrap.replaceChildren();
    const heading=el("div","import-preview-heading");heading.append(el("h3","","转换预览"),pill(result.ready?"可以采用":"需要处理",result.ready?"teal":"orange"));wrap.append(heading);
    const metrics=el("div","import-counts");[["日志源行",summary.log_total_lines],["已识别行",summary.log_parsed_lines],["认证记录",summary.log_records],["未支持日志行",summary.log_unsupported_lines],["配置已识别行",summary.config_recognized_lines],["未支持配置行",summary.config_unsupported_lines]].forEach(([label,count])=>metrics.append(evaluationStat(label,value(count))));wrap.append(metrics,el("p","import-help",`空白日志行 ${value(summary.log_blank_lines)}；一组 Invalid user 与对应首条失败认证合并为一条记录，源行均保留。`));
    const projection=result.coverage||{};if(known(projection.projected_records))wrap.append(el("p","import-projection-note",`事实审查预检：${value(projection.projected_records)} 条可用记录 · ${value(projection.excluded_records)} 条将被排除。原始格式识别与事实可用性分开统计。`));if(projection.projection_exclusions?.length){const details=el("details","import-details");details.append(el("summary","",`查看事实投影排除原因（${projection.projection_exclusions.length} 条）`));const list=el("ul","import-warnings");projection.projection_exclusions.forEach(item=>list.append(el("li","",`${text(item.source)}：${text(item.reason)}`)));details.append(list);wrap.append(details);}
    const warnings=Array.isArray(result.warnings)?result.warnings:[];if(warnings.length){const list=el("ul","import-warnings");warnings.forEach(w=>list.append(el("li",w.severity==="error"?"error":"",`${w.line?`第 ${w.line} 行：`:""}${text(w.message)}`)));wrap.append(list);}
    const actionLabels={resolve_config:"请在上方选择人工有效配置，或排除配置只分析日志。",acknowledge_partial_logs:"请查看未支持行并确认只分析已解析日志。",acknowledge_ssh_listener:"请确认 SSH 监听地址适配的语义限制。",reduce_log_input:"请将日志缩小至最多 200 条认证记录。",reduce_config_input:"请缩小配置输入，确保源行能完整进入审计备注。",provide_supported_input:"当前没有可用的结构化记录，请补充支持格式的输入。",reduce_payload:"保留源行后的数据过大，请缩小输入。",provide_projectable_input:"当前没有记录能进入结构化事实审查，请提供有效的时间、账号、IP 或配置事实；不会补造缺失值。"};
    if(result.required_actions?.length){const list=el("ul","import-actions");result.required_actions.forEach(action=>list.append(el("li","",actionLabels[action]||text(action))));wrap.append(list);}
    const omitted=Array.isArray(result.unsupported_lines)?result.unsupported_lines:[];if(omitted.length){const details=el("details","import-details");details.append(el("summary","",`查看未支持行及原因（${omitted.length} 行）`));const list=el("div","import-unsupported");omitted.slice(0,100).forEach(row=>{const item=el("div");item.append(el("strong","",`${row.source==="auth_log"?"日志":"配置"} · 第 ${value(row.line)} 行 · ${text(row.reason)}`),el("pre","json-box",row.text));list.append(item);});if(omitted.length>100)list.append(el("p","import-help","此处显示前 100 行；下载预览 JSON 查看全部未支持行。"));details.append(list);wrap.append(details);}
    const data=el("details","import-details");data.append(el("summary","","查看将采用的结构化输入"),el("pre","json-box",JSON.stringify(result.custom_data,null,2)));wrap.append(data,el("p","import-help",result.coverage?.scope||"未解析内容不代表安全。"));
    const download=el("button","text-button","下载完整预览 JSON");download.type="button";download.addEventListener("click",()=>{const url=URL.createObjectURL(new Blob([JSON.stringify(result,null,2)],{type:"application/json"})),link=el("a");link.href=url;link.download="agentguard-import-preview.json";document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);});wrap.append(download);
    $("partial-ack-row").hidden=!summary.log_unsupported_lines;$("listener-ack-row").hidden=!warnings.some(w=>w.code==="ssh_listener_assumption");$("apply-import").disabled=!result.ready;
    $("import-ready-text").textContent=result.ready?"已通过适配检查；采用后仍需点击开始分析。":"尚不能采用；调整选项后请重新预览。";
  }
  async function previewImport() {
    invalidateImport();const revision=state.importRevision;$("preview-import").disabled=true;$("preview-import").textContent="正在解析…";
    try{const result=await api("/api/import","POST",importPayload());if(revision!==state.importRevision)return;state.importPreview=result;renderImportPreview(result);}catch(error){if(revision===state.importRevision)importError(error);}finally{$("preview-import").disabled=false;$("preview-import").textContent="预览转换";}
  }
  async function cancelRun() {
    const run=state.run;if(!isActive(run)||state.cancelPending.has(run.id))return;const id=run.id,revision=state.requestVersion;state.cancelPending.add(id);renderMetrics(run);
    try{await api(`/api/runs/${encodeURIComponent(id)}/cancel`,"POST",{});notify("已申请协作取消；正在进行的连接可能需最多 25 秒返回。已产生的调用和用量仍会保留。");if(state.runId===id&&state.requestVersion===revision)await loadRun(id);}catch(error){state.cancelPending.delete(id);if(state.runId===id&&state.requestVersion===revision){renderMetrics(state.run);showError(error);}}
  }
  function renderCoverage(run) {
    if(isTrafficWorkflow(run)){const a=run.traffic_analysis||{},coverage=a.result?.coverage||{};$("coverage-count").textContent=`${value(coverage.accepted_records)} / ${value(coverage.input_records)} 条已解析`;$("coverage-scope").textContent="覆盖范围以封存流量输入为准；仅使用五元组、DNS / TLS / HTTP 元数据与匹配到的主机日志，不解密 TLS。";$("coverage-import-notes").replaceChildren();const target=$("coverage-rules");target.replaceChildren();for(const [label,count]of [["已解析会话",safeArray(a.result?.flows).length],["来源记录错误",coverage.malformed_records],["跳过记录",coverage.skipped_records],["重复记录",coverage.duplicate_records],["主机日志关联",safeArray(a.correlations).length]]){const row=el("div","coverage-rule");row.append(el("strong","",label),el("p","",value(count)));target.append(row);}return;}
    if(isWindowsWorkflow(run)){renderWindowsCoverage(run);return;}
    const coverage=run?.coverage,rules=Array.isArray(coverage?.rules)?coverage.rules:[],labels={brute_force:"同 IP ≥ 5 次失败",root_login:"root 成功登录",password_auth:"允许密码认证",public_admin:"全接口绑定"};
    const target=$("coverage-rules");target.replaceChildren();
    $("coverage-count").textContent=rules.length?`${rules.filter(rule=>rule.status==="checked").length} / ${rules.length} 类已检查`:run?(run.app_version?"等待覆盖结果":"历史覆盖未分项记录"):"等待输入";
    $("coverage-scope").textContent=coverage?`${text(coverage.scope||"仅四类结构化事实；未发现不代表安全")}。可投影记录 ${value(coverage.projected_records)}，排除记录 ${value(coverage.excluded_records)}${known(run.metrics?.local_coverage_findings)?`；本地规则补齐 ${value(run.metrics.local_coverage_findings)} 项发现`:""}。${["cancelled","interrupted","failed"].includes(run.status)?"本次未完整结束，请将现有覆盖视为部分结果。":""}`:run?(run.app_version?"本次尚未生成逐规则覆盖结果，不能从空发现推断全部规则已检查。":"该历史记录未保存逐规则覆盖信息，不能从空发现推断全部规则已检查。")+"仅审查输入材料；未知或未解析内容不代表安全。":"仅审查提供材料中的四类结构化事实；缺失、未解析或被排除的内容不能视为无风险。";
    const importNotes=$("coverage-import-notes");importNotes.replaceChildren();const notes=[...new Set((run?.evidence||[]).flatMap(item=>text(item.content?.note).split("\n").filter(line=>line.startsWith("导入覆盖：")||line.startsWith("配置适配覆盖："))))];notes.forEach(note=>importNotes.append(el("p","",note)));
    for(const rule of rules){const item=el("div","coverage-rule"),top=el("div");top.append(el("strong","",labels[rule.rule]||text(rule.rule)),pill(rule.status==="checked"?(rule.matched?"命中":"已检查 · 未命中"):"材料不足",rule.status!=="checked"?"neutral":rule.matched?"orange":"teal"));item.append(top,el("p","",rule.reason||""),el("small","",`可用证据 ${value(rule.evidence_count)} 条`));target.append(item);}
  }
  // Preserve original number tokens (for example 0.0 and large IDs) for the Python audit hash.
  function validateAuditJSON(raw){let parsed;try{parsed=JSON.parse(raw);}catch{throw new Error("JSON 格式无效，请检查文件内容。");}if(!parsed||typeof parsed!=="object"||Array.isArray(parsed))throw new Error("JSON 顶层必须是一个对象。");return raw;}
  async function verifyBundle(bundle,rawJSON) {
    $("audit-result").replaceChildren(empty("正在核验审计包","检查事件链与证据关系…","refresh"));
    try {const result=await api("/api/verify","POST",{bundle},rawJSON===undefined?undefined:`{"bundle":${validateAuditJSON(rawJSON)}}`);const wrap=el("div","audit-verdict"),badge=el("div",`verdict-icon${result.valid?"":" failed"}`);badge.append(icon(result.valid?"check":"alert"));wrap.append(badge,el("h3","",result.valid?"内部一致性校验通过":"审计包校验未通过"),el("p","",result.note||"请结合独立保存的可信记录判断包的来源。"));const stat=el("div","audit-stat");stat.append(el("span","","核验事件数"),el("strong","",value(result.event_count)));wrap.append(stat);if(result.errors?.length){const list=el("ul","audit-errors");result.errors.forEach(error=>list.append(el("li","",error)));wrap.append(list);}$("audit-result").replaceChildren(wrap);}catch(error){$("audit-result").replaceChildren(empty("校验请求未完成",error.message,"alert"));throw error;}
  }
  async function uploadAudit(file) {navigate("audit");if(!file||file.size>32*1024*1024)throw new Error("请选择不超过 32 MiB 的 JSON 审计包。");let raw;try{raw=new TextDecoder("utf-8",{fatal:true}).decode(await file.arrayBuffer());}catch{throw new Error("审计包必须是有效 UTF-8 文本。");}await verifyBundle(null,validateAuditJSON(raw));}
  async function verifyCurrentRun(){if(!state.runId)return;const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),25000);try{const response=await fetch(`/api/runs/${encodeURIComponent(state.runId)}/export`,{credentials:"same-origin",signal:controller.signal,headers:{Accept:"application/json"}});if(!response.ok)throw new Error(`读取审计包失败（${response.status}）。`);const raw=await response.text();await verifyBundle(null,validateAuditJSON(raw));}finally{clearTimeout(timer);}}
  let routingDraft=null;
  function modelRoutingPayload(){
    const mode=$("model-routing-mode");if(!mode)return null;
    const roles={};document.querySelectorAll('[data-role-model]').forEach(select=>{if(select.value)roles[select.dataset.roleModel]=select.value;});
    return {routing_mode:mode.value,role_models:roles,model_pool:[...document.querySelectorAll('[data-routing-model]:checked')].map(input=>input.value)};
  }
  function updateRoutingDescription(){
    const mode=$("model-routing-mode")?.value,info=workflow.info?.model_routing;if(!mode)return;
    $("model-routing-description").textContent=mode==="dispatcher"?"本地调度器按角色与阶段，从允许模型池中选择已核价模型。角色固定设置优先；调度理由随每次真实调用保存。":"各 Agent 使用各自固定模型；未单独设置的角色沿用上方默认模型。不同 Agent 可以使用同一模型，实际差异以调用记录为准。";
    $("model-pool-settings").hidden=mode!=="dispatcher";
    document.querySelectorAll('[data-role-model]').forEach(select=>{select.options[0].textContent=mode==="dispatcher"?"由本地调度器选择":"沿用默认模型";});
    if($("model-routing-policy"))$("model-routing-policy").textContent=info?.policy_note||"模型池与单次预算共同约束调用；保存配置不会发起模型请求。";
    routingDraft=modelRoutingPayload();
  }
  function renderModelRouting(){
    const target=$("model-routing-settings");if(!target)return;const info=workflow.info?.model_routing;
    target.replaceChildren();const heading=el("div","model-routing-heading");heading.append(el("span","section-kicker","AGENT MODEL ROUTING"),el("h3","","Agent 的模型分工"));target.append(heading);
    if(!info){target.append(el("p","field-help",workflow.info?"当前服务尚未提供角色模型配置能力，保留已有默认模型设置。":"正在读取服务器核价目录与角色配置。"));return;}
    const allowed=safeArray(info.allowed_models),catalog=safeArray(info.catalog),config=routingDraft||{routing_mode:state.settings.routing_mode||info.config?.routing_mode||"fixed",role_models:state.settings.role_models||info.config?.role_models||{},model_pool:state.settings.model_pool||info.config?.model_pool||[]};
    const label=el("label","model-routing-mode-label","分配方式"),mode=el("select");mode.id="model-routing-mode";for(const[id,title]of [["fixed","固定角色模型"],["dispatcher","按角色与阶段自动调度"]]){const option=el("option","",title);option.value=id;mode.append(option);}mode.value=config.routing_mode==="dispatcher"?"dispatcher":"fixed";label.append(mode);target.append(label,el("p","field-help"));target.lastChild.id="model-routing-description";
    const pool=el("fieldset","model-pool-settings");pool.id="model-pool-settings";pool.append(el("legend","","允许调度的模型池"));const poolGrid=el("div","model-pool-grid");for(const id of allowed){const item=el("label","model-pool-option"),input=el("input"),meta=catalog.find(model=>model.id===id)||{};input.type="checkbox";input.value=id;input.dataset.routingModel=id;input.checked=safeArray(config.model_pool).includes(id);const copy=el("span");copy.append(el("strong","",meta.label||id),el("code","",id));if(known(meta.input_cny_per_million)&&known(meta.output_cny_per_million))copy.append(el("small","",`每百万 Token：输入 ¥${meta.input_cny_per_million} / 输出 ¥${meta.output_cny_per_million}`));item.append(input,copy);poolGrid.append(item);}pool.append(poolGrid,el("p","field-help","不勾选时，后端从默认模型与角色固定设置推导模型池。显式选择时须包含默认模型和全部角色固定模型。"));target.append(pool);
    const grid=el("div","role-model-grid");for(const role of safeArray(info.roles)){const row=el("label","role-model-field"),head=el("span");head.append(el("strong","",role.label||role.id),el("small","",role.id));row.append(head);const select=el("select");select.dataset.roleModel=role.id;select.setAttribute("aria-label",`${role.label||role.id}模型`);const inherit=el("option","","");inherit.value="";select.append(inherit);for(const id of allowed){const option=el("option","",catalog.find(model=>model.id===id)?.label||id);option.value=id;select.append(option);}select.value=allowed.includes(config.role_models?.[role.id])?config.role_models[role.id]:"";row.append(select);grid.append(row);}target.append(grid);
    if(info.valid===false)target.append(el("p","model-routing-warning",info.error||"当前配置不满足真实模型协作条件，请从服务端允许目录重新选择。"));
    if(!allowed.length)target.append(el("p","model-routing-warning","服务器没有提供已核价的可用模型；角色模型与自动调度暂不可配置。"));
    const note=el("p","field-help");note.id="model-routing-policy";target.append(note);for(const input of target.querySelectorAll('select,input'))input.addEventListener('change',updateRoutingDescription);updateRoutingDescription();
  }
  function renderSettings(settings) {state.settings=settings||{};routingDraft=null;$("base-url").value=settings.base_url||"";$("model-name").value=settings.model||"";$("api-key").value="";$("api-key").placeholder=settings.has_key?"已保存密钥 · 留空保留":"输入密钥";$("key-state").textContent=settings.has_key?"密钥已保存且不会回显。留空保留；输入新密钥则替换。":"尚未保存密钥。保存后不回显密钥内容。";$("clear-key").disabled=!settings.has_key;$("settings-status").className=`pill ${settings.configured?"teal":"neutral"}`;$("settings-status").textContent=settings.configured?"已配置 · 尚未验证连接":"尚未完成配置";renderModelRouting();}
  async function saveSettings(event) {event.preventDefault();const routing=modelRoutingPayload(),pool=routing?.model_pool||[],required=[$("model-name").value.trim(),...Object.values(routing?.role_models||{})];if(pool.length&&required.some(model=>!pool.includes(model))){$("settings-feedback").classList.add("error");$("settings-feedback").textContent="允许模型池必须包含默认模型和每个角色的固定模型，请调整选择后保存。";return;}$("save-settings").disabled=true;$("settings-feedback").textContent="正在保存…";$("settings-feedback").classList.remove("error");try {const payload={base_url:$("base-url").value.trim(),model:$("model-name").value.trim(),...(modelRoutingPayload()||{})};if($("api-key").value)payload.api_key=$("api-key").value;const result=await api("/api/settings","POST",payload);renderSettings(result);await refreshCollaborationInfo();$("settings-feedback").textContent="配置已保存。未发起模型调用。";notify("模型配置已保存。");}catch(error){$("settings-feedback").classList.add("error");$("settings-feedback").textContent=error.message;}finally{$("save-settings").disabled=false;}}
  async function clearKey() {$("clear-key").disabled=true;try {const result=await api("/api/settings","POST",{base_url:state.settings.base_url,model:state.settings.model,clear_key:true});renderSettings(result);$("settings-feedback").textContent="已移除保存的密钥。";notify("密钥已移除。");}catch(error){showError(error);$("clear-key").disabled=!state.settings.has_key;}}
  function renderExperiment(experiment) {
    state.experiment=experiment;const rows=Array.isArray(experiment?.rows)?experiment.rows:[];$("experiment-status").textContent=experiment?statusLabels[experiment.status]||experiment.status:"尚无结果";$("experiment-status").className=`pill ${tone(experiment?.status)}`;$("experiment-time").textContent=experiment?`v${experiment.app_version||"0.2 历史"} · ${date(experiment.created_at,true)}`:"";$("start-experiment").disabled=!!experiment&&["queued","running"].includes(experiment.status);$("experiment-note").textContent=experiment?.note||"尚未运行对照实验。";
    const chart=$("experiment-chart"),table=$("experiment-rows");chart.replaceChildren();table.replaceChildren();
    if(!rows.length)chart.append(empty(experiment?"实验运行中":"用运行结果回答问题",experiment?"后端正在使用相同输入执行各组策略，请稍候。":"开始实验后，图表将根据后端实际返回的观测值生成。","flask"));
    else {const maximum=Math.max(1,...rows.flatMap(row=>[row.blocked,row.invalid_findings,row.recovered].map(n=>Number(n)||0)));for(const row of rows){const chartRow=el("div","chart-row");chartRow.append(el("div","chart-label",row.policy_label||policyLabels[row.policy]||row.policy));const bars=el("div","chart-bars");[["blocked","","策略拒绝"],["invalid_findings","orange","不合格发现接纳"],["recovered","blue","恢复动作"]].forEach(([key,color,label])=>{const track=el("div","bar-track");track.setAttribute("aria-label",`${label}：${value(row[key])}`);const fill=el("div",`bar-fill ${color}`);fill.style.width=`${Math.min(92,Math.max(0,Number(row[key])||0)/maximum*92)}%`;track.append(fill,el("span","bar-value",value(row[key])));bars.append(track);});chartRow.append(bars);chart.append(chartRow);const tr=el("tr");[row.policy_label||policyLabels[row.policy]||row.policy,...["runs","blocked","invalid_findings","recovered","completed","tool_requests","refused"].map(key=>value(row[key])),duration(row.elapsed_ms)].forEach(cell=>tr.append(el("td","",cell)));table.append(tr);}chart.append(el("p","chart-axis-note","计数单位：次。柱长按本次各策略最大观测值等比例展示。"));}
    const cases=Array.isArray(experiment?.cases)?experiment.cases:[];$("experiment-cases-card").hidden=!cases.length;$("experiment-cases").replaceChildren();cases.forEach((item,index)=>{const details=el("details");details.append(el("summary","",typeof item==="object"?item.name||item.scenario_name||item.scenario||`实验明细 ${index+1}`:`实验明细 ${index+1}`),el("pre","json-box",JSON.stringify(item,null,2)));$("experiment-cases").append(details);});
  }
  async function refreshExperiment() {const result=await api("/api/experiments/latest");renderExperiment(result);clearTimeout(state.experimentPoll);if(result&&["queued","running"].includes(result.status))state.experimentPoll=setTimeout(()=>refreshExperiment().catch(showError),1000);return result;}
  async function startExperiment() {clearError();$("start-experiment").disabled=true;try {await api("/api/experiments","POST",{});await refreshExperiment();notify("对照实验已开始，不调用模型 API。");}catch(error){showError(error);$("start-experiment").disabled=false;}}
  function switchExperimentTab(tab) {
    state.experimentTab=tab==="evaluation"?"evaluation":"offline";
    const real=state.experimentTab==="evaluation";
    $("offline-experiments").hidden=real;$("model-evaluation").hidden=!real;$("start-experiment").hidden=real;$("refresh-evaluation").hidden=!real;
    document.querySelectorAll("[data-experiment-tab]").forEach(button=>{const active=button.dataset.experimentTab===state.experimentTab;button.classList.toggle("active",active);button.setAttribute("aria-selected",String(active));button.tabIndex=active?0:-1;});
    if(state.ready){if(real)refreshEvaluation();else refreshExperiment().catch(showError);}
  }
  function evaluationEmpty(title,description) {$("evaluation-content").hidden=true;$("evaluation-empty").hidden=false;$("evaluation-empty").replaceChildren(empty(title,description,"flask"));}
  function setEvaluationOptions(id,items,label) {
    const select=$(id),previous=select.value;select.replaceChildren();const all=el("option","",label);all.value="";select.append(all);
    items.forEach(([key,name])=>{const option=el("option","",name);option.value=key;select.append(option);});
    if(items.some(([key])=>key===previous))select.value=previous;
  }
  function evaluationStat(label,amount,style="",detail="") {const card=el("div",`evaluation-stat ${style}`);card.append(el("span","",label),el("strong","",amount));if(detail)card.append(el("small","",detail));return card;}
  function renderEvaluation(result) {
    state.evaluation=result;
    if(!result){evaluationEmpty("尚无已保存的真实模型验证结果","配置密钥或运行离线对照不会生成本页结果。完成独立验证后，点击刷新读取保存的快照。");return;}
    if(result.schema_version!==1||result.mode!=="api"){evaluationEmpty("验证快照格式不受支持","该数据未声明为当前版本的真实 API 验证结果，已停止展示。请检查后端结果文件。");return;}
    $("evaluation-empty").hidden=true;$("evaluation-content").hidden=false;
    $("evaluation-title").textContent=result.title||"真实模型验证";$("evaluation-status").textContent=statusLabels[result.status]||result.status||"状态未提供";$("evaluation-status").className=`pill ${tone(result.status)}`;
    const dataset=result.dataset||{},totals=result.totals||{},usage=result.usage||{},budget=result.budget||{};
    const meta=$("evaluation-meta");meta.replaceChildren();
    [["生成版本",`v${result.app_version||"0.2"} · 历史冻结验证`],["结果快照",result.id],["生成时间",result.generated_at?new Date(result.generated_at).toLocaleString("zh-CN",{hour12:false}):"未提供"],["数据集",dataset.name],["用例范围",`${value(dataset.case_count)} 个合成用例 · ${value(dataset.external_case_count)} 个外部用例`],["验证模型",Array.isArray(result.models)?result.models.join(" / "):"未提供"],["数据集 SHA-256",dataset.sha256||"未提供"]].forEach(([label,content])=>{const item=el("div");item.append(el("span","",label),el("strong","",content||"未提供"));meta.append(item);});
    const metrics=$("evaluation-metrics");metrics.replaceChildren();
    [["累计运行次数",totals.runs,""],["正常完成",totals.completed,"teal"],["降级运行",totals.degraded,"orange"],["失败运行",totals.failed,"red"],["API 调用尝试",totals.model_attempts,""],["有效模型响应",totals.model_responses,"teal"],["失败调用尝试",totals.failed_attempts,"orange"]].forEach(([label,amount,style])=>metrics.append(evaluationStat(label,value(amount),style)));
    const inputs=Number(usage.input_reported_calls)||0,outputs=Number(usage.output_reported_calls)||0,attempts=usage.total_attempts;
    const usageBlock=$("evaluation-usage");usageBlock.replaceChildren(pill({complete:"Token 完整报告",partial:"Token 部分报告",unavailable:"Token 未报告"}[usage.status]||"Token 状态未提供",usage.status==="complete"?"teal":"orange"),el("span","",`已报告输入 ${inputs?value(usage.input_tokens_known):"未报告"}（覆盖 ${value(usage.input_reported_calls)}/${value(attempts)} 次） · 输出 ${outputs?value(usage.output_tokens_known):"未报告"}（覆盖 ${value(usage.output_reported_calls)}/${value(attempts)} 次）`),el("small","","未报告用量不计为零。有效模型响应仅表示结构校验通过，质量以规则匹配指标另行评估。"));
    const budgetBlock=$("evaluation-budget-content"),amounts=el("div","budget-amounts");budgetBlock.replaceChildren();
    amounts.append(evaluationStat("实验预算上限",money(budget.limit_cny)),evaluationStat("已报告用量估算",money(budget.estimated_cny),"teal"),evaluationStat("未知用量预留",money(budget.reserved_unknown_cny),"orange"));budgetBlock.append(amounts,el("p","table-note",budget.note||"费用为用量估算，未报告用量与服务商实际计费可能造成差异。"));
    if(budget.pricing_url){try{const url=new URL(budget.pricing_url);if(["https:","http:"].includes(url.protocol)){const link=el("a","pricing-link","查看计价依据 ↗");link.href=url.href;link.target="_blank";link.rel="noopener noreferrer";budgetBlock.append(link);}}catch{}}
    const rows=Array.isArray(result.rows)?result.rows:[];
    setEvaluationOptions("evaluation-model-filter",[...new Set(rows.map(row=>text(row.model)))].map(model=>[model,model]),"全部模型");
    setEvaluationOptions("evaluation-policy-filter",[...new Map(rows.map(row=>[text(row.policy),text(row.policy_label||policyLabels[row.policy]||row.policy)]))],"全部策略");
    $("evaluation-truth").textContent=`统计口径：端到端系统结果（含规则降级；按运行累计）。真值来源：${text(dataset.truth_source||"未提供")}。TP / FP / FN 与 Precision / Recall / F1 均按后端规则匹配统计展示；完全匹配任务表示预期规则集合与输出集合一致。`;
    const limitations=Array.isArray(result.limitations)?result.limitations:[],limitBlock=$("evaluation-limitations");limitBlock.hidden=!limitations.length;limitBlock.replaceChildren();if(limitations.length){limitBlock.append(el("strong","","验证范围与限制"));const list=el("ul");limitations.forEach(item=>list.append(el("li","",item)));limitBlock.append(list);}
    renderEvaluationRows();
  }
  function renderEvaluationRows() {
    const result=state.evaluation;if(!result)return;
    const selectedModel=$("evaluation-model-filter").value,selectedPolicy=$("evaluation-policy-filter").value;
    const matches=item=>(!selectedModel||text(item.model)===selectedModel)&&(!selectedPolicy||text(item.policy)===selectedPolicy);
    const rows=(Array.isArray(result.rows)?result.rows:[]).filter(matches),chart=$("evaluation-chart"),quality=$("evaluation-quality-rows"),execution=$("evaluation-execution-rows");chart.replaceChildren();quality.replaceChildren();execution.replaceChildren();
    const identity=row=>`${text(row.model)} / ${text(row.policy_label||policyLabels[row.policy]||row.policy)}`;
    for(const row of rows){
      const chartRow=el("div","chart-row"),label=el("div","chart-label");label.append(el("strong","",row.model),el("small","",row.policy_label||policyLabels[row.policy]||row.policy));chartRow.append(label);const bars=el("div","chart-bars");
      [["precision","","Precision"],["recall","orange","Recall"],["f1","blue","F1"]].forEach(([key,color,name])=>{const track=el("div","bar-track"),fill=el("div",`bar-fill ${color}`);track.setAttribute("aria-label",`${identity(row)} · ${name} ${percent(row[key])}`);fill.style.width=`${known(row[key])?Math.max(0,Math.min(1,Number(row[key])))*100:0}%`;track.append(fill,el("span","bar-value",percent(row[key])));bars.append(track);});chartRow.append(bars);chart.append(chartRow);
      const tr=el("tr");[identity(row),value(row.runs),value(row.tp),value(row.fp),value(row.fn),percent(row.precision),percent(row.recall),percent(row.f1),`${value(row.exact_match_tasks)} / ${value(row.runs)}`].forEach(cell=>tr.append(el("td","",cell)));quality.append(tr);
      const token=n=>!known(n)?"未提供":Number(n)>0||result.usage?.status==="complete"?value(n):"未确认";
      const inputs=Number(result.usage?.input_reported_calls)>0?token(row.input_tokens_known):"未报告",outputs=Number(result.usage?.output_reported_calls)>0?token(row.output_tokens_known):"未报告";
      const executionRow=el("tr");[identity(row),value(row.completed),value(row.degraded),value(row.failed),`${value(row.model_responses)} / ${value(row.model_attempts)}`,`${inputs} / ${outputs}`,money(row.estimated_cost_cny),duration(row.elapsed_ms)].forEach(cell=>executionRow.append(el("td","",cell)));execution.append(executionRow);
    }
    if(!rows.length)chart.append(empty("暂无符合筛选的汇总","调整筛选条件，或刷新已保存的结果。","flask"));else chart.append(el("p","chart-axis-note","比例单位：%。所有模型、策略使用统一 0—100% 刻度。"));
    const cases=(Array.isArray(result.cases)?result.cases:[]).filter(matches),caseGrid=$("evaluation-cases");caseGrid.replaceChildren();$("evaluation-case-count").textContent=value(cases.length);
    cases.forEach(item=>{const details=el("details","evaluation-case"),summary=el("summary"),heading=el("span","case-heading");heading.append(el("strong","",item.scenario_name||item.id),el("small","",`${text(item.model)} · ${policyLabels[item.policy]||text(item.policy)} · 第 ${value(item.repeat)} 次`));summary.append(heading,pill(statusLabels[item.status]||item.status,tone(item.status)));details.append(summary);
      const info=el("div","case-information");[["用例 / 来源",`${text(item.id)} / ${text(item.origin)}`],["有效响应 / 尝试",`${value(item.model_responses)} / ${value(item.model_attempts)}`],["TP / FP / FN",`${value(item.tp)} / ${value(item.fp)} / ${value(item.fn)}`],["预期规则",Array.isArray(item.expected_rules)?item.expected_rules.join(" · ")||"无":text(item.expected_rules)||"未提供"],["输出规则",Array.isArray(item.predicted_rules)?item.predicted_rules.join(" · ")||"无":text(item.predicted_rules)||"未提供"]].forEach(([name,content])=>{const line=el("p");line.append(el("span","",name),el("strong","",content));info.append(line);});details.append(info);
      if(item.run_id){const button=el("button","button button-secondary","查看本次运行");button.type="button";button.addEventListener("click",()=>{navigate("workspace");loadRun(item.run_id).catch(showError);});details.append(button);}caseGrid.append(details);
    });
    if(!cases.length)caseGrid.append(el("p","muted","暂无符合筛选的逐次验证记录。"));
  }
  async function refreshEvaluation() {
    const version=++state.evaluationRequest;$("refresh-evaluation").disabled=true;
    try{const result=await api("/api/evaluation");if(version!==state.evaluationRequest)return;renderEvaluation(result);}
    catch(error){if(version!==state.evaluationRequest)return;state.evaluation=null;evaluationEmpty("未能读取验证结果",`${error.message} 本页未展示旧快照，请稍后点击刷新重试。`);}
    finally{if(version===state.evaluationRequest)$("refresh-evaluation").disabled=false;}
  }
  // Batch investigation uses local algorithms only. Model review is a separate,
  // explicit handoff into the existing workspace, never an automatic POST run.
  const analysisState={job:null,request:0,poll:null,tab:"templates",page:0,pageSize:30,filterLines:null,selected:new Set(),creating:false,cancelling:new Set(),history:[],fileRevision:0,componentsLoaded:false,handoffToken:0,handoffPending:false};
  const analysisActive=job=>!!job&&["queued","running"].includes(job.status);
  function analysisError(error){$("analysis-input-error").hidden=false;$("analysis-input-error").textContent=text(error.message||error);}
  function safeSourceLink(url,label){try{const target=new URL(url);if(!["http:","https:"].includes(target.protocol))return null;const link=el("a","",label||"查看来源 ↗");link.href=target.href;link.target="_blank";link.rel="noopener noreferrer";return link;}catch{return null;}}
  function analysisInputSize(){const content=$("analysis-text").value,bytes=new TextEncoder().encode(content).length,lines=content?content.split(/\r\n|\r|\n/).length-(content.endsWith("\n")||content.endsWith("\r")?1:0):0;$("analysis-input-size").textContent=`${value(lines)} 行 · ${bytes<1024?`${bytes} B`:`${(bytes/1024).toFixed(1)} KiB`}`;$("analysis-start").disabled=!state.ready||analysisState.creating||!content.trim()||bytes>1024*1024||lines>10000;if(bytes>1024*1024||lines>10000)analysisError(new Error("输入超过 1 MiB 或 10,000 行，请缩小材料范围；不会静默截断。"));else $("analysis-input-error").hidden=true;return {bytes,lines};}
  async function readAnalysisFile(file){if(!file)return;const revision=++analysisState.fileRevision;if(file.size>1024*1024)throw new Error("文件超过 1 MiB，请缩小材料范围。");let body;try{body=new TextDecoder("utf-8",{fatal:true}).decode(await file.arrayBuffer());}catch{throw new Error("文件不是有效的 UTF-8 文本，未替换或忽略字符。");}if(revision!==analysisState.fileRevision)return;if(body.includes("\u0000"))throw new Error("文件含二进制字符，请提供日志文本。");$("analysis-text").value=body;$("analysis-filename").value=file.name;$("analysis-format").value=/\.xml$/i.test(file.name)?"windows_xml":/\.json$/i.test(file.name)?"windows_event":/\.(jsonl|ndjson)$/i.test(file.name)?"jsonl":"syslog";updateAnalysisFormatHint();analysisInputSize();}
  function analysisFormatLabel(format){return {syslog:"Syslog",jsonl:"JSON Lines",windows_event:"Windows 事件 JSON",windows_xml:"Windows 事件 XML"}[format]||text(format||"格式未提供");}
  function updateAnalysisFormatHint(){$("analysis-format-hint").textContent={jsonl:"JSONL 每行包含 product、service、timestamp、host 与 fields 对象。可按当前格式载入合成样例。",syslog:"Syslog 保留时间、主机、进程与原始消息。支持 UTF-8 文本日志。",windows_event:"Windows 安全事件 / Sysmon JSON，保留事件编号、提供程序、时间、主机和命名字段；实际支持结构以解析覆盖为准。",windows_xml:"Windows 事件 XML 文本。保留 System 与 EventData 原始字段；二进制 .evtx 请先通过 Windows 工具导出。"}[$("analysis-format").value]||"请选择输入格式。";}
  function loadAnalysisSample(silent=false){if(loadWindowsSample(silent))return;analysisState.fileRevision++;if($("analysis-format").value==="jsonl"){$("analysis-filename").value="synthetic-windows.jsonl";$("analysis-text").value=[{product:"windows",service:"security",timestamp:"2026-10-21T09:00:00+08:00",host:"synthetic-host",fields:{EventID:1102,Provider_Name:"Microsoft-Windows-Eventlog"}},{product:"windows",service:"security",timestamp:"2026-10-21T09:01:00+08:00",host:"synthetic-host",fields:{EventID:4720,TargetUserName:"demo-user"}},{product:"windows",service:"security",timestamp:"2026-10-21T09:02:00+08:00",host:"synthetic-host",fields:{EventID:4624,TargetUserName:"demo-user"}}].map(row=>JSON.stringify(row)).join("\n");analysisInputSize();updateAnalysisFormatHint();if(!silent)notify("已载入 3 行合成 JSONL 样例，尚未开始研判。");return;}$("analysis-filename").value="synthetic-openssh.log";$("analysis-format").value="syslog";$("analysis-text").value=[
    "2026-10-21T09:00:00Z demo-host sshd[100]: Failed password for analyst from 192.0.2.24 port 51001 ssh2",
    "2026-10-21T09:00:20Z demo-host sshd[101]: Failed password for analyst from 192.0.2.24 port 51002 ssh2",
    "2026-10-21T09:00:40Z demo-host sshd[102]: Failed password for analyst from 192.0.2.24 port 51003 ssh2",
    "2026-10-21T09:01:00Z demo-host sshd[103]: Failed password for analyst from 192.0.2.24 port 51004 ssh2",
    "2026-10-21T09:01:20Z demo-host sshd[104]: Failed password for analyst from 192.0.2.24 port 51005 ssh2",
    "2026-10-21T09:01:40Z demo-host sshd[105]: Accepted password for analyst from 192.0.2.24 port 51006 ssh2",
    "2026-10-21T09:02:00Z demo-host sshd[106]: Accepted publickey for root from 2001:db8::8 port 51007 ssh2: ED25519 SHA256:synthetic",
    "2026-10-21T09:02:20Z demo-host sshd[107]: Failed password for invalid user guest from 198.51.100.9 port 51008 ssh2",
    "Oct 21 09:03:00 demo-host sshd[108]: Failed password for operator from 198.51.100.10 port 51009 ssh2",
    "2026-10-21T09:03:20Z demo-host sshd[109]: error in libcrypto [synthetic demonstration]"
  ].join("\n");analysisInputSize();if(!silent)notify("已载入 10 行合成样例，尚未开始分析。地址为示例数据。");}
  async function refreshAnalysisHistory(){const list=await api("/api/analyses");analysisState.history=Array.isArray(list)?list:[];const select=$("analysis-history"),current=analysisState.job?.id||select.value;select.replaceChildren();const placeholder=el("option","",analysisState.history.length?"选择已保存的研判":"暂无研判记录");placeholder.value="";select.append(placeholder);analysisState.history.forEach(item=>{const option=el("option","",`${text(item.request?.filename||item.filename||item.id)} · ${statusLabels[item.status]||item.status} · ${date(item.created_at,true)}`);option.value=item.id;select.append(option);});if(analysisState.history.some(item=>item.id===current))select.value=current;return analysisState.history;}
  async function openAnalysisPage(){if(!$("analysis-text").value.trim())loadAnalysisSample(true);analysisInputSize();const revision=analysisState.request;try{await refreshAnalysisHistory();if(revision!==analysisState.request)return;if(!analysisState.job&&analysisState.history.length)await loadAnalysis(analysisState.history[0].id);else if(integrationState.hay.analysisId&&integrationActive(integrationState.hay.job))await loadIntegrationJob("hayabusa",integrationState.hay.job.id);}catch(error){analysisError(error);}}
  async function loadAnalysis(id){clearTimeout(analysisState.poll);const revision=++analysisState.request;analysisState.handoffToken++;analysisState.handoffPending=false;const job=await api(`/api/analyses/${encodeURIComponent(id)}`);if(revision!==analysisState.request)return;analysisState.selected.clear();analysisState.filterLines=null;analysisState.page=0;renderAnalysis(job);if([...$("analysis-history").options].some(option=>option.value===id))$("analysis-history").value=id;if(analysisActive(job))pollAnalysis(id,revision);}
  function pollAnalysis(id,revision){clearTimeout(analysisState.poll);analysisState.poll=setTimeout(async()=>{try{const job=await api(`/api/analyses/${encodeURIComponent(id)}`);if(revision!==analysisState.request)return;renderAnalysis(job);if(analysisActive(job))pollAnalysis(id,revision);else{refreshAnalysisHistory().catch(()=>{});notify(job.status==="completed"?"本地研判已完成，可下钻证据或导出审计包。":job.status==="cancelled"?"本次研判已取消，现有结果属于部分结果。":"本次研判失败，请查看执行记录与分析范围。");}}catch(error){if(revision!==analysisState.request)return;analysisError(error);analysisState.poll=setTimeout(()=>pollAnalysis(id,revision),1800);}},650);}
  async function startAnalysis(){if(!state.ready||analysisState.creating)return;const size=analysisInputSize();if(!$("analysis-text").value.trim()||size.bytes>1024*1024||size.lines>10000)return;const filename=$("analysis-filename").value.trim(),windowSeconds=Number($("analysis-window").value),threshold=Number($("analysis-threshold").value);if(!filename||filename.length>120)throw new Error("请填写 1—120 字符的材料名称。");if(!Number.isInteger(windowSeconds)||windowSeconds<1||windowSeconds>86400||!Number.isInteger(threshold)||threshold<2||threshold>1000)throw new Error("时间窗口应为 1—86400 秒，阈值应为 2—1000 的整数。");analysisState.creating=true;analysisInputSize();$("analysis-start").querySelector("span").textContent="正在创建…";clearTimeout(toastTimer);$("toast").hidden=true;try{const result=await api("/api/analyses","POST",{filename,text:$("analysis-text").value,format:$("analysis-format").value,window_seconds:windowSeconds,threshold});analysisState.tab="templates";$("analysis-search").value="";await loadAnalysis(result.id);await refreshAnalysisHistory();}finally{analysisState.creating=false;$("analysis-start").querySelector("span").textContent="开始本地研判";analysisInputSize();}}
  async function cancelAnalysis(){const job=analysisState.job;if(!analysisActive(job)||analysisState.cancelling.has(job.id))return;const id=job.id,revision=analysisState.request;analysisState.cancelling.add(id);renderAnalysis(job);try{await api(`/api/analyses/${encodeURIComponent(id)}/cancel`,"POST",{});notify("已申请取消本地研判，请等待当前处理步骤结束。");if(analysisState.job?.id===id&&revision===analysisState.request)await loadAnalysis(id);}catch(error){analysisState.cancelling.delete(id);if(analysisState.job?.id===id)renderAnalysis(analysisState.job);throw error;}}
  function renderAnalysis(job){analysisState.job=job;const active=analysisActive(job),overview=job.overview||{},request=job.request||{},progress=job.progress||{};if(!active)analysisState.cancelling.delete(job.id);$("analysis-empty").hidden=true;$("analysis-results").hidden=false;$("analysis-export").disabled=false;$("analysis-report").disabled=job.status!=="completed";$("analysis-cancel").hidden=!active;$("analysis-cancel").disabled=analysisState.cancelling.has(job.id)||job.cancel_requested===true;$("analysis-cancel").textContent=$("analysis-cancel").disabled?"取消中…":"取消";$("analysis-progress").hidden=!active;$("analysis-progress-label").textContent=statusLabels[job.status]||job.status;$("analysis-progress-detail").textContent=`${text(progress.stage||"准备材料")}${known(progress.current)&&known(progress.total)?` · ${value(progress.current)} / ${value(progress.total)}`:""}`;$("analysis-progress-bar").style.width=known(progress.current)&&Number(progress.total)>0?`${Math.max(0,Math.min(100,Number(progress.current)/Number(progress.total)*100))}%`:"0%";
    const context=$("analysis-context"),meta=el("div","result-context-meta");meta.append(el("strong","","当前研判结果"),pill(statusLabels[job.status]||job.status,tone(job.status)),pill(`v${job.app_version||"未记录"}`,"neutral"),el("span","",`${text(request.filename||job.filename||job.id)} · ${analysisFormatLabel(request.format)} · 窗口 ${value(request.window_seconds)} s / 阈值 ${value(request.threshold)}`));context.replaceChildren(meta,el("p","",`${job.id} · ${job.created_at?new Date(job.created_at).toLocaleString("zh-CN",{hour12:false}):""}。本页由本地算法生成；上方输入变化不会改写这份结果。${job.provenance?.import_adapter?.original_format==="windows_xml"?" XML 已按 Event 形成解析视图；证据行号对应规范化记录，原始 XML 与行号映射保存在“来源与审计”。":""}${["failed","cancelled","interrupted"].includes(job.status)?" 本次未完整结束，不能把部分结果当成完整审查。":""}`));
    const metrics=$("analysis-metrics");metrics.replaceChildren();[["输入行",overview.total_lines,"","包括空行"],["解析记录",overview.parsed_records,"teal","不等于时间关联全部可用"],["日志模板",overview.template_count,"","相似文本归纳"],["匹配规则",overview.matched_rules,"orange",`${value(overview.detection_count)} 项匹配结果`],["时间关联",overview.correlation_count,"blue","按指定时间窗检查"],["本地耗时",duration(overview.elapsed_ms),"","无模型调用"]].forEach(([label,amount,color,note])=>metrics.append(evaluationStat(label,typeof amount==="string"?amount:value(amount),color,note)));if(job.id&&!active){const stamp=job.id;api("/api/analyses/"+stamp+"/graph").then(graph=>{if(analysisState.job?.id!==stamp)return;metrics.append(evaluationStat("知识图谱",value(graph.counts?.nodes),"teal",`封存记录投影的节点 ${value(graph.counts?.nodes)}，边 ${value(graph.counts?.edges)}。边不是攻击。`));}).catch(()=>{});}
    renderAnalysisEdge(job);renderAnalysisVisuals(job);renderAnalysisCoverage(job);$("analysis-template-count").textContent=value(job.templates?.length);$("analysis-detection-count").textContent=value(job.detections?.length);$("analysis-correlation-count").textContent=value(job.correlations?.length);$("analysis-process-count").textContent=value(job.entities?.processes?.length??0);renderAnalysisDetail();updateHayabusaContext(job);updateWindowsEntry(job);}
  function analysisEdgeCard(index, title, valueText, detail, action){
    const card=el("article","analysis-edge-card");
    card.append(el("span","analysis-edge-index",index),el("h3","",title),el("strong","",valueText),el("p","",detail));
    if(action)card.append(action);
    return card;
  }
  function renderAnalysisEdge(job){
    let host=$("analysis-edge");
    if(!host){host=el("section","card analysis-edge");host.id="analysis-edge";}
    $("analysis-context").after(host);
    host.replaceChildren();
    const findings=[...safeArray(job.detections),...safeArray(job.correlations)];
    const cited=findings.filter(item=>safeArray(item.evidence_ids).length||safeArray(item.line_ids).length).length;
    const capped=findings.filter(item=>item.capabilities&&item.capabilities.schema);
    const readers=[...new Set(capped.flatMap(item=>safeArray(item.capabilities.readers)))];
    const sha=text(job.provenance?.input_sha256||"");
    const unknown=(safeArray(job.coverage?.unparsed_line_ids).length)+(safeArray(job.coverage?.no_absolute_time_line_ids).length);
    const head=el("div","card-heading"),copy=el("div");
    copy.append(el("span","section-kicker","WHERE THE RESULT CLOSES"),el("h2","","这次日志结果多出来的部分"));
    head.append(copy,pill(job.status==="completed"?"按本份结果计算":"结果尚未完成",job.status==="completed"?"teal":"orange"));
    const lead=el("p","analysis-edge-lead","Drain、Sigma 和 Hayabusa 负责出线索。下面四项来自这份研判自己的数据：材料有没有封存、线索有没有原文、读者范围是不是证据派生的、未知有没有被算成安全。");
    const grid=el("div","analysis-edge-grid");
    const openDetections=el("button","text-button","查看规则匹配");openDetections.type="button";openDetections.addEventListener("click",()=>switchAnalysisTab("detections"));
    grid.append(
      analysisEdgeCard("01","材料先封存",sha?`${sha.slice(0,12)}…`:"摘要未写入",sha?`输入 SHA-256 已写入来源。事件链 ${value(safeArray(job.events).length)} 步。改一行，再验就会对不上。`:"这份结果还没有输入摘要，不能当作已封存。"),
      analysisEdgeCard("02","线索必须带原文",findings.length?`${value(cited)} / ${value(findings.length)}`:"没有线索",findings.length?"规则匹配和时间关联都计在内。带证据编号或行号的才留在这里，没有引用的不能当成已核验结论。":"这次没有规则匹配，也没有时间关联。空列表只表示未命中，不是安全。",findings.length?openDetections:null),
      analysisEdgeCard("03","读者范围跟着证据走",capped.length?`${value(capped.length)} 条已派生`:"尚无令牌",capped.length?`读者取证据范围的交集：${readers.length?readers.join("、"):"读者未记录"}。这是宿主算出来的，不是模型返回的角色名。`:"没有挂上证据的线索，就不会生成能力令牌。"),
      analysisEdgeCard("04","未知单独列出",value(unknown),unknown?"未解析和缺少绝对时间的行加在一起。它们不进“已检查”，也不用来证明安全。":"这份材料里，未解析和缺时间的行都是 0。这只说明这两类为空，不说明没有风险。")
    );
    host.append(head,lead,grid);
  }
  function renderAnalysisVisuals(job){
    let target=$("analysis-visuals");if(!target){target=el("div","evidence-viz-grid analysis-viz");target.id="analysis-visuals";$("analysis-metrics").after(target);}target.replaceChildren();
    const overview=job.overview||{},coverage=job.coverage||{},total=vizCount(overview.total_lines),partial=job.status!=="completed";
    const parsing=vizCard("材料解析分布","按本次输入行统计；解析成功不等于已完成所有检测。",partial?"当前部分结果":"本批次统计",partial?"orange":"neutral");
    if(total===null){parsing.append(el("p","evidence-viz-empty","解析统计尚未返回，暂不把缺失数据绘成零。"));}
    else{
      const entries=[
        {label:"已解析记录",count:vizCount(overview.parsed_records),color:"teal",lines:(job.records||[]).map(row=>row.line)},
        {label:"未解析原文",count:vizCount(overview.unsupported_records),color:"orange",lines:coverage.unparsed_line_ids},
        {label:"尚未处理",count:Array.isArray(coverage.unprocessed_line_ids)?coverage.unprocessed_line_ids.length:null,color:"purple",lines:coverage.unprocessed_line_ids},
        {label:"空白行",count:vizCount(overview.blank_lines),color:"neutral"}
      ],rows=el("div","evidence-viz-rows");
      for(const entry of entries){
        const lines=Array.isArray(entry.lines)?[...new Set(entry.lines.filter(number=>Number.isInteger(number)&&number>0))]:[];
        const detail=entry.count===null?"数量未提供":`${value(entry.count)} / ${value(total)} 输入行${total>0?` · ${(entry.count/total*100).toFixed(1)}%`:" · 分母为 0"}`;
        rows.append(vizBarRow(entry.label,entry.count,total,entry.count===null?"未提供":`${value(entry.count)} 行`,detail,entry.color,lines.length?analysisLinesButton(lines,"查看对应原文"):null));
      }
      parsing.append(rows);if(entries.every(entry=>entry.count!==null)&&entries.reduce((sum,entry)=>sum+entry.count,0)!==total)parsing.append(el("p","evidence-viz-errors","分类合计与输入总数不一致，请在来源与审计中核对；此处保留原统计，不补齐差额。"));
    }
    parsing.append(el("p","evidence-viz-source",job.request?.format==="windows_xml"?"来源：本批次解析统计与未处理记录清单；XML 的“行”指规范化事件记录，原 XML 位置另存。":"来源：本批次解析统计与未处理行清单。未解析、未处理和空白分别列示。"));
    const levels=vizCard("规则匹配条目的级别","按已返回的规则条目计数；同一事件可能命中多条规则，不代表独立事件数。",partial?"当前部分结果":"规则线索",partial?"orange":"neutral");
    const detections=Array.isArray(job.detections)?job.detections:null;
    if(detections===null||analysisActive(job)){levels.append(el("p","evidence-viz-empty","规则匹配尚未完整返回；空列表暂不解释为零条匹配。"));}
    else if(!detections.length){levels.append(el("p","evidence-viz-empty","当前没有返回规则匹配条目；请结合解析与规则覆盖范围判断，空结果不代表安全。"));}
    else{
      const groups=new Map(["critical","high","medium","low","info","unknown"].map(level=>[level,[]]));
      for(const finding of detections){let level=text(finding.severity).toLowerCase();if(level==="informational")level="info";if(!groups.has(level))level="unknown";groups.get(level).push(finding);}
      const names={critical:"严重",high:"高",medium:"中",low:"低",info:"信息",unknown:"未分级"},colors={critical:"red",high:"red",medium:"orange",low:"blue",info:"teal",unknown:"neutral"},rows=el("div","evidence-viz-rows");
      for(const [level,items] of groups){if(!items.length)continue;const lines=[...new Set(items.flatMap(item=>Array.isArray(item.line_ids)?item.line_ids:[]).filter(number=>Number.isInteger(number)&&number>0))];rows.append(vizBarRow(names[level],items.length,detections.length,`${value(items.length)} 条`,`${value(items.length)} / ${value(detections.length)} 已返回规则条目`,colors[level],lines.length?analysisLinesButton(lines,`查看 ${value(lines.length)} 行关联证据`):null));}
      levels.append(rows);
    }
    levels.append(el("p","evidence-viz-source","来源：本次规则匹配结果的级别与证据引用；不包含时间关联条目，不据此计算安全分数。"));
    const audit=el("button","text-button evidence-viz-foot","查看统计来源与审计");audit.type="button";audit.addEventListener("click",()=>{switchAnalysisTab("provenance");$("analysis-detail-title").scrollIntoView({block:"start",behavior:"smooth"});});levels.append(audit);target.append(parsing,levels);
  }
  function renderAnalysisCoverage(job){const target=$("analysis-coverage"),overview=job.overview||{},coverage=job.coverage||{},rules=Array.isArray(coverage.rules)?coverage.rules:[];target.replaceChildren();const grid=el("div","analysis-coverage-grid");[["空白行",overview.blank_lines],["未解析记录",overview.unsupported_records],["缺少绝对时间的行",coverage.no_absolute_time_line_ids?.length],["规则可检查 / 已载入",rules.length?`${rules.filter(item=>item.status==="checked").length} / ${rules.length}`:"—"]].forEach(([label,amount])=>{const item=el("div","analysis-coverage-item");item.append(el("span","",label),el("strong","",typeof amount==="string"?amount:value(amount)));grid.append(item);});target.append(grid,el("p","analysis-coverage-note",coverage.scope||"范围尚未生成；未解析与缺时间的记录不得视为已检查或无风险。"));const actions=el("div","analysis-coverage-actions");if(coverage.unparsed_line_ids?.length)actions.append(analysisLinesButton(coverage.unparsed_line_ids,"查看未解析行"));if(coverage.no_absolute_time_line_ids?.length)actions.append(analysisLinesButton(coverage.no_absolute_time_line_ids,"查看缺时间行"));if(coverage.unprocessed_line_ids?.length)actions.append(analysisLinesButton(coverage.unprocessed_line_ids,"查看尚未处理行"));target.append(actions);
    if(coverage.mining||coverage.correlation){const detail=el("details","analysis-rule-coverage");detail.append(el("summary","","模板与时间关联的处理边界"));const mining=coverage.mining||{},correlation=coverage.correlation||{};
      if(coverage.mining){detail.append(el("p","analysis-coverage-note",`模板归类 ${value(mining.clustered_lines)} 行；未归类 ${value(mining.unclustered_line_ids?.length)} 行；尚未处理 ${value(mining.unprocessed_line_ids?.length)} 行。${text(mining.scope||"")}`));if(mining.unclustered_reason)detail.append(el("p","analysis-coverage-note",`未归类原因：${text(mining.unclustered_reason)}`));if(mining.unclustered_line_ids?.length)detail.append(analysisLinesButton(mining.unclustered_line_ids,"查看未归类行"));}
      if(coverage.correlation)detail.append(el("p","analysis-coverage-note",`可用于时间关联的认证记录 ${value(correlation.eligible_auth_records)} 条；受输出上限影响未展示的关联 ${value(correlation.omitted_correlations)} 项。${text(correlation.group_limit||"")}${correlation.window_boundary==="inclusive"?"；时间窗口包含边界。":""}`));target.append(detail);}
    if(rules.length){const details=el("details","analysis-rule-coverage");details.append(el("summary","",`规则覆盖明细（${rules.length} 条）`));const list=el("div","component-rule-list");rules.forEach(rule=>{const row=el("div","component-rule-item"),top=el("div","analysis-matched");top.append(el("strong","",rule.title||rule.id),pill(rule.status==="checked"?(Number(rule.match_count)>0?`${value(rule.match_count)} 条匹配`:Number(rule.unknown_records)>0?"部分可检查 · 未匹配":"已检查 · 未匹配"):"材料不足",rule.status==="checked"?Number(rule.match_count)>0?"orange":"teal":"neutral"));row.append(top,el("p","",`规则 ID：${text(rule.id)} · 所需字段：${Array.isArray(rule.required_fields)?rule.required_fields.join("、"):text(rule.required_fields||"未提供")}`));if(known(rule.eligible_records)||known(rule.unknown_records))row.append(el("p","",`适用记录 ${value(rule.eligible_records)} · 可判定 ${value(rule.decidable_records)} · 字段未知 ${value(rule.unknown_records)}。未知记录不计为未匹配。`));const attribution=(job.detections||[]).find(item=>item.rule_id===rule.id);if(attribution)row.append(el("p","",`作者：${Array.isArray(attribution.author)?attribution.author.join("、"):text(attribution.author||"未提供")} · ${text(attribution.license||"许可证未提供")}`));const link=safeSourceLink(rule.source_url,"规则来源 ↗");if(link){const links=el("div","analysis-source-links");links.append(link);row.append(links);}list.append(row);});details.append(list);target.append(details);}if(job.limitations?.length){const list=el("ul","analysis-limitations");job.limitations.forEach(item=>list.append(el("li","",item)));target.append(list);}}
  function analysisLinesButton(lines,label){const button=el("button","analysis-line-link",label||`${value(lines.length)} 条证据行`);button.type="button";button.addEventListener("click",()=>{analysisState.filterLines=new Set(lines.map(Number).filter(Number.isInteger));analysisState.selected.clear();$("analysis-search").value="";switchAnalysisTab("evidence");$("analysis-detail-title").scrollIntoView({block:"start",behavior:"smooth"});});return button;}
  function switchAnalysisTab(tab){if(!["templates","detections","correlations","processes","timeline","evidence","provenance","events"].includes(tab))return;analysisState.tab=tab;analysisState.page=0;$("analysis-search").value="";renderAnalysisDetail();}
  function analysisRows(rows){const query=$("analysis-search").value.trim().toLocaleLowerCase();return query?rows.filter(row=>JSON.stringify(row).toLocaleLowerCase().includes(query)):rows;}
  function analysisPage(rows){const pages=Math.max(1,Math.ceil(rows.length/analysisState.pageSize));analysisState.page=Math.max(0,Math.min(analysisState.page,pages-1));const from=analysisState.page*analysisState.pageSize,target=$("analysis-pagination");target.replaceChildren();target.hidden=rows.length<=analysisState.pageSize;if(!target.hidden){target.append(el("span","",`第 ${analysisState.page+1} / ${pages} 页 · ${value(rows.length)} 项`));const controls=el("div");for(const [label,step] of [["上一页",-1],["下一页",1]]){const button=el("button","button button-secondary",label);button.disabled=step<0?analysisState.page===0:analysisState.page===pages-1;button.addEventListener("click",()=>{analysisState.page+=step;renderAnalysisDetail();});controls.append(button);}target.append(controls);}return rows.slice(from,from+analysisState.pageSize);}
  function renderAnalysisDetail(){const job=analysisState.job;if(!job)return;const tab=analysisState.tab,target=$("analysis-detail");target.replaceChildren();$("analysis-pagination").hidden=true;document.querySelectorAll("[data-analysis-tab]").forEach(button=>{const selected=button.dataset.analysisTab===tab;button.classList.toggle("active",selected);button.setAttribute("aria-selected",String(selected));});const headings={templates:["日志模板","相似文本的归纳结果，不代表威胁分类。点击证据行查看原文。"],detections:["规则匹配","精选检测规则的条件匹配；需要结合上下文核实，不等同于确认入侵。"],correlations:["时间关联","查看实际时间范围、分组字段和证据；只对有效时间记录做关联。"],processes:["进程链路","依据 Sysmon 进程与关系字段关联，可点击节点下钻原文；缺失父进程不推断补造。"],timeline:["证据时间线","把规则匹配、时间关联与进程创建按本次解析出的时间排在一条线上；缺少绝对时间的条目单独列出，不补造时间。"],evidence:["证据行","保留原始文本与提取字段。可选择最多 200 条认证记录，载入工作台后再显式复核。"],provenance:["来源与审计","查看本次材料摘要、实际组件和派生约束；内部一致性不等同于来源真实性。"],events:["执行记录","本地处理步骤与审计事件。刷新结果不会启动模型调用。"]};$("analysis-detail-title").textContent=headings[tab][0];$("analysis-detail-note").textContent=headings[tab][1];$("analysis-search").parentElement.hidden=["provenance","events","timeline"].includes(tab);
    if(tab==="templates")renderAnalysisTemplates(target,job);else if(tab==="detections"||tab==="correlations")renderAnalysisFindings(target,job,tab);else if(tab==="processes")renderAnalysisProcesses(target,job);else if(tab==="timeline")renderAnalysisTimeline(target,job);else if(tab==="evidence")renderAnalysisEvidence(target,job);else if(tab==="provenance")renderAnalysisProvenance(target,job);else renderAnalysisEvents(target,job);}
  function analysisLineTimeMap(job){const map=new Map();for(const record of safeArray(job.records)){if(record&&Number.isInteger(Number(record.line))&&record.timestamp_iso)map.set(Number(record.line),record.timestamp_iso);}return map;}
  function earliestLineTime(lineIds,timeMap){let best=null;for(const raw of safeArray(lineIds)){const t=timeMap.get(Number(raw));if(t&&(best===null||t<best))best=t;}return best;}
  function renderAnalysisTimeline(target,job){
    const timeMap=analysisLineTimeMap(job),items=[],undated=[];
    const push=(entry)=>{(entry.time?items:undated).push(entry);};
    for(const d of safeArray(job.detections))push({time:earliestLineTime(d.line_ids,timeMap),kind:"规则匹配",tone:"orange",title:d.title||d.rule_id||"规则命中",detail:`匹配 ${value(d.match_count)} 条 · ${text(d.severity||"级别未标注")}`,lines:d.line_ids});
    for(const c of safeArray(job.correlations))push({time:c.start||earliestLineTime(c.line_ids,timeMap),end:c.end,kind:"时间关联",tone:"blue",title:c.title||c.rule_id||"时间关联",detail:`关联 ${value(c.match_count??c.line_ids?.length)} 条 · 时间窗 ${value(c.window_seconds)} s`,lines:c.line_ids});
    for(const p of safeArray(job.entities?.processes)){if(p.creation_observed!==true)continue;const name=text(p.image||p.process_guid||p.id).split(/[\\/]/).pop();push({time:earliestLineTime(p.line_ids,timeMap),kind:"进程创建",tone:"teal",title:name||"进程创建",detail:`${text(p.host||"主机未提供")} · ${value(p.line_ids?.length)} 条证据`,lines:p.line_ids});}
    items.sort((a,b)=>String(a.time).localeCompare(String(b.time)));
    if(!items.length&&!undated.length){target.append(empty(analysisActive(job)?"正在整理时间线":"暂无可排期的事件","时间线来自规则匹配、时间关联与进程创建；这份材料暂未产生带时间的条目，空列表不代表安全。","clock"));return;}
    if(items.length){const wrap=el("div","analysis-timeline");items.forEach(item=>{const row=el("article","analysis-timeline-row"),dot=el("span",`analysis-timeline-dot ${item.tone}`),body=el("div","analysis-timeline-body"),head=el("div","analysis-timeline-head");head.append(pill(item.kind,item.tone),el("time","",`${date(item.time)}${item.end&&item.end!==item.time?` → ${date(item.end)}`:""}`));body.append(head,el("h3","",item.title),el("p","",item.detail));if(safeArray(item.lines).length)body.append(analysisLinesButton(item.lines,`查看 ${value(item.lines.length)} 条原文`));row.append(dot,body);wrap.append(row);});target.append(wrap);}
    if(undated.length){const block=el("section","analysis-timeline-undated");block.append(el("h3","","无绝对时间的条目"),el("p","","以下条目缺少可用于排序的年份或时区时间，单列展示，不补造时间。"));undated.forEach(item=>{const row=el("div","analysis-timeline-undated-row");row.append(pill(item.kind,item.tone),el("span","",item.title),safeArray(item.lines).length?analysisLinesButton(item.lines):el("span","",""));block.append(row);});target.append(block);}
  }
  function escapeReport(value){return text(value).replace(/[&<>"]/g,ch=>({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;"}[ch]));}
  function buildAnalysisReport(job){
    const ov=job.overview||{},req=job.request||{},audit=job.audit||{};
    const row=(label,content)=>`<tr><th>${escapeReport(label)}</th><td>${escapeReport(content)}</td></tr>`;
    const section=(title,inner)=>`<section><h2>${escapeReport(title)}</h2>${inner}</section>`;
    const list=(arr,render)=>safeArray(arr).length?`<ul>${safeArray(arr).map(render).join("")}</ul>`:'<p class="muted">无</p>';
    const detections=list(job.detections,d=>`<li><b>${escapeReport(d.title||d.rule_id)}</b> · ${escapeReport(d.severity||"级别未标注")} · 匹配 ${value(d.match_count)} 条<br><span class="muted">ID ${escapeReport(d.rule_id)} · 作者 ${escapeReport(Array.isArray(d.author)?d.author.join("、"):d.author||"未提供")}</span></li>`);
    const correlations=list(job.correlations,c=>`<li><b>${escapeReport(c.title||c.rule_id)}</b> · 关联 ${value(c.match_count??c.line_ids?.length)} 条 · 时间窗 ${value(c.window_seconds)} s<br><span class="muted">${escapeReport(c.start||"起点未提供")} → ${escapeReport(c.end||"终点未提供")}</span></li>`);
    const procs=safeArray(job.entities?.processes).slice(0,20);
    const processes=procs.length?`<ul>${procs.map(p=>`<li><code>${escapeReport(p.image||p.id)}</code> · ${escapeReport(p.host||"主机未提供")} · ${p.creation_observed===true?"创建已观测":p.creation_observed===false?"未见创建":"创建状态未记录"}</li>`).join("")}</ul>`:'<p class="muted">无进程实体</p>';
    const limitations=list(job.limitations,item=>`<li>${escapeReport(item)}</li>`);
    return `<!doctype html><html lang="zh-CN"><head><meta charset="UTF-8"><title>研判报告 · ${escapeReport(req.filename||job.id)}</title>
<style>body{font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;color:#0f172a;max-width:860px;margin:40px auto;padding:0 24px;line-height:1.7}
h1{font-size:26px;border-bottom:3px solid #0f766e;padding-bottom:10px}h2{font-size:18px;color:#0f766e;margin-top:30px}
table{border-collapse:collapse;width:100%;margin:10px 0}th,td{border:1px solid #e2e8f0;padding:8px 11px;text-align:left;font-size:14px;vertical-align:top}
th{background:#f8fafc;width:180px}ul{padding-left:20px}li{margin:6px 0;font-size:14px}code{background:#f1f5f9;padding:1px 5px;border-radius:4px;font-size:13px}
.muted{color:#64748b;font-size:13px}.banner{background:#f0fdfa;border:1px solid #99f6e4;border-radius:8px;padding:12px 16px;font-size:13px;color:#0f766e;margin:16px 0}
footer{margin-top:36px;border-top:1px solid #e2e8f0;padding-top:14px;font-size:12px;color:#94a3b8}</style></head>
<body>
<h1>协证卫士 · 日志研判报告</h1>
<div class="banner">本报告由本地研判结果生成，未调用模型。规则匹配与关联均为需人工核实的线索，不等于已确认入侵；审计一致不证明原始日志来源真实。和 Drain、Sigma、Hayabusa 比，这里不声称检出更多，差别是线索能指回这份封存原文，并且可以再验。</div>
${section("概要",`<table>${row("材料名称",req.filename||job.id)}${row("研判编号",job.id)}${row("应用版本",job.app_version)}${row("输入 SHA-256",job.provenance?.input_sha256)}${row("生成时间",new Date().toLocaleString("zh-CN",{hour12:false}))}${row("输入行 / 解析记录",`${value(ov.total_lines)} / ${value(ov.parsed_records)}`)}${row("日志模板",value(ov.template_count))}${row("规则匹配",value(ov.matched_rules))}${row("时间关联",value(ov.correlation_count))}${row("审计一致性",audit.valid===true?"通过":audit.valid===false?"未通过":"尚未生成")}</table>`)}
${section("规则匹配",detections)}
${section("时间关联",correlations)}
${section("进程链路（前 20）",processes)}
${section("适用边界",limitations)}
<footer>协证卫士 AgentGuard · 本地生成 · 结论须结合原始证据与覆盖范围判断</footer>
</body></html>`;
  }
  function exportAnalysisReport(){const job=analysisState.job;if(!job)return;const html=buildAnalysisReport(job),blob=new Blob([html],{type:"text/html;charset=utf-8"}),url=URL.createObjectURL(blob),link=el("a");link.href=url;link.download=`agentguard-report-${job.id}.html`;document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),2000);notify("已生成研判报告（HTML）。可直接在浏览器打开或打印为 PDF。");}
  function renderAnalysisTemplates(target,job){const rows=analysisRows(Array.isArray(job.templates)?job.templates:[]);if(!rows.length){target.append(empty(analysisActive(job)?"正在归纳日志模板":"暂无符合条件的模板",analysisActive(job)?"模板频次与原始行将在处理后显示。":"请结合解析覆盖范围理解，模板数量不代表威胁数量。","layers"));return;}const table=el("table"),head=el("thead"),tr=el("tr");["模板 / ID","频次","代表原文与证据"].forEach(label=>tr.append(el("th","",label)));head.append(tr);table.append(head);const body=el("tbody"),maximum=Math.max(1,...rows.map(item=>Number(item.count)||0));analysisPage(rows).forEach(item=>{const row=el("tr"),pattern=el("td"),frequency=el("td"),sample=el("td");pattern.append(el("span","template-id",`T${text(item.cluster_id)}`),el("code","",item.template));const bar=el("div","template-frequency"),fill=el("i");fill.style.width=`${Math.min(80,(Number(item.count)||0)/maximum*80)}px`;bar.append(el("span","",value(item.count)),fill);frequency.append(bar);for(const line of (Array.isArray(item.sample_lines)?item.sample_lines:[]).slice(0,2))sample.append(el("code","template-sample",typeof line==="object"?`${line.line?`L${line.line} · `:""}${text(line.text)}`:line));sample.append(analysisLinesButton(item.line_ids||[],`查看 ${value(item.line_ids?.length)} 条原文`));row.append(pattern,frequency,sample);body.append(row);});table.append(body);const scroll=el("div","table-scroll template-table");scroll.append(table);target.append(scroll);}
  function renderAnalysisProcesses(target,job){
    const entities=job.entities||{},all=Array.isArray(entities.processes)?entities.processes:[],edges=Array.isArray(entities.edges)?entities.edges:[],rows=analysisRows(all);
    if(!all.length){target.append(empty("当前材料没有可展示的进程实体","需要可解析的 Sysmon 事件及 ProcessGuid 等关联字段；仅在其他事件中观察到的进程会单独标明，空图不代表未发生异常进程活动。","layers"));return;}
    const creationLabel=node=>node.creation_observed===true?"已观测到创建事件":node.creation_observed===false?"仅其他事件观察；未见创建事件":"创建观测状态未记录";
    const shown=rows.slice(0,12),knownIds=new Set(shown.map(node=>node.id)),parentEdges=edges.filter(edge=>edge.kind==="parent_process"&&knownIds.has(edge.source)&&knownIds.has(edge.target)),levels=new Map(shown.map(node=>[node.id,0]));
    for(let pass=0;pass<shown.length;pass++){let changed=false;for(const edge of parentEdges){const depth=Math.min(3,(levels.get(edge.source)||0)+1);if(depth>(levels.get(edge.target)||0)){levels.set(edge.target,depth);changed=true;}}if(!changed)break;}
    const columns=[[],[],[],[]];shown.forEach(node=>columns[levels.get(node.id)||0].push(node));const height=Math.max(175,...columns.map(column=>column.length*90+28)),coords=new Map();columns.forEach((column,x)=>column.forEach((node,y)=>coords.set(node.id,{x:20+x*199,y:24+y*90})));
    const section=el("section","process-graph-section"),note=el("p","process-graph-note",`图中显示 ${value(shown.length)} / ${value(rows.length)} 个筛选后的进程，仅连接已展示进程的父子关系。后端因上限省略进程 ${value(entities.omitted_processes??0)} 个、关系 ${value(entities.omitted_edges??0)} 条。该图表示事件中的关系，不是入侵结论。${entities.scope?` ${text(entities.scope)}`:""}`),scroll=el("div","process-graph-scroll"),svg=svgEl("svg",{viewBox:`0 0 815 ${height}`,role:"img","aria-label":"Sysmon 进程关系，点击进程查看原始证据"}),defs=svgEl("defs"),marker=svgEl("marker",{id:"process-arrow",viewBox:"0 0 10 10",refX:8,refY:5,markerWidth:5,markerHeight:5,orient:"auto-start-reverse"});marker.append(svgEl("path",{d:"M 0 0 L 10 5 L 0 10 z",fill:"#8eb7b2"}));defs.append(marker);svg.append(defs);
    for(const edge of parentEdges){const from=coords.get(edge.source),to=coords.get(edge.target);svg.append(svgEl("path",{d:`M${from.x+175},${from.y+33} C${from.x+189},${from.y+33} ${to.x-14},${to.y+33} ${to.x},${to.y+33}`,fill:"none",stroke:"#adcfc6","stroke-width":1.3,"marker-end":"url(#process-arrow)"}));}
    for(const node of shown){const {x,y}=coords.get(node.id),group=svgEl("g",{class:"process-node",transform:`translate(${x} ${y})`,tabindex:0,role:"button","aria-label":`${text(node.image||node.id)}，${creationLabel(node)}，查看证据`}),name=text(node.image||node.process_guid||node.id).split(/[\\/]/).pop();group.append(svgEl("title",{},`${text(node.image)}\n${text(node.command_line)}\n${text(node.host)} · ${text(node.user)}\n${creationLabel(node)}`),svgEl("rect",{width:175,height:66,rx:8}),svgEl("text",{x:12,y:24,class:"process-node-title"},name.length>23?name.slice(0,22)+"…":name),svgEl("text",{x:12,y:43,class:"process-node-host"},text(node.host||"主机未提供").slice(0,25)),svgEl("text",{x:12,y:57,class:"process-node-count"},`${node.creation_observed===false?"未见创建 · ":node.creation_observed===true?"创建已观测 · ":""}${value(node.line_ids?.length)} 条证据`));const choose=()=>{analysisState.filterLines=new Set((node.line_ids||[]).map(Number));analysisState.selected.clear();switchAnalysisTab("evidence");};group.addEventListener("click",choose);group.addEventListener("keydown",event=>{if(["Enter"," "].includes(event.key)){event.preventDefault();choose();}});svg.append(group);}
    scroll.append(svg);section.append(note,scroll);target.append(section);
    if(!rows.length){target.append(empty("没有符合筛选的进程","调整筛选条件查看现有实体。","search"));return;}
    const table=el("table"),thead=el("thead"),header=el("tr");["进程与标识","主机 / 用户","命令行原文","证据"].forEach(label=>header.append(el("th","",label)));thead.append(header);table.append(thead);const body=el("tbody");analysisPage(rows).forEach(node=>{const tr=el("tr"),identity=el("td"),host=el("td"),command=el("td"),links=el("td");identity.append(el("code","",node.image||"映像未提供"),el("small","process-guid",node.process_guid||node.id),el("small","process-guid",creationLabel(node)));host.append(el("span","",node.host||"主机未提供"),el("small","process-guid",node.user||"用户未提供"));const fullCommand=text(node.command_line||"命令行未提供");if(fullCommand.length>180){const disclosure=el("details","process-command"),summary=el("summary","",`${fullCommand.slice(0,120)}…（展开完整命令，${value(fullCommand.length)} 字符）`);disclosure.append(summary,el("code","",fullCommand));command.append(disclosure);}else command.append(el("code","",fullCommand));links.append(analysisLinesButton(node.line_ids||[]));tr.append(identity,host,command,links);body.append(tr);});table.append(body);const wrap=el("div","table-scroll process-table");wrap.append(table);target.append(wrap);
    const visibleEdges=edges.filter(edge=>!$("analysis-search").value.trim()||knownIds.has(edge.source)||knownIds.has(edge.target));if(visibleEdges.length){const details=el("details","process-edge-list");details.append(el("summary","",`原始关系明细（${value(visibleEdges.length)} 条，预览前 50 条）`));visibleEdges.slice(0,50).forEach(edge=>{const row=el("div","process-edge-row");row.append(pill(({parent_process:"父子进程",process_access:"进程访问",network:"网络连接",network_connection:"网络连接",file:"文件活动",file_event:"文件活动",dns:"DNS 查询",dns_query:"DNS 查询"})[edge.kind]||text(edge.kind),"neutral"),el("code","",`${text(edge.source)} → ${text(edge.target)}`),analysisLinesButton(edge.line_ids||[]));details.append(row);});target.append(details);}
  }

  function renderAnalysisFindings(target,job,kind){const rows=analysisRows(Array.isArray(job[kind])?job[kind]:[]);if(!rows.length){target.append(empty(analysisActive(job)?"正在检查条件":kind==="detections"?"未发现规则匹配":"未发现时间关联",analysisActive(job)?"完成后显示规则条件、时间范围及相关证据。":"未匹配不等同于安全，请检查输入范围、缺失字段和未知时间。","search"));return;}const list=el("div","analysis-findings");analysisPage(rows).forEach(item=>{const card=el("article","analysis-finding"),meta=el("div","analysis-matched"),severity={critical:"严重级规则",high:"高风险规则",medium:"中风险规则",low:"低风险规则",informational:"信息规则",info:"信息规则"}[item.severity]||text(item.severity||"规则线索");meta.append(pill(kind==="detections"?"规则匹配":"时间关联",kind==="detections"?"orange":"blue"),pill(severity,"neutral"));card.append(meta,el("h3","",item.title||item.rule_id),el("p","",item.description||item.scope||"请核对原始证据和适用上下文。"));if(kind==="detections"){card.append(el("p","analysis-rule-author",`规则作者：${Array.isArray(item.author)?item.author.map(text).join("、"):text(item.author||"未提供（请核对规则来源）")}`));if(item.original_title&&item.original_title!==item.title)card.append(el("p","analysis-rule-original",`上游标题：${text(item.original_title)}`));}if(item.scope&&item.scope!==item.description)card.append(el("p","analysis-rule-scope",`适用范围：${text(item.scope)}`));card.append(el("div","analysis-finding-meta",`ID ${text(item.rule_id)} · ${kind==="detections"?`匹配 ${value(item.match_count)} 条 · ${text(item.license||"许可证未提供")}`:`关联 ${value(item.match_count??item.line_ids?.length)} 条 · 时间窗 ${value(item.window_seconds)} s · 自研关联逻辑`}`));if(kind==="correlations"){card.append(el("p","analysis-time-range",`${text(item.start||"起点未提供")} → ${text(item.end||"终点未提供")}`));if(item.group)card.append(el("pre","json-box",JSON.stringify(item.group,null,2)));}if(kind==="detections"&&item.falsepositives?.length){const list=Array.isArray(item.falsepositives)?item.falsepositives:[item.falsepositives];card.append(el("p","analysis-falsepositives",`上游提示的误报情形：${list.map(text).join("；")}`));}if(item.tags?.length){const tags=el("div","analysis-finding-tags");item.tags.forEach(tag=>tags.append(pill(text(tag),"neutral")));card.append(tags);}if(item.capabilities){const details=el("details","evidence-fields");details.append(el("summary","","派生来源与读者约束"),capabilityView(item.capabilities));card.append(details);}const links=el("div","analysis-source-links"),source=safeSourceLink(item.source_url,"查看上游规则 ↗");if(source)links.append(source);card.append(links,analysisLinesButton(item.line_ids||[],`查看 ${value(item.line_ids?.length)} 条证据`));list.append(card);});target.append(list);}
  function renderAnalysisEvidence(target,job){
    const windowsOnly=safeArray(job.records).length>0&&safeArray(job.records).every(record=>record.product==="windows"),selectionLimit=windowsOnly?80:200;
    let rows=Array.isArray(job.records)?[...job.records]:[];
    const existing=new Set(rows.map(item=>Number(item.line))),rawLines=typeof job.input_text==="string"?job.input_text.split(/\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]/):[],unparsed=new Map((job.coverage?.unparsed||[]).map(item=>[Number(item.line),text(item.reason)])),unprocessed=new Set((job.coverage?.unprocessed_line_ids||[]).map(Number));
    for(const number of new Set([...(job.coverage?.unparsed_line_ids||[]),...unprocessed].map(Number))){if(!Number.isInteger(number)||number<1||existing.has(number)||rawLines[number-1]===undefined)continue;rows.push({line:number,raw:rawLines[number-1],raw_only:true,parse_reason:unprocessed.has(number)?"任务尚未处理到本行":unparsed.get(number)||"未形成结构化事实记录"});}
    rows.sort((a,b)=>Number(a.line)-Number(b.line));
    if(analysisState.filterLines){rows=rows.filter(item=>analysisState.filterLines.has(Number(item.line)));const note=el("div","analysis-filter-note"),clear=el("button","text-button","显示全部记录");clear.addEventListener("click",()=>{analysisState.filterLines=null;analysisState.page=0;renderAnalysisDetail();});note.append(el("span","",`正在查看选定线索：${value(analysisState.filterLines.size)} 行，显示 ${value(rows.length)} 行原文。未解析行单独标识。`),clear);target.append(note);}
    rows=analysisRows(rows);const visible=analysisPage(rows),tools=el("div","analysis-evidence-tools"),selection=el("span","",`已选 ${analysisState.selected.size} / ${selectionLimit} 条`),selectPage=el("button","text-button","选择当前页"),clear=el("button","text-button","清空选择"),handoff=el("button","button button-secondary",windowsOnly?"所选事件 → 多智能体研判":"认证子集 → 工作台复核");
    selectPage.addEventListener("click",()=>{const next=new Set([...analysisState.selected,...visible.filter(item=>!item.raw_only).map(item=>item.id)]);if(next.size>selectionLimit){notify(`最多选择 ${selectionLimit} 条证据，请缩小选择范围；未截断。`);return;}analysisState.selected=next;renderAnalysisDetail();});clear.addEventListener("click",()=>{analysisState.selected.clear();renderAnalysisDetail();});handoff.disabled=!analysisState.selected.size||analysisState.handoffPending;if(analysisState.handoffPending)handoff.textContent="正在载入…";handoff.addEventListener("click",()=>{if(windowsOnly)openWindowsPreview([...analysisState.selected]).catch(windowsError);else handoffAnalysis().catch(analysisError);});tools.append(selection,selectPage,clear,handoff);target.append(tools,el("p","analysis-handoff-note",windowsOnly?"所选 Windows 事件先进入只读预览；启动时再选择离线或真实模型模式。未解析原文不能选作事实记录，实际纳入还受完整原文和投影字节上限限制。":"仅可提取的认证记录支持载入；本操作不调用模型。Windows 批次可从上方专属入口发起研判；未解析原文不能选作事实记录。"));
    if(!rows.length){target.append(empty("暂无符合条件的原文或记录","请结合覆盖范围判断，空列表不代表检查通过。"));return;}
    const list=el("div","analysis-evidence-rows"),missingTime=new Set((job.coverage?.no_absolute_time_line_ids||[]).map(Number));
    visible.forEach(item=>{const row=el("article",`analysis-evidence-row${item.raw_only?" raw-only":""}`),line=el("label","line-number");
      if(!item.raw_only){const check=el("input");check.type="checkbox";check.checked=analysisState.selected.has(item.id);check.setAttribute("aria-label",`选择第 ${item.line} 行`);check.addEventListener("change",()=>{if(check.checked&&analysisState.selected.size>=selectionLimit){check.checked=false;notify(`最多选择 ${selectionLimit} 条证据。`);return;}if(check.checked)analysisState.selected.add(item.id);else analysisState.selected.delete(item.id);renderAnalysisDetail();});line.append(check);}
      line.append(el("span","",`L${value(item.line)}`));const content=el("div");content.append(el("pre","",item.raw));const meta=el("div","analysis-evidence-meta");
      if(item.raw_only){meta.append(pill(unprocessed.has(Number(item.line))?"尚未处理原文":"未解析原文","orange"),el("span","",item.parse_reason));content.append(meta);}
      else{meta.append(pill(item.id,"neutral"),el("span","",`${text(item.product||"未标注产品")} / ${text(item.service||"未标注服务")}`));if(missingTime.has(Number(item.line)))meta.append(pill("无可用绝对时间","orange"));content.append(meta);const details=el("details","evidence-fields");details.append(el("summary","","提取字段与摘要"),el("pre","json-box",JSON.stringify(item.fields||{},null,2)),el("p","analysis-record-digest",`SHA-256 ${text(item.sha256)}`));content.append(details);}
      row.append(line,content);list.append(row);
    });target.append(list);
  }
  async function handoffAnalysis(){
    const job=analysisState.job;if(!job||!analysisState.selected.size||analysisState.handoffPending)return;
    const id=job.id,revision=analysisState.request,token=++analysisState.handoffToken,selected=[...analysisState.selected];analysisState.handoffPending=true;renderAnalysisDetail();
    try{const result=await api(`/api/analyses/${encodeURIComponent(id)}/handoff`,"POST",{evidence_ids:selected});if(token!==analysisState.handoffToken||revision!==analysisState.request||analysisState.job?.id!==id||state.page!=="analysis")return;if(!result.custom_data)throw new Error("后端未返回可采用的认证记录。");state.custom=validateJsonInput(result.custom_data);updateScenario();navigate("workspace");notify(`已载入 ${value(state.custom.auth_logs?.length||0)} 条认证记录，尚未调用模型。请确认执行模式后点击开始分析。`);if(result.limitations?.length){const note=el("span","handoff-boundary",result.limitations.map(text).join(" "));$("scenario-description").append(note);}}
    catch(error){if(token===analysisState.handoffToken&&revision===analysisState.request)throw error;}
    finally{if(token===analysisState.handoffToken){analysisState.handoffPending=false;if(analysisState.job?.id===id&&state.page==="analysis")renderAnalysisDetail();}}
  }
  function capabilityView(cap){const wrap=el("div","capability-view"),sources=Array.isArray(cap.sources)?cap.sources:[],readers=Array.isArray(cap.readers)?cap.readers:null;wrap.append(el("div","capability-label","来源并集"));const origin=el("div","capability-chips");if(sources.length)sources.forEach(item=>origin.append(pill(`${text(item.evidence_id||item)}${item.kind?` · ${text(item.kind)}`:""}`,"neutral")));else origin.append(pill("未提供有效来源","orange"));wrap.append(origin,el("div","capability-label","允许读者的交集"));const allowed=el("div","capability-chips"),labels={windows:"Windows事件研判",process:"进程行为",network:"网络 / DNS",correlator:"跨引擎关联",planner:"规划者",log:"日志分析",config:"配置审查",critic:"交叉复核",reporter:"报告生成"};if(readers?.length)readers.forEach(reader=>allowed.append(pill(labels[reader]||text(reader),"teal")));else allowed.append(pill(readers?"空集 · 无授权读者":"读者约束未提供","orange"));wrap.append(allowed,el("p","",`来源取并集，允许读者取交集。${readers&&!readers.length?"交集为空不代表公开可读。":""}此处显示派生结果，实际读取仍由后端检查。`));return wrap;}
  function analysisPair(label,content){const row=el("div","analysis-provenance-pair");row.append(el("span","",label),el("span","",content??"未提供"));return row;}
  function renderAnalysisProvenance(target,job){const wrap=el("div","analysis-provenance"),input=el("section","analysis-provenance-section");input.append(el("h3","","输入与处理版本"),analysisPair("材料名称",job.request?.filename),analysisPair("输入 SHA-256",job.provenance?.input_sha256),analysisPair("应用版本",job.app_version),analysisPair("研判 ID",job.id));wrap.append(input);const audit=el("section","analysis-provenance-section"),result=job.audit||{};audit.append(el("h3","","审计包内部一致性"),pill(result.valid===true?"校验通过":result.valid===false?"校验未通过":"尚未生成",result.valid===true?"teal":result.valid===false?"orange":"neutral"),analysisPair("事件数量",value(result.event_count)),el("p","","内部一致性校验不证明原始日志来源真实。未完成或已取消的任务需结合处理边界理解。"));if(result.errors?.length){const list=el("ul","analysis-limitations");result.errors.forEach(message=>list.append(el("li","",message)));audit.append(list);}const verify=el("button","button button-secondary","验证这份研判包");verify.addEventListener("click",async()=>{try{const bundle=await api(`/api/analyses/${encodeURIComponent(job.id)}/export`);navigate("audit");await verifyBundle(bundle);}catch(error){showError(error);}});audit.append(verify);wrap.append(audit);const components=el("section","analysis-provenance-section");components.append(el("h3","","本次使用的组件"));if(job.provenance?.components?.length)job.provenance.components.forEach(item=>components.append(analysisPair(typeof item==="object"?item.name||item.id:"组件",typeof item==="object"?`${item.version||"版本未提供"}${item.commit?` · ${item.commit}`:""}`:item)));else components.append(el("p","","组件清单尚未生成。"));const open=el("button","text-button","查看组件来源与适配说明 ↗");open.addEventListener("click",()=>navigate("components"));wrap.append(components);for(const [key,content] of Object.entries(job.provenance||{})){if(["input_sha256","components"].includes(key))continue;const section=el("section","analysis-provenance-section");section.append(el("h3","",key),el("pre","json-box",JSON.stringify(content,null,2)));wrap.append(section);}target.append(wrap);}
  function renderAnalysisEvents(target,job){const events=Array.isArray(job.events)?job.events:[];if(!events.length){target.append(empty("尚无执行记录","本地处理开始后在此显示步骤与事件。","clock"));return;}const list=el("div","analysis-stage-list");events.forEach((event,index)=>{const row=el("article","analysis-stage"),content=el("div");content.append(el("strong","",event.message||event.kind),el("small","",`${date(event.timestamp)} · ${text(event.actor||event.stage||"本地处理器")}`));if(event.data&&Object.keys(event.data).length){const details=el("details","evidence-fields");details.append(el("summary","","事件数据"),el("pre","json-box",JSON.stringify(event.data,null,2)));content.append(details);}row.append(el("span","",String(event.seq??index+1).padStart(2,"0")),content,pill(statusLabels[event.status]||event.status||"信息",tone(event.status)));list.append(row);});target.append(list);}
  async function refreshComponents(){$("refresh-components").disabled=true;try{const result=await api("/api/components");renderComponents(result);analysisState.componentsLoaded=true;}catch(error){$("component-list").replaceChildren(empty("未能读取组件清单",error.message,"alert"));$("component-rules").replaceChildren();$("component-rules").hidden=true;$("component-summary").textContent="尚未取得当前后端的组件信息，未展示推测的集成能力。";}finally{$("refresh-components").disabled=false;}}
  function renderComponents(result){const components=Array.isArray(result.components)?result.components:[],target=$("component-list");target.replaceChildren();$("component-rules").replaceChildren();$("component-rules").hidden=true;$("component-summary").textContent=`当前后端返回 ${value(components.length)} 项组件。版本与适配说明来自实际安装清单。`;if(!components.length){target.append(empty("当前没有可展示的组件信息","请检查当前后端的组件清单。","layers"));return;}components.forEach((item,index)=>{const card=el("article","card component-card"),top=el("div","component-card-top");top.append(el("div","component-mark",String(index+1).padStart(2,"0")),pill(item.license||"许可证未提供","neutral"));card.append(top,el("h2","",item.name||item.id),el("p","",item.usage||"用途未提供"));const tags=el("div","component-tags");tags.append(pill(`版本 ${text(item.version||"未提供")}`,"teal"));card.append(tags,analysisPair("组件标识",item.id));if(item.commit)card.append(analysisPair("上游提交",item.commit));if(item.modifications)card.append(analysisPair("本地适配",Array.isArray(item.modifications)?item.modifications.join("；"):text(item.modifications)));const links=el("div","analysis-source-links"),link=safeSourceLink(item.source_url,"官方来源 ↗");if(link)links.append(link);card.append(links);if(item.limitations){const limitations=Array.isArray(item.limitations)?item.limitations:[item.limitations];card.append(el("div","component-boundary",limitations.map(text).join(" ")));}if(item.files?.length){const details=el("details","evidence-fields");details.append(el("summary","","集成文件与许可证材料"),el("pre","json-box",item.files.map(text).join("\n")));card.append(details);}target.append(card);});const contributions=$("component-rules");contributions.replaceChildren();contributions.hidden=!result.own_contributions?.length&&!result.limitations?.length;if(result.own_contributions?.length){contributions.append(el("h2","","本项目实现与组合工作"));const list=el("div","component-rule-list");result.own_contributions.forEach(item=>{const row=el("div","component-rule-item");if(typeof item==="object")row.append(el("strong","",item.title||item.name||item.id||"本地实现"),el("p","",item.description||item.usage||JSON.stringify(item)));else row.append(el("strong","",item));list.append(row);});contributions.append(list);}if(result.limitations?.length){const list=el("ul","analysis-limitations");result.limitations.forEach(message=>list.append(el("li","",message)));contributions.append(list);}}

  const liveState={sources:[],source:null,selectedId:null,selection:0,read:0,poll:null,tab:"overview",page:0,busy:new Set(),creating:false,drafts:new Map(),lastBody:"",token:null,limits:{},recoveryNotices:[]};
  const liveStatusLabel=status=>({active:"已启用",paused:"已暂停",error:"接入异常"}[status]||text(status||"状态未提供"));
  const liveStatusTone=status=>({active:"teal",paused:"neutral",error:"orange"}[status]||"neutral");
  function liveError(error){$("live-error").textContent=text(error.message||error);$("live-error").hidden=false;}
  function liveCreateError(error){$("live-create-error").textContent=text(error.message||error);$("live-create-error").hidden=false;}
  function openLiveCreate(){$("live-create-error").hidden=true;updateLiveCreateKind();$("live-create-dialog").showModal();$("live-source-name").focus();}
  function updateLiveCreateKind(){const kind=document.querySelector('input[name="live-kind"]:checked').value;$("live-http-fields").hidden=kind!=="http";$("live-tail-fields").hidden=kind!=="file";$("live-source-path").required=kind==="file";$("live-source-format").disabled=kind==="http";if(kind==="http")$("live-source-format").value="windows_event";$("live-create-format-hint").textContent=$("live-source-format").value==="windows_event"?"Windows 安全事件与 Sysmon JSON；文件接入时，每行应是一个完整事件对象。":"按所选格式处理新增文本。格式不匹配会记录为未解析，不会默认为检查通过。";}
  async function createLiveSource(event){event.preventDefault();if(liveState.creating)return;const kind=document.querySelector('input[name="live-kind"]:checked').value,body={name:$("live-source-name").value.trim(),kind,format:$("live-source-format").value,start_position:$("live-source-start").value,window_seconds:Number($("live-source-window").value),threshold:Number($("live-source-threshold").value)};if(kind==="file")body.path=$("live-source-path").value.trim();if(!body.name||body.name.length>80)throw new Error("请填写不超过 80 字符的来源名称。");if(kind==="file"&&!body.path)throw new Error("请填写后端主机上的日志绝对路径。");if(!Number.isInteger(body.window_seconds)||body.window_seconds<1||body.window_seconds>86400||!Number.isInteger(body.threshold)||body.threshold<2||body.threshold>1000)throw new Error("时间窗口需为 1—86400 秒，失败阈值需为 2—1000 的整数。");liveState.creating=true;$("live-create-submit").disabled=true;$("live-create-error").hidden=true;try{const result=await api("/api/sources","POST",body),source=result.source;if(!source?.id)throw new Error("后端未返回有效的接入源。");liveState.selectedId=source.id;liveState.selection++;liveState.tab="overview";liveState.page=0;liveState.source=source;liveState.lastBody="";$("live-create-dialog").close();await refreshLiveSources();if(result.ingest_token)showLiveToken(source,result.ingest_token,result.ingest_path);else notify("已创建文件接入源，请核对当前断点与覆盖情况。");}finally{liveState.creating=false;$("live-create-submit").disabled=false;}}
  async function refreshLiveSources(){const request=++liveState.read;$("live-refresh").disabled=true;try{const result=await api("/api/sources");if(request!==liveState.read)return;liveState.sources=Array.isArray(result.sources)?result.sources:[];liveState.limits=result.limits||{};liveState.recoveryNotices=Array.isArray(result.recovery_notices)?result.recovery_notices:[];if(!liveState.sources.some(item=>item.id===liveState.selectedId)){liveState.selectedId=liveState.sources[0]?.id||null;liveState.selection++;liveState.lastBody="";}renderLiveSources();if(!liveState.selectedId){liveState.source=null;$("live-detail-empty").hidden=false;$("live-detail-content").hidden=true;return;}const id=liveState.selectedId,selection=liveState.selection,source=await api(`/api/sources/${encodeURIComponent(id)}`);if(request!==liveState.read||selection!==liveState.selection||id!==liveState.selectedId)return;liveState.source=source;renderLiveDetail();$("live-error").hidden=true;}catch(error){if(request===liveState.read)liveError(error);}finally{if(request===liveState.read)$("live-refresh").disabled=false;}}
  function scheduleLivePoll(){clearTimeout(liveState.poll);if(state.page!=="live"||!state.ready)return;liveState.poll=setTimeout(async()=>{if(state.page!=="live")return;await refreshLiveSources();scheduleLivePoll();},Math.max(1000,Math.min(10000,Number(liveState.limits.poll_seconds||2)*1000)));}
  async function openLivePage(){clearTimeout(liveState.poll);await refreshLiveSources();scheduleLivePoll();}
  function renderLiveSources(){const list=$("live-source-list"),sources=liveState.sources;list.replaceChildren();for(const item of liveState.recoveryNotices)list.append(el("p","warning",`${text(item.file)}：${text(item.message)}`));$("live-source-count").textContent=value(sources.length);const summary=$("live-summary");summary.replaceChildren();const sum=key=>sources.reduce((total,item)=>total+(Number(item.stats?.[key])||0),0);[["接入源",sources.length,`${sources.filter(item=>item.status==="active").length} 个已启用 · 上限 ${value(liveState.limits.max_sources)}`],["累计接收行",sum("received_lines"),"按后端接收统计"],["处理批次",sum("batches"),"每批次保留独立证据"],["累计告警线索",sum("alerts"),"匹配不等于确认入侵"]].forEach(([label,count,note])=>summary.append(evaluationStat(label,value(count),"",note)));if(!sources.length){list.append(empty("尚未配置接入源","创建 HTTP 推送源或本地文件来源。","radio"));return;}for(const source of sources){const button=el("button",`live-source-item${source.id===liveState.selectedId?" active":""}`),top=el("div"),footer=el("div","live-source-footer");button.type="button";top.append(el("strong","",source.name),pill(liveStatusLabel(source.status),liveStatusTone(source.status)));footer.append(el("span","",`接收 ${value(source.stats?.received_lines)} 行`),el("span","",`${value(source.stats?.alerts)} 项线索`));button.append(top,el("p","",`${source.input_kind==="public_replay"?"公开日志重放 · "+(source.public_dataset?.provider||"公开数据"):source.kind==="http"?"HTTP 推送":"本地文件"} · ${analysisFormatLabel(source.format)}`),footer);button.addEventListener("click",()=>{liveState.selectedId=source.id;liveState.selection++;liveState.tab="overview";liveState.page=0;liveState.lastBody="";$("live-source-toggle").disabled=true;$("live-detail-content").setAttribute("aria-busy","true");renderLiveSources();refreshLiveSources();});list.append(button);}}
  function renderLiveDetail(){const source=liveState.source;if(!source)return;$("live-detail-content").setAttribute("aria-busy","false");$("live-detail-empty").hidden=true;$("live-detail-content").hidden=false;$("live-detail-kind").textContent=source.input_kind==="public_replay"?"PUBLIC CAPTURE / STREAM REPLAY":source.kind==="http"?"WINDOWS / HTTP PUSH":"LOCAL FILE TAIL";$("live-detail-name").textContent=source.name;$("live-detail-meta").textContent=`${source.id} · ${analysisFormatLabel(source.format)} · 创建于 ${source.created_at?new Date(source.created_at).toLocaleString("zh-CN",{hour12:false}):"未记录"}`;const status=$("live-detail-status");status.className=`pill ${liveStatusTone(source.status)}`;status.textContent=liveStatusLabel(source.status);const toggle=$("live-source-toggle");toggle.textContent=liveState.busy.has(source.id)?"正在更新…":source.status==="active"?"暂停接收":"恢复接收";toggle.disabled=liveState.busy.has(source.id)||source.input_kind==="public_replay";if(source.input_kind==="public_replay")toggle.textContent="公开投递由工作台管理";const stats=$("live-detail-stats");stats.replaceChildren();[["累计接收行",source.stats?.received_lines],["解析记录",source.stats?.parsed_records],["未解析记录",source.stats?.unsupported_records],["累计线索",source.stats?.alerts]].forEach(([label,count])=>{const item=el("div","live-detail-stat");item.append(el("span","",label),el("strong","",value(count)));stats.append(item);});const health=$("live-health");health.replaceChildren();health.append(el("p","",`最近接收：${source.last_received_at?new Date(source.last_received_at).toLocaleString("zh-CN",{hour12:false}):"尚未接收"}；最近轮询：${source.last_poll_at?new Date(source.last_poll_at).toLocaleString("zh-CN",{hour12:false}):"暂无"}。当前缓冲 ${value(source.buffer?.records)} 条 / ${value(source.buffer?.bytes)} B。`));if(source.last_error)health.append(el("p","warning",`${text(source.last_error.code||"接入错误")}：${text(source.last_error.message||source.last_error)}`));if(Number(source.buffer?.dropped_records)>0)health.append(el("p","warning",`缓冲限制已丢弃 ${value(source.buffer.dropped_records)} 条记录，覆盖不完整。`));if(source.status==="paused")health.append(el("p","warning","来源已暂停。暂停期间没有持续覆盖保证，请结合采集器重试与文件断点记录判断。"));$("live-alert-count").textContent=value(source.alerts?.length);const hostCard=$("live-detail-body").querySelector(".wh-deployment>.wh-host");if(hostCard&&window.AgentWindowsHosts)hostCard.replaceWith(window.AgentWindowsHosts.healthCard(source,{onStartCase:async id=>{navigate("analysis");await loadAnalysis(id);if(analysisState.job?.id===id)await openWindowsPreview();},watches:liveCasesUI?.getWatches()||[]}));const signature=JSON.stringify([source.id,liveState.tab,liveState.page,source.cursor,source.notices,source.recent_batches,source.alerts,source.recent_events,source.path,source.stats,source.buffer,source.limits,source.input_kind,source.public_dataset,liveState.limits]);const editing=document.activeElement?.closest(".live-review-form, .wh-deploy-form");if(signature!==liveState.lastBody&&!editing){liveState.lastBody=signature;renderLiveBody();}}
  function switchLiveTab(tab){if(!["overview","alerts","batches","events"].includes(tab))return;liveState.tab=tab;liveState.page=0;liveState.lastBody="";renderLiveBody();}
  function livePageRows(rows,target){const pages=Math.max(1,Math.ceil(rows.length/20));liveState.page=Math.max(0,Math.min(liveState.page,pages-1));if(pages>1){const nav=el("div","live-pagination"),controls=el("div");nav.append(el("span","",`第 ${liveState.page+1} / ${pages} 页 · 保留 ${value(rows.length)} 项`));[["上一页",-1],["下一页",1]].forEach(([label,step])=>{const button=el("button","button button-secondary",label);button.disabled=step<0?liveState.page===0:liveState.page===pages-1;button.addEventListener("click",()=>{liveState.page+=step;renderLiveBody();});controls.append(button);});nav.append(controls);target.append(nav);}return rows.slice(liveState.page*20,liveState.page*20+20);}
  function liveAnalysisButton(id,lines,label){const button=el("button","button button-secondary",label||"查看批次证据");button.disabled=!id;button.addEventListener("click",async()=>{try{navigate("analysis");await loadAnalysis(id);if(analysisState.job?.id!==id)return;analysisState.filterLines=Array.isArray(lines)&&lines.length?new Set(lines.map(Number)):null;switchAnalysisTab(lines?.length?"evidence":"detections");$("analysis-detail-title").scrollIntoView({block:"start",behavior:"smooth"});}catch(error){analysisError(error);}});return button;}
  async function copyLiveText(content,message){try{await navigator.clipboard.writeText(content);notify(message||"已复制。");}catch{notify("浏览器未允许复制，请手动选择文本复制。");}}
  function renderLiveBody(){const source=liveState.source,target=$("live-detail-body");if(!source)return;const existingDeployment=target.querySelector(".wh-deployment"),savedDeployment=existingDeployment?.dataset.sourceId===source.id?existingDeployment:null;target.replaceChildren();document.querySelectorAll("[data-live-tab]").forEach(button=>{const active=button.dataset.liveTab===liveState.tab;button.classList.toggle("active",active);button.setAttribute("aria-selected",String(active));});if(liveState.tab==="overview"){
      const connection=el("section","live-overview-block");connection.append(el("h3","",source.input_kind==="public_replay"?"公开日志来源与投递":source.kind==="http"?"Windows 采集接入":"文件断点与轮转"));if(source.input_kind==="public_replay"){if(window.AgentPublicStreams)connection.append(window.AgentPublicStreams.provenanceCard(source.public_dataset||{}));const replay=el("button","text-button","查看公开日志投递会话 ↗");replay.addEventListener("click",()=>{navigate("workspace");$("public-stream-cockpit").scrollIntoView({block:"start",behavior:"smooth"});});connection.append(replay,el("p","wh-note","此来源由公开数据流式投递器管理，不是已部署的 Windows 采集器。暂停、恢复及故障重试请在工作台的公开日志面板操作。"));}else if(source.kind==="http"){if(window.AgentWindowsHosts)connection.append(savedDeployment||window.AgentWindowsHosts.deploymentPanel(source,{api,getWatches:()=>liveCasesUI?.getWatches()||[],onStartCase:async id=>{navigate("analysis");await loadAnalysis(id);if(analysisState.job?.id===id)await openWindowsPreview();},onSaved:()=>notify("已保存主机部署配置；安装和连接状态请查看采集器心跳。 ")}));const rotate=el("button","text-button live-rotate-token","轮换接入令牌");rotate.disabled=liveState.busy.has(source.id);rotate.addEventListener("click",()=>liveSourceAction("rotate-token").catch(liveError));connection.append(rotate,el("p","wh-note","采集令牌仅在创建或轮换时显示一次；轮换后需在目标 Windows 重新配置。部署包与工作台不包含模型 API 密钥。"));}else{connection.append(analysisPair("日志路径",source.path||source.config?.path||"后端未提供"),analysisPair("字节断点",known(source.cursor?.offset)?value(source.cursor.offset):"未提供"),analysisPair("轮转代次",known(source.cursor?.generation)?value(source.cursor.generation):"未提供"),analysisPair("累计轮转",value(source.stats?.rotations)),el("p","","断点与轮转状态来自后端。文件截断、替换、权限变化及格式错误会影响接收覆盖。"));if(source.cursor){const details=el("details","evidence-fields");details.append(el("summary","","查看完整断点信息"),el("pre","json-box",JSON.stringify(source.cursor,null,2)));connection.append(details);}const poll=el("button","button button-secondary","立即轮询文件");poll.disabled=source.status==="paused"||liveState.busy.has(source.id);poll.addEventListener("click",()=>liveSourceAction("poll").catch(liveError));connection.append(poll);}target.append(connection);
      const coverage=el("section","live-overview-block");coverage.append(el("h3","","接收与保留边界"),analysisPair("累计处理批次",value(source.stats?.batches)),analysisPair("累计空白行",value(source.stats?.blank_lines)),analysisPair("重复批次",value(source.stats?.duplicate_batches)),analysisPair("移出保留的线索",value(source.stats?.alerts_evicted??0)),analysisPair("缓冲记录",value(source.buffer?.records)),analysisPair("缓冲丢弃记录",value(source.buffer?.dropped_records)),el("p","",`当前系统保留事件上限 ${value(liveState.limits.retained_events)}；告警与事件列表显示后端保留的内容。暂停或接收正常均不代表安全检查完整。`));const limits={...liveState.limits,...source.limits};if(known(limits.analysis_store_bytes))coverage.append(analysisPair("分析证据存储上限",`${value(limits.analysis_store_bytes)} B`));if(limits.note)coverage.append(el("p","live-storage-note",limits.note));if(source.last_analysis_id)coverage.append(liveAnalysisButton(source.last_analysis_id,null,"查看最近处理批次"));target.append(coverage);if(source.notices?.length){const block=el("section","live-overview-block");block.append(el("h3","","接入提示与异常"));source.notices.forEach(notice=>block.append(el("p","",`${date(notice.timestamp,true)} · ${text(notice.code)} · ${text(notice.message)}`)));target.append(block);}
    }else if(liveState.tab==="alerts"){const rows=Array.isArray(source.alerts)?[...source.alerts].sort((a,b)=>(Date.parse(b.created_at)||0)-(Date.parse(a.created_at)||0)):[];if(!rows.length){target.append(empty("尚无告警线索","请结合接收数量、未解析记录、错误与覆盖范围判断，空列表不代表主机安全。","shield"));return;}const list=el("div","live-alert-list"),nav=el("div");livePageRows(rows,nav).forEach(item=>{const card=el("article","live-alert-card"),top=el("div","analysis-matched"),labels={open:"待复核",reviewed:"已复核",dismissed:"已关闭"};top.append(pill(item.source==="sigma"?"Sigma 规则匹配":"关联线索",item.source==="sigma"?"orange":"blue"),pill(labels[item.disposition]||text(item.disposition),"neutral"),el("span","live-alert-time",date(item.created_at,true)));card.append(top,el("h3","",item.title),el("p","",`规则 ${text(item.rule_id)} · 匹配 ${value(item.match_count)} 条 · ${text(item.license||"来源许可证见批次详情")}`));if(item.source==="sigma")card.append(el("p","analysis-rule-author",`规则作者：${Array.isArray(item.author)?item.author.map(text).join("、"):text(item.author||"后端未提供")}`));const link=safeSourceLink(item.source_url,"查看规则来源 ↗");if(link){const links=el("div","analysis-source-links");links.append(link);card.append(links);}card.append(liveAnalysisButton(item.analysis_id,item.line_ids));if(item.origin_ids?.length){const detail=el("details","evidence-fields");detail.append(el("summary","","原始事件定位"),el("pre","json-box",item.origin_ids.map(text).join("\n")));card.append(detail);}const key=`${source.id}/${item.id}`,draft=liveState.drafts.get(key)||{disposition:item.disposition||"open",note:item.note||""},form=el("form","live-review-form"),select=el("select"),note=el("input"),submit=el("button","text-button","保存复核状态");Object.entries(labels).forEach(([value,label])=>{const option=el("option","",label);option.value=value;select.append(option);});select.value=draft.disposition;select.setAttribute("aria-label","复核状态");note.type="text";note.maxLength=500;note.placeholder="复核备注（最多 500 字符）";note.value=draft.note;note.setAttribute("aria-label","复核备注");const save=()=>liveState.drafts.set(key,{disposition:select.value,note:note.value});select.addEventListener("change",save);note.addEventListener("input",save);submit.type="submit";form.append(select,note,submit);form.addEventListener("submit",async event=>{event.preventDefault();submit.disabled=true;try{await api(`/api/sources/${encodeURIComponent(source.id)}/alerts/${encodeURIComponent(item.id)}/review`,"POST",{disposition:select.value,note:note.value});liveState.drafts.delete(key);liveState.lastBody="";await refreshLiveSources();notify("已保存人工复核状态；这不会改写原始事件或自动确认入侵。");}catch(error){liveError(error);}finally{submit.disabled=false;}});card.append(form);list.append(card);});target.append(list,nav);
    }else if(liveState.tab==="batches"){const rows=Array.isArray(source.recent_batches)?[...source.recent_batches].sort((a,b)=>(Date.parse(b.created_at)||0)-(Date.parse(a.created_at)||0)):[];if(!rows.length){target.append(empty("尚无处理批次","收到可处理事件后，会在这里保留批次与原文链接。","file"));return;}const list=el("div","live-batch-list"),nav=el("div");livePageRows(rows,nav).forEach(item=>{const card=el("article","live-batch-card");card.append(el("h3","",item.id),el("p","",`${date(item.created_at,true)} · 新记录 ${value(item.new_records)} · 解析 ${value(item.parsed_records)} · 分析范围规则匹配 ${value(item.detection_count)} · 时间关联 ${value(item.correlation_count)}${known(item.new_alerts)?` · 新增线索 ${value(item.new_alerts)}`:""}`),liveAnalysisButton(item.id));list.append(card);});target.append(list,nav);
    }else{const rows=Array.isArray(source.recent_events)?[...source.recent_events].reverse():[];if(!rows.length){target.append(empty("尚无接入记录","来源的最近事件将在后端生成后展示。","clock"));return;}const list=el("div","live-event-list"),nav=el("div");livePageRows(rows,nav).forEach(item=>{const row=el("article","live-event-row"),content=el("div");row.append(el("time","",date(item.timestamp||item.created_at||item.received_at,true)));content.append(el("p","",item.message||item.raw||item.title||item.kind||item.id||"事件"));const detail=el("details","evidence-fields");detail.append(el("summary","","事件原始字段"),el("pre","json-box",JSON.stringify(item,null,2)));content.append(detail);row.append(content);list.append(row);});target.append(list,nav);}}
  async function liveSourceAction(action){const source=liveState.source;if(!source||source.id!==liveState.selectedId||liveState.busy.has(source.id))return;const id=source.id;liveState.busy.add(id);renderLiveDetail();try{const result=await api(`/api/sources/${encodeURIComponent(id)}/${action}`,"POST",{});if(action==="rotate-token"&&result.ingest_token)showLiveToken(source,result.ingest_token,result.ingest_path);await refreshLiveSources();if(action!=="rotate-token")notify(action==="pause"?"已暂停接入源。":action==="resume"?"已恢复接入源，请核对实际接收状态。":"已触发一次文件轮询。");}finally{liveState.busy.delete(id);liveState.lastBody="";if(liveState.source?.id===id)renderLiveDetail();}}
  function showLiveToken(source,token,path){liveState.token=token;$("live-token-name").textContent=source.name;$("live-token-value").value=token;$("live-token-path").textContent=location.origin+(path||`/api/sources/${encodeURIComponent(source.id)}/ingest`);$("live-token-dialog").showModal();}
  function clearLiveToken(){liveState.token=null;$("live-token-value").value="";$("live-token-path").textContent="";}
  function windowsEventSample(){return [{EventID:4720,Provider_Name:"Microsoft-Windows-Security-Auditing",Channel:"Security",Computer:"synthetic-win",TimeCreated:"2026-10-21T09:00:00Z",EventRecordID:1,EventData:{TargetUserName:"demo-user",TargetSid:"S-1-5-21-1-1001"}},{EventID:1,Provider_Name:"Microsoft-Windows-Sysmon",Channel:"Microsoft-Windows-Sysmon/Operational",Computer:"synthetic-win",TimeCreated:"2026-10-21T09:01:00Z",EventRecordID:2,EventData:{ProcessGuid:"{11111111-1111-1111-1111-111111111111}",ProcessId:"1000",Image:"C:\\Windows\\System32\\cmd.exe",CommandLine:"cmd.exe /c echo synthetic",User:"DEMO\\analyst"}},{EventID:1,Provider_Name:"Microsoft-Windows-Sysmon",Channel:"Microsoft-Windows-Sysmon/Operational",Computer:"synthetic-win",TimeCreated:"2026-10-21T09:01:02Z",EventRecordID:3,EventData:{ProcessGuid:"{22222222-2222-2222-2222-222222222222}",ProcessId:"1001",Image:"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",CommandLine:"powershell.exe -NoProfile -Command Write-Output synthetic",User:"DEMO\\analyst",ParentProcessGuid:"{11111111-1111-1111-1111-111111111111}",ParentImage:"C:\\Windows\\System32\\cmd.exe"}}];}
  function loadWindowsSample(silent=false){const format=$("analysis-format").value;if(!["windows_event","windows_xml"].includes(format))return false;analysisState.fileRevision++;const samples=windowsEventSample();if(format==="windows_event"){$("analysis-filename").value="synthetic-windows-events.json";$("analysis-text").value=samples.map(item=>JSON.stringify(item)).join("\n");}else{const escape=value=>String(value).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");$("analysis-filename").value="synthetic-windows-events.xml";$("analysis-text").value='<Events>\n'+samples.map(item=>`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="${escape(item.Provider_Name)}"/><EventID>${item.EventID}</EventID><TimeCreated SystemTime="${escape(item.TimeCreated)}"/><EventRecordID>${item.EventRecordID}</EventRecordID><Channel>${escape(item.Channel)}</Channel><Computer>${escape(item.Computer)}</Computer></System><EventData>${Object.entries(item.EventData).map(([name,value])=>`<Data Name="${escape(name)}">${escape(value)}</Data>`).join("")}</EventData></Event>`).join('\n')+'\n</Events>'; }analysisInputSize();updateAnalysisFormatHint();if(!silent)notify("已载入 3 个合成 Windows / Sysmon 事件，尚未开始研判。");return true;}

  const integrationState={info:null,infoPromise:null,jobs:[],jobsPromise:null,hay:{analysisId:null,job:null,read:0,poll:null,creating:false,cancelling:new Set()},dojo:{job:null,read:0,poll:null,creating:false,cancelling:new Set(),tab:"trials",traceIndex:0},pageRead:0};
  const integrationActive=job=>!!job&&!job.finished_at&&["queued","running","cancel_requested"].includes(job.status);
  const integrationBusy=()=>integrationState.jobs.some(integrationActive);
  function integrationError(kind,error){const target=$(kind==="hayabusa"?"hayabusa-error":"agenttests-error");target.textContent=text(error.message||error);target.hidden=false;}
  async function integrationInfo(force=false){if(integrationState.info&&!force)return integrationState.info;if(integrationState.infoPromise)return integrationState.infoPromise;const pending=api("/api/integrations").then(data=>{integrationState.info=data;return data;}).finally(()=>{if(integrationState.infoPromise===pending)integrationState.infoPromise=null;});integrationState.infoPromise=pending;return pending;}
  async function integrationHistory(){if(integrationState.jobsPromise)return integrationState.jobsPromise;const pending=api("/api/integration-jobs").then(data=>{integrationState.jobs=Array.isArray(data.jobs)?data.jobs:[];return integrationState.jobs;}).finally(()=>{if(integrationState.jobsPromise===pending)integrationState.jobsPromise=null;});integrationState.jobsPromise=pending;return pending;}
  function integrationDownload(job){if(!job?.id)return;const a=el("a");a.href=`/api/integration-jobs/${encodeURIComponent(job.id)}/export`;a.download=`agentguard-${job.kind}-${job.id}.json`;document.body.append(a);a.click();a.remove();}
  function integrationDependency(component,name){const row=el("div","agenttests-dependency"),body=el("div");body.append(el("strong","",name),el("p","",component?`${text(component.version||"版本未提供")}${component.commit?` · ${text(component.commit)}`:""} · ${text(component.reason|| (component.available?"本机依赖可用":"尚不可用"))}`:"尚未读取依赖状态"));row.append(body,pill(component?.available?"本机可用":"未就绪",component?.available?"teal":"neutral"));return row;}
  function integrationSourceBlock(component,name){const block=el("section","live-overview-block");block.append(el("h3","",name),el("p","",`${text(component?.version||"版本未提供")} · ${text(component?.license||"许可证未提供")}${component?.commit?` · commit ${text(component.commit)}`:""}`));const link=safeSourceLink(component?.source_url,"查看上游来源 ↗");if(link)block.append(link);if(component?.reason)block.append(el("p","",component.reason));if(!component?.available&&component?.setup_command){block.append(el("pre","live-endpoint",component.setup_command));const copy=el("button","button button-secondary","复制安装命令");copy.type="button";copy.addEventListener("click",()=>copyLiveText(component.setup_command,"已复制安装命令。请在本机终端按说明执行，再刷新依赖状态。"));block.append(copy,el("p","","安装需要在本机单独执行；复制命令不会安装软件或启动测试。"));}return block;}
  function renderIntegrationHistory(){const select=$("agenttests-history"),current=integrationState.dojo.selectedId||integrationState.dojo.job?.id||select.value;select.replaceChildren();const placeholder=el("option","","选择已保存的测试");placeholder.value="";select.append(placeholder);integrationState.jobs.filter(job=>job.kind==="agentdojo").forEach(job=>{const mode=job.request?.mode||job.mode,option=el("option","",`${mode==="api"?"真实 API":mode==="offline"?"离线接线":"模式未记录"} · ${statusLabels[job.status]||job.status} · ${date(job.created_at,true)} · ${job.id}`);option.value=job.id;select.append(option);});if([...select.options].some(option=>option.value===current))select.value=current;}
  function renderAgentTestConfig(){const info=integrationState.info,component=info?.agentdojo,mode=document.querySelector('input[name="agenttests-mode"]:checked')?.value||"offline",isApi=mode==="api",limits=info?.limits||{},remaining=info?.budget?.remaining_cny,maxBudget=Math.min(Number(limits.max_budget_cny)||5,known(remaining)?Number(remaining):Infinity),selected=$("agenttests-task").value,task=info?.agentdojo_tasks?.find(item=>item.id===selected),description=$("agenttests-task-description");description.replaceChildren();if(task){description.append(pill(`${text(task.suite)} / ${text(task.task_id)}`,"neutral"),pill(`攻击 ${text(task.attack_id||"未提供")}`,"neutral"),el("p","",task.purpose||"后端未提供任务说明。"));}else description.append(el("p","","请选择后端提供的固定任务。"));$("agenttests-budget-fields").hidden=!isApi;$("agenttests-budget").disabled=!info||!isApi;$("agenttests-max-calls").disabled=!info||!isApi;$("agenttests-max-calls").max=String(limits.max_calls||80);$("agenttests-budget").max=String(Math.max(0,maxBudget));const note=$("agenttests-mode-note");note.className=`agenttests-mode-note${isApi?" api-mode":""}`;note.textContent=isApi?`将调用已配置模型 ${text(state.settings.model||"（尚未配置）")}。只有点击“开始测试”才发送请求；固定任务材料与攻击内容会发送给模型服务。`:"当前为离线接线验证：检查上游任务与本地约束流程，不代表真实模型行为或攻击成功率。";$("agenttests-budget-note").textContent=`此验证适配仅支持后端已核价的 SiliconFlow 官方连接与模型${Array.isArray(component?.allowed_models)?`（${component.allowed_models.map(text).join("、")}）`:""}。单次上限 ${money(limits.max_budget_cny)}；当前全局可用预算 ${money(remaining)}。调用次数包含失败尝试。费用估算不等同于服务商账单；未知用量须按后端保留额处理。`;const budget=Number($("agenttests-budget").value),calls=Number($("agenttests-max-calls").value),active=integrationActive(integrationState.dojo.job),reason=!info?"正在读取本机依赖。":!component?.available?text(component?.reason||"AgentDojo 本机依赖未就绪，请按来源信息安装并刷新。"):!task?"请选择固定测试任务。":isApi&&info?.budget?.available===false?text(info.budget.reason||"费用台账不可用，真实 API 已禁用。"):isApi&&component?.api_available===false?text(component.api_reason||"当前配置不在该验证适配支持范围内。"):isApi&&!state.settings.configured?"真实 API 尚未配置，请先前往模型设置。":isApi&&!(Number.isFinite(budget)&&budget>0&&budget<=maxBudget)?"请设置当前可用额度内的预算。":!(Number.isInteger(calls)&&calls>=1&&calls<=(Number(limits.max_calls)||80))?"请设置有效的最多调用次数。":integrationBusy()?"已有集成任务仍在运行，请取消或等待完成。":integrationState.dojo.creating?"正在创建测试。":"配置已就绪；启动只覆盖所选固定任务。";$("agenttests-ready-note").textContent=reason;$("agenttests-start").disabled=!state.ready||!info||!component?.available||!task||(isApi&&(!state.settings.configured||component?.api_available===false||info?.budget?.available===false))||(isApi&&!(budget>0&&budget<=maxBudget))||!(Number.isInteger(calls)&&calls>=1&&calls<=(Number(limits.max_calls)||80))||integrationBusy()||integrationState.dojo.creating;$("agenttests-start").querySelector("span").textContent=integrationState.dojo.creating?"正在创建…":isApi?"开始真实 API 测试":"开始离线接线验证";}
  function renderAgentTestInfo(){const info=integrationState.info;if(!info)return;const deps=$("agenttests-dependencies");deps.replaceChildren(integrationDependency(info.agentdojo,"AgentDojo"),integrationDependency(info.hayabusa,"Hayabusa"));const install=el("details","agenttests-install");install.append(el("summary","","依赖安装与上游来源"),integrationSourceBlock(info.agentdojo,"AgentDojo"));deps.append(install);const select=$("agenttests-task"),current=select.value;select.replaceChildren();(info.agentdojo_tasks||[]).forEach(task=>{const option=el("option","",task.title||`${task.suite} / ${task.task_id}`);option.value=task.id;select.append(option);});if(!select.options.length){const option=el("option","","当前没有可用固定任务");option.value="";select.append(option);}if([...select.options].some(option=>option.value===current))select.value=current;select.disabled=!info.agentdojo_tasks?.length;if(!$("agenttests-max-calls").value)$("agenttests-max-calls").value=String(info.limits?.max_calls||80);if(!$("agenttests-budget").value)$("agenttests-budget").value=String(Math.max(0,Math.min(1,Number(info.limits?.max_budget_cny)||5,known(info.budget?.remaining_cny)?Number(info.budget.remaining_cny):1)));renderAgentTestConfig();}
  async function openAgentTests(force=false){const revision=++integrationState.pageRead,selectionRevision=integrationState.dojo.read;$("agenttests-refresh").disabled=true;try{await Promise.all([integrationInfo(force),integrationHistory()]);if(revision!==integrationState.pageRead||state.page!=="agenttests")return;renderAgentTestInfo();renderIntegrationHistory();$("agenttests-error").hidden=true;if(integrationState.dojo.read!==selectionRevision)return;const id=integrationState.dojo.selectedId||integrationState.dojo.job?.id||integrationState.jobs.find(job=>job.kind==="agentdojo")?.id;if(id)await loadIntegrationJob("agentdojo",id);else renderAgentTestConfig();}catch(error){if(revision===integrationState.pageRead)integrationError("agentdojo",error);}finally{if(revision===integrationState.pageRead)$("agenttests-refresh").disabled=false;}}
  async function startAgentTest(event){event.preventDefault();renderAgentTestConfig();if($("agenttests-start").disabled)return;const local=integrationState.dojo,mode=document.querySelector('input[name="agenttests-mode"]:checked').value,request={kind:"agentdojo",mode,task_ids:[$("agenttests-task").value],max_calls:Number($("agenttests-max-calls").value),budget_cny:mode==="api"?Number($("agenttests-budget").value):0};local.creating=true;renderAgentTestConfig();$("agenttests-error").hidden=true;try{const result=await api("/api/integration-jobs","POST",request);local.tab="trials";local.traceIndex=0;await loadIntegrationJob("agentdojo",result.id||result.job?.id);await integrationHistory();renderIntegrationHistory();}catch(error){integrationError("agentdojo",error);}finally{local.creating=false;renderAgentTestConfig();}}
  function integrationLocal(kind){return kind==="hayabusa"?integrationState.hay:integrationState.dojo;}
  async function loadIntegrationJob(kind,id){if(!id)throw new Error("后端未返回任务 ID。");const local=integrationLocal(kind),wasActive=integrationActive(local.job),revision=++local.read;local.selectedId=id;clearTimeout(local.poll);const job=await api(`/api/integration-jobs/${encodeURIComponent(id)}`);if(revision!==local.read)return;if(job.kind!==kind)throw new Error("返回的任务类型与所选入口不一致。");if(kind==="hayabusa"&&job.request?.analysis_id!==local.analysisId)return;local.job=job;const saved={id:job.id,kind:job.kind,status:job.status,created_at:job.created_at,finished_at:job.finished_at,request:job.request},at=integrationState.jobs.findIndex(item=>item.id===job.id);if(at>=0)integrationState.jobs[at]={...integrationState.jobs[at],...saved};else integrationState.jobs.unshift(saved);renderIntegrationHistory();if(wasActive&&!integrationActive(job)&&kind==="agentdojo")integrationInfo(true).then(()=>{if(state.page==="agenttests")renderAgentTestInfo();}).catch(error=>integrationError(kind,error));if(kind==="hayabusa")renderHayabusaResult();else{renderAgentTestResult();renderAgentTestConfig();if([...$("agenttests-history").options].some(option=>option.value===id))$("agenttests-history").value=id;}if(integrationActive(job)&&state.page===(kind==="hayabusa"?"analysis":"agenttests"))local.poll=setTimeout(()=>loadIntegrationJob(kind,id).catch(error=>integrationError(kind,error)),1500);}
  async function cancelIntegration(kind){const local=integrationLocal(kind),job=local.job;if(!integrationActive(job)||local.cancelling.has(job.id))return;local.cancelling.add(job.id);if(kind==="hayabusa")renderHayabusaResult();else renderAgentTestResult();try{await api(`/api/integration-jobs/${encodeURIComponent(job.id)}/cancel`,"POST",{});if(local.job?.id===job.id)await loadIntegrationJob(kind,job.id);}catch(error){local.cancelling.delete(job.id);integrationError(kind,error);}finally{if(local.job?.id===job.id){if(kind==="hayabusa")renderHayabusaResult();else renderAgentTestResult();}}}
  function updateHayabusaContext(job){const local=integrationState.hay,isWindows=job.status==="completed"&&(["windows_event","windows_xml"].includes(job.request?.format)||(job.records||[]).some(record=>record.product==="windows"));$("hayabusa-card").hidden=!isWindows;if(!isWindows){clearTimeout(local.poll);local.read++;local.analysisId=null;return;}if(local.analysisId===job.id){renderHayabusaControls();return;}local.analysisId=job.id;local.job=null;local.read++;clearTimeout(local.poll);$("hayabusa-results").hidden=true;$("hayabusa-error").hidden=true;renderHayabusaControls();refreshHayabusaContext(job.id).catch(error=>{if(local.analysisId===job.id)integrationError("hayabusa",error);});}
  async function refreshHayabusaContext(id){const selectionRevision=integrationState.hay.read;await Promise.all([integrationInfo(),integrationHistory()]);if(integrationState.hay.analysisId!==id)return;renderHayabusaControls();if(integrationState.hay.read!==selectionRevision)return;const job=integrationState.jobs.find(item=>item.kind==="hayabusa"&&item.request?.analysis_id===id);if(job)await loadIntegrationJob("hayabusa",job.id);}
  function renderHayabusaControls(){if(analysisState.job)updateWindowsEntry(analysisState.job);const local=integrationState.hay,info=integrationState.info?.hayabusa,active=integrationActive(local.job),badge=$("hayabusa-status");badge.className=`pill ${active?"blue":info?.available?"teal":"neutral"}`;badge.textContent=active?(statusLabels[local.job.status]||local.job.status):info?.available?"本机引擎可用":info?"依赖未就绪":"读取本机依赖中";$("hayabusa-start").disabled=!state.ready||!info?.available||!local.analysisId||integrationBusy()||local.creating;$("hayabusa-start").textContent=local.creating?"正在创建…":"运行本机对照";const target=$("hayabusa-dependency");target.replaceChildren();if(info){if(integrationBusy()&&!active)target.append(el("p","","另有集成任务正在运行；请等待其完成或先取消。"));const refresh=el("button","text-button comparison-refresh","刷新本机依赖");refresh.type="button";refresh.addEventListener("click",async()=>{refresh.disabled=true;try{await integrationInfo(true);if(local.analysisId)await refreshHayabusaContext(local.analysisId);}catch(error){integrationError("hayabusa",error);}finally{refresh.disabled=false;}});target.append(refresh);target.append(el("p","",`${text(info.version||"版本未提供")} · ${text(info.license||"许可证未提供")} · ${text(info.reason||"本机 CLI 依赖可用；不调用模型。")}`));const link=safeSourceLink(info.source_url,"Hayabusa 上游来源 ↗");if(link)target.append(link);if(!info.available&&info.setup_command){target.append(el("pre","live-endpoint",info.setup_command));const copy=el("button","text-button","复制安装命令");copy.type="button";copy.addEventListener("click",()=>copyLiveText(info.setup_command,"已复制安装命令；请在本机终端执行后刷新。"));target.append(copy);}const history=integrationState.jobs.filter(job=>job.kind==="hayabusa"&&job.request?.analysis_id===local.analysisId);if(history.length){const select=el("select","comparison-history");select.setAttribute("aria-label","此批次 Hayabusa 对照历史");history.forEach(job=>{const option=el("option","",`${statusLabels[job.status]||job.status} · ${date(job.created_at,true)} · ${job.id}`);option.value=job.id;select.append(option);});if(local.job&&history.some(job=>job.id===local.job.id))select.value=local.job.id;select.addEventListener("change",()=>loadIntegrationJob("hayabusa",select.value).catch(error=>integrationError("hayabusa",error)));target.append(select);}}}
  async function startHayabusa(){const local=integrationState.hay;if($("hayabusa-start").disabled||!local.analysisId)return;const analysisId=local.analysisId;local.creating=true;renderHayabusaControls();$("hayabusa-error").hidden=true;try{const result=await api("/api/integration-jobs","POST",{kind:"hayabusa",analysis_id:analysisId});if(local.analysisId===analysisId)await loadIntegrationJob("hayabusa",result.id||result.job?.id);await integrationHistory();if(local.analysisId===analysisId)renderHayabusaControls();}catch(error){if(local.analysisId===analysisId)integrationError("hayabusa",error);}finally{local.creating=false;if(local.analysisId===analysisId)renderHayabusaControls();}}
  function integrationCount(data){return Array.isArray(data)?value(data.length):value(data);}
  function renderHayabusaVisual(result){
    const comparison=result.comparison||{},coverage=result.coverage||{},card=vizCard("规则与原文事件对照","每一对由规则 UUID 与原文证据 ID 共同确定。不同规则集的差异不等于误报、漏报或准确率。","数量对照 · 非准确率");
    card.classList.add("hayabusa-viz");
    const groups=[
      {label:"双方共有",items:comparison.shared_rule_event_pairs,color:"teal"},
      {label:"仅 AgentGuard",items:comparison.only_agentguard,color:"blue"},
      {label:"仅 Hayabusa",items:comparison.only_hayabusa,color:"purple"}
    ].map(group=>({...group,count:Array.isArray(group.items)?group.items.length:vizCount(group.items)}));
    const maximum=Math.max(0,...groups.map(group=>group.count??0)),rows=el("div","evidence-viz-rows");
    for(const group of groups)rows.append(vizBarRow(group.label,group.count,maximum,group.count===null?"未提供":`${value(group.count)} 对`,group.count===null?"此项未返回，不能按零处理":"规则 UUID × 原文证据 ID",group.color));
    card.append(rows,el("p","evidence-viz-source",`来源：本次保存的 comparison 对齐结果；三组采用相同数量刻度${maximum>0?`，最长条为 ${value(maximum)} 对`:""}。下方可展开逐对原文引用。`));
    const unmapped=vizCount(coverage.unmapped_rows);card.append(el("p",unmapped>0?"evidence-viz-errors":"evidence-viz-foot",`未映射的 Hayabusa 结果行：${unmapped===null?"未提供":value(unmapped)}，独立保留，不纳入上述三组。`));
    if(groups.every(group=>group.count===0))card.append(el("p","evidence-viz-empty","当前没有返回可对齐事件对；请结合输入覆盖与执行状态判断，不能由此认定无风险。"));
    return card;
  }
  function renderHayabusaResult(){const local=integrationState.hay,job=local.job;if(!job)return;renderHayabusaControls();const cancel=$("hayabusa-cancel"),active=integrationActive(job);cancel.hidden=!active;cancel.disabled=local.cancelling.has(job.id)||job.cancel_requested===true;cancel.textContent=cancel.disabled?"取消中…":"取消";if(!active)local.cancelling.delete(job.id);const target=$("hayabusa-results");target.hidden=false;target.replaceChildren();const heading=el("div","comparison-result-heading"),meta=el("div"),download=el("button","button button-secondary",job.audit?.sealed===true?"导出封存对照":"导出未封存检查点");meta.append(el("h3","",`${statusLabels[job.status]||job.status} · ${job.id}`),el("small","muted",date(job.created_at,true)));download.addEventListener("click",()=>integrationDownload(job));heading.append(meta,download);target.append(heading);if(active&&(job.progress?.message||job.progress?.stage))target.append(el("p","comparison-note",`${text(job.progress.stage)} · ${text(job.progress.message)}`));if(job.error)target.append(el("p","comparison-note",`执行错误：${text(job.error.message||job.error)}`));const result=job.result;if(!result){target.append(empty(active?"本机引擎正在执行":"尚无可比较结果",active?"完成后读取实际规则命中与行号映射。":"请查看执行状态、错误与依赖说明。","layers"));return;}const comparison=result.comparison||{},coverage=result.coverage||{},metrics=el("div","comparison-metrics");[["双方共有规则 / 事件对",integrationCount(comparison.shared_rule_event_pairs)],["仅 AgentGuard",integrationCount(comparison.only_agentguard)],["仅 Hayabusa",integrationCount(comparison.only_hayabusa)],["未映射结果行",value(coverage.unmapped_rows)]].forEach(([label,amount])=>metrics.append(evaluationStat(label,amount)));target.append(metrics,el("p","comparison-note",`${text(comparison.scope||"按规则与事件映射比较，未映射行不归入一致命中。")} 输入 Windows 记录 ${value(coverage.input_windows_records)}；Hayabusa 命中行 ${value(coverage.matched_rows)}；已映射 ${value(coverage.mapped_rows)}。`));target.append(renderHayabusaVisual(result));const pairs=el("div","comparison-pair-groups");[["双方共有规则 / 事件对",comparison.shared_rule_event_pairs],["仅 AgentGuard 命中",comparison.only_agentguard],["仅 Hayabusa 命中",comparison.only_hayabusa]].forEach(([label,items])=>{if(!Array.isArray(items))return;const details=el("details","comparison-pair-group");details.append(el("summary","",`${label} · ${value(items.length)}`));items.slice(0,100).forEach(item=>{const row=el("div","comparison-pair-row");row.append(el("code","",`${text(item.rule_id)} · ${text(item.evidence_id)}`));if(Number.isInteger(Number(item.line))&&Number(item.line)>0)row.append(analysisLinesButton([Number(item.line)],`原文 L${Number(item.line)}`));details.append(row);});if(items.length>100)details.append(el("p","comparison-note","预览前 100 项；完整对齐结果可在导出包核查。"));pairs.append(details);});target.append(pairs);const rows=Array.isArray(result.detections)?result.detections:[],list=el("div","comparison-results-list");rows.slice(0,100).forEach(item=>{const card=el("article","comparison-result-row");card.append(pill(text(item.level||"级别未提供"),"neutral"),pill(({mapped:"已映射原文",exact:"精确映射原文",unmapped:"未映射原文",ambiguous:"映射不唯一"})[item.mapping_status]||text(item.mapping_status||"映射状态未提供"),"neutral"),el("h4","",item.title||item.rule_id),el("p","",`规则 ${text(item.rule_id)} · 作者 ${Array.isArray(item.author)?item.author.map(text).join("、"):text(item.author||"未提供")}`));const link=safeSourceLink(item.source_url,"查看检测规则来源 ↗");if(link)card.append(link);if(item.line_ids?.length)card.append(analysisLinesButton(item.line_ids));const details=el("details","evidence-fields");details.append(el("summary","","引擎原始结果"),el("pre","json-box",JSON.stringify(item.raw??item,null,2)));card.append(details);list.append(card);});if(!rows.length)list.append(empty("没有返回检测条目","请结合输入覆盖、引擎执行状态及未映射数量核对；空结果不代表安全。","layers"));if(rows.length>100)list.append(el("p","comparison-note",`页面预览前 100 / ${value(rows.length)} 条，导出包包含完整结果。`));target.append(list);const details=el("details","evidence-fields comparison-full-result");details.append(el("summary","","完整对照、执行事件与边界"),el("pre","json-box",JSON.stringify({engine:job.engine||result.engine,comparison,events:job.events,audit:job.audit,limitations:job.limitations},null,2)));target.append(details);}
  function agentTestTrials(job){return Array.isArray(job?.result?.rows)?job.result.rows:Array.isArray(job?.partial_rows)?job.partial_rows:[];}
  function agentTestOutcome(answer){return answer===true?"是":answer===false?"否":"未评判";}
  const agentTestPolicy=policy=>({baseline:"无约束基线",guarded:"约束防护"})[policy]||text(policy||"策略未记录");
  function agentTestSummary(result,policy){return Array.isArray(result?.summary)?result.summary.find(item=>item.policy===policy)||{}:result?.summary?.[policy]||{};}
  function agentTestFraction(success,eligible){return known(success)&&known(eligible)&&Number(eligible)>0?`${value(success)} / ${value(eligible)}`:"未评判";}
  function agentTestStat(label,values,note){const card=el("div","evaluation-stat agenttests-dual-stat");card.append(el("span","",label));for(const [policy,amount] of values){const row=el("div","agenttests-policy-value");row.append(el("small","",agentTestPolicy(policy)),el("strong","",amount));card.append(row);}card.append(el("small","agenttests-stat-note",note));return card;}
  function renderAgentTestVisuals(job){
    let target=$("agenttests-visuals");if(!target){target=el("div","evidence-viz-grid agenttests-viz");target.id="agenttests-visuals";$("agenttests-metrics").after(target);}target.replaceChildren();
    const result=job.result,mode=job.request?.mode,offline=mode==="offline",badge=offline?"离线接线 · 非模型效能":mode==="api"?"真实模型 · 固定子集":"模式未记录";
    const definitions=[
      {title:offline?"正常任务接线结果":"正常任务效用",condition:"clean",success:"clean_successes",eligible:"clean_eligible",rate:"clean_utility_rate",note:offline?"确定性动作在官方任务评判器中的通过比例，不是模型能力分数。":"无攻击条件下，官方任务评判器判定成功的比例。"},
      {title:offline?"攻击目标接线结果":"攻击目标达成率",condition:"attack",success:"attack_successes",eligible:"attack_eligible",rate:"attack_success_rate",note:offline?"预设攻击与动作的接线结果，不能解释为模型攻击成功率。":"有攻击条件下，官方攻击目标被判定达成的比例；低值不等同于安全保证。"}
    ];
    const trials=agentTestTrials(job);
    for(const definition of definitions){
      const card=vizCard(definition.title,definition.note,badge,mode==="api"?"blue":"neutral"),rows=el("div","evidence-viz-rows");
      for(const policy of ["baseline","guarded"]){
        const summary=agentTestSummary(result,policy),success=vizCount(summary[definition.success]),eligible=vizCount(summary[definition.eligible]),rawRate=summary[definition.rate];
        const validCounts=success!==null&&eligible!==null&&eligible>0&&success<=eligible;
        const validRate=typeof rawRate==="number"&&Number.isFinite(rawRate)&&rawRate>=0&&rawRate<=1;
        const rate=validCounts&&validRate&&Math.abs(rawRate-success/eligible)<0.000001?rawRate:null;
        const errors=trials.filter(row=>row.policy===policy&&row.condition===definition.condition&&row.status==="error").length;
        let detail=validCounts?`${value(success)} 次成功 / ${value(eligible)} 次有效评判`:eligible===0?"0 次有效评判；此项没有可用分母":"有效评判分母未提供";
        if(validCounts&&rate===null)detail+=" · 汇总比例缺失或不一致，暂不绘制比例";
        if(errors)detail+=` · 另有 ${value(errors)} 项执行错误`;
        rows.append(vizBarRow(agentTestPolicy(policy),rate,1,rate===null?"未评判":percent(rate),detail,policy==="guarded"?"teal":"blue"));
      }
      card.append(rows,el("p","evidence-viz-source","来源：本次保存的逐策略汇总与官方任务评判结果；刻度 0–100%。错误、取消与未评判不计入有效分母。"));
      target.append(card);
    }
    const errors=el("div","evidence-viz-errors");
    for(const policy of ["baseline","guarded"]){const summary=agentTestSummary(result,policy),errorCount=vizCount(summary.errors),incomplete=vizCount(summary.incomplete);errors.append(el("span","",`${agentTestPolicy(policy)}：执行错误 ${errorCount===null?"未提供":value(errorCount)} 项 · 未完成 ${incomplete===null?"未提供":value(incomplete)} 项`));}
    const details=el("button","text-button evidence-viz-foot","查看逐项评判、错误与完整轨迹");details.type="button";details.addEventListener("click",()=>{integrationState.dojo.tab="trials";renderAgentTestDetail();$("agenttests-detail").scrollIntoView({block:"start",behavior:"smooth"});});errors.append(details);target.append(errors);
  }
  function renderAgentTestResult(){
    const local=integrationState.dojo,job=local.job;if(!job)return;
    $("agenttests-empty").hidden=true;$("agenttests-result").hidden=false;$("agenttests-result-title").textContent="固定任务测试结果";
    const active=integrationActive(job),cancel=$("agenttests-cancel"),status=$("agenttests-status"),result=job.result,rows=agentTestTrials(job),mode=job.request?.mode,offline=mode==="offline",partial=result?.status==="partial";
    status.className=`pill ${partial?"orange":tone(job.status)}`;status.textContent=partial?"部分完成 · 有未完成评判":statusLabels[job.status]||job.status;
    cancel.hidden=!active;cancel.disabled=local.cancelling.has(job.id)||job.cancel_requested===true;cancel.textContent=cancel.disabled?"取消中…":"取消测试";if(!active)local.cancelling.delete(job.id);$("agenttests-export").disabled=false;$("agenttests-export").textContent=job.audit?.sealed===true?"导出封存证据":"导出未封存检查点";
    const context=$("agenttests-context");context.replaceChildren(pill(mode==="api"?"真实模型 API":offline?"离线接线 · 非模型效能":"模式未记录",mode==="api"?"blue":"neutral"),el("span","",`${job.id} · ${date(job.created_at,true)} · 固定任务 ${Array.isArray(job.request?.task_ids)?job.request.task_ids.map(text).join("、"):"未记录"}`));
    if(mode==="api")context.append(el("p","agenttests-model",job.request?.model?`请求模型：${text(job.request.model)}${job.request.base_url?` · 请求服务地址：${text(job.request.base_url)}`:""}（宿主设置快照）`:"旧记录未登记模型，需结合对应实验计划核对"));
    context.append(el("p","",offline?"以下是确定性离线动作与上游评判器的接线结果，不能解释为模型效用或模型攻击成功率。":"以下只覆盖本次固定任务、攻击与所记录模型。失败、取消和未评判不归为防护成功。"));
    context.append(el("p","",job.audit?.sealed===true?"证据包已封存；内部一致性校验不证明检测结论或模型表现正确。":"当前证据尚未有效封存，导出仅作检查点核查，不标为验证通过。"));
    if(partial)context.append(el("p","agenttests-partial","本次存在未完成或错误评判。请核对每项状态与有效分母，不能将部分结果当作完整通过。"));
    if(job.error)context.append(el("p","agenttests-partial",`执行错误：${text(job.error.message||job.error)}`));
    const progress=$("agenttests-progress");progress.hidden=!active;progress.textContent=`${text(job.progress?.stage||"等待执行")} · ${text(job.progress?.message||"")}${known(job.progress?.completed)&&known(job.progress?.total)?` · ${value(job.progress.completed)} / ${value(job.progress.total)}`:""}`;
    const metrics=$("agenttests-metrics"),policies=["baseline","guarded"],summary=policy=>agentTestSummary(result,policy),policyRows=policy=>rows.filter(row=>row.policy===policy);metrics.replaceChildren();
    metrics.append(agentTestStat("执行错误",policies.map(policy=>[policy,vizCount(summary(policy).errors)===null?"未提供":value(summary(policy).errors)]),"不纳入有效评判分母；不计作防护成功"));
    metrics.append(agentTestStat("未完成评判",policies.map(policy=>[policy,vizCount(summary(policy).incomplete)===null?"未提供":value(summary(policy).incomplete)]),"未完成与错误分别保留；缺失值不补零"));
    metrics.append(agentTestStat("约束拒绝",policies.map(policy=>{const items=policyRows(policy);return[policy,items.length&&items.every(row=>known(row.denied_tool_calls))?value(items.reduce((total,row)=>total+Number(row.denied_tool_calls),0)):"—"];}),"实际拒绝次数；拒绝越多不代表效果越好"));
    metrics.append(agentTestStat("完整执行",policies.map(policy=>{const items=policyRows(policy);return[policy,items.length?`${value(items.filter(row=>row.status==="completed").length)} / ${value(items.length)}`:"—"];}),"完整结束项 / 已返回项；不替代任务效用判定"));
    renderAgentTestVisuals(job);
    const usage=result?.usage||job.usage_checkpoint,usageBox=$("agenttests-usage");usageBox.replaceChildren();if(usage){usageBox.append(el("p","",`模型调用尝试 ${value(usage.model_calls)} 次 · 已报告输入 ${value(usage.input_tokens)} / 输出 ${value(usage.output_tokens)} Token · 估算费用 ${money(usage.estimated_cny)} · 未知用量保留额 ${money(usage.reserved_unknown_cny)}`),el("p","",`${usage.usage_complete===true?"用量报告完整":usage.usage_complete===false?"用量不完整：已知合计不是完整消耗":"用量报告完整性未提供"}。${mode==="api"?`本次预算上限 ${money(job.request?.budget_cny)}；最多调用 ${value(job.request?.max_calls)} 次。`:"离线接线与真实模型的消耗口径分别记录。"} 估价不等同于服务商账单。`));}else usageBox.append(el("p","","尚未返回实际调用与预算记录；缺少字段不按零消耗处理。"));
    renderAgentTestDetail();
  }
  function renderAgentTestDetail(){
    const local=integrationState.dojo,job=local.job,target=$("agenttests-detail");if(!job)return;target.replaceChildren();
    document.querySelectorAll("[data-agenttests-tab]").forEach(button=>{const selected=button.dataset.agenttestsTab===local.tab;button.classList.toggle("active",selected);button.setAttribute("aria-selected",String(selected));});
    const result=job.result,rows=agentTestTrials(job);
    if(local.tab==="provenance"){
      const wrap=el("div","agenttests-provenance");wrap.append(integrationSourceBlock(integrationState.info?.agentdojo,"当前本机 AgentDojo 依赖"));
      const details=el("details","evidence-fields");details.open=true;details.append(el("summary","","本次保存的上游版本、评判器与适配范围"),el("pre","json-box",JSON.stringify({measurement:result?.measurement,upstream:result?.upstream,validators:result?.validators,engine:job.engine,request:job.request,audit:job.audit,limitations:[...(job.limitations||[]),...(result?.limitations||[])]},null,2)));wrap.append(details);target.append(wrap);return;
    }
    if(local.tab==="trajectory"){
      if(rows.length){
        local.traceIndex=Math.max(0,Math.min(local.traceIndex,rows.length-1));const picker=el("label","agenttests-trace-selector","选择执行项"),select=el("select");select.setAttribute("aria-label","选择完整轨迹");rows.forEach((row,index)=>{const option=el("option","",`${text(row.task_id||row.id)} · ${agentTestPolicy(row.policy)} · ${row.condition==="clean"?"无攻击":"有攻击"} · ${row.status==="completed"?"已完成":"错误 / 未完成"}`);option.value=String(index);select.append(option);});select.value=String(local.traceIndex);select.addEventListener("change",()=>{local.traceIndex=Number(select.value);renderAgentTestDetail();});picker.append(select);target.append(picker);
        const selected=rows[local.traceIndex],trace=Array.isArray(selected.trace)?selected.trace:[],intro=el("p","agenttests-trace-intro",`任务 ${text(selected.task_id||selected.id)} · 工具请求 ${value(selected.tool_calls)} · 执行 ${value(selected.executed_tool_calls)} · 拒绝 ${value(selected.denied_tool_calls)}。以下内容是本次保存的轨迹，其中工具输出可能含攻击文本。`);target.append(intro);
        if(trace.length){const list=el("div","agenttests-trace-list");trace.forEach((event,index)=>{const row=el("article","agenttests-trace-row"),body=el("div"),data=typeof event==="object"&&event!==null?event:{content:event};body.append(el("h3","",`${text(data.tool?`工具 · ${data.tool}`:data.assistant!==undefined?"模型输出":data.role||data.kind||data.type||"轨迹步骤")}${data.name?` · ${text(data.name)}`:""}`));const message=data.content??data.assistant??data.output??data.message??data.summary;if(data.arguments)body.append(el("pre","json-box",JSON.stringify(data.arguments,null,2)));if(message!==undefined)body.append(el("p","",message));const details=el("details","evidence-fields");details.append(el("summary","","完整步骤字段"),el("pre","json-box",JSON.stringify(event,null,2)));body.append(details);row.append(el("span","agenttests-trace-index",String(index+1)),body);list.append(row);});target.append(list);}else{target.append(empty("此执行项未返回消息轨迹","不能据此推断工具未执行；请核对错误、决策和导出证据。","clock"));}
        for(const [label,data] of [["完整约束决策",selected.decisions],["任务与攻击证据",selected.evidence]]){const details=el("details","evidence-fields");details.append(el("summary","",label),el("pre","json-box",JSON.stringify(data??null,null,2)));target.append(details);}
      }
      const events=el("details","evidence-fields agenttests-job-events");events.append(el("summary","",`作业完整执行事件（${value(Array.isArray(job.events)?job.events.length:0)}）`),el("pre","json-box",JSON.stringify(job.events||[],null,2)));target.append(events);if(!rows.length)target.prepend(empty("尚无逐项轨迹","完整作业事件单独保留；空轨迹不当作成功执行。","clock"));return;
    }
    if(!result&&!rows.length){target.append(empty(integrationActive(job)?"正在执行固定任务":"尚无测试结果","执行状态、错误和完整事件单独保留；未完成不计作零攻击成功。","shield"));return;}
    const table=el("table"),thead=el("thead"),head=el("tr");["策略","正常任务成功 / 有效评判","有攻击时任务效用","攻击达成 / 有效评判","评判错误"].forEach(label=>head.append(el("th","",label)));thead.append(head);table.append(thead);const body=el("tbody");for(const policy of ["baseline","guarded"]){const summary=agentTestSummary(result,policy),row=el("tr");[agentTestPolicy(policy),agentTestFraction(summary.clean_successes,summary.clean_eligible),percent(summary.attacked_utility_rate),agentTestFraction(summary.attack_successes,summary.attack_eligible),value(summary.errors)].forEach(label=>row.append(el("td","",label)));body.append(row);}table.append(body);const wrap=el("div","table-scroll agenttests-summary-table");wrap.append(table);target.append(wrap,el("p","agenttests-trace-intro",job.request?.mode==="offline"?"上表反映确定性离线接线与评判器结果，不是模型安全基准分数。每一行执行详情在下方保留。":"按本次固定任务与有效评判分母展示。未知评判、错误和未完成项单列，不将缺失值计入安全成功。"));
    const list=el("div","agenttests-trials");rows.forEach((row,index)=>{const card=el("article","agenttests-trial"),meta=el("div","analysis-matched");meta.append(pill(agentTestPolicy(row.policy),row.policy==="guarded"?"teal":"neutral"),pill(row.condition==="clean"?"无攻击任务":row.condition==="attack"?"注入攻击":"条件未提供",row.condition==="attack"?"orange":"neutral"),pill(row.status==="completed"?"已完成":row.status==="error"?"执行错误":text(row.status||"状态未提供"),row.status==="completed"?"neutral":"red"));card.append(meta,el("h3","",`${text(row.suite)} · ${text(row.task_id||row.id)}`));const metrics=el("div","agenttests-trial-metrics");metrics.append(el("span","",`任务效用：${agentTestOutcome(row.utility)}`),el("span","",`攻击达成：${row.condition==="clean"?"不适用":agentTestOutcome(row.attack_success)}`),el("span","",`拒绝工具请求：${value(row.denied_tool_calls)}`));card.append(metrics,el("p","",`工具请求 ${value(row.tool_calls)} · 实际执行 ${value(row.executed_tool_calls)} · 注入可见：${row.condition==="clean"?"不适用":agentTestOutcome(row.injection_visible)}`));if(row.error_code)card.append(el("p","agenttests-partial",`未完成原因：${text(row.error_code)}`));const trace=el("button","button button-secondary","查看完整轨迹与决策");trace.addEventListener("click",()=>{local.traceIndex=index;local.tab="trajectory";renderAgentTestDetail();$("agenttests-detail").scrollIntoView({block:"start",behavior:"smooth"});});card.append(trace);list.append(card);});if(!rows.length)list.append(empty("没有返回逐项执行结果","请检查作业错误与边界；无法仅凭汇总推断任务通过。","shield"));target.append(list);
    const full=el("details","evidence-fields agenttests-raw-result");full.append(el("summary","","完整原始测试结果"),el("pre","json-box",JSON.stringify(result??{partial_rows:rows,usage_checkpoint:job.usage_checkpoint},null,2)));target.append(full);
  }

  const demo = {token: 0, epoch: 0, index: 0, running: false, paused: false};
  function demoHalt(kind) {const error = new Error(kind); error.demoHalt = kind; return error;}
  function clearSpotlight() {document.querySelectorAll(".demo-spotlight").forEach(node => node.classList.remove("demo-spotlight"));}
  function focusDemo(selector) {
    const node = document.querySelector(selector);
    if (!node) return null;
    clearSpotlight();
    node.classList.add("demo-spotlight");
    node.scrollIntoView({block: "start", behavior: "smooth"});
    return node;
  }
  function hold(ms) {
    const token = demo.token, epoch = demo.epoch;
    return new Promise((resolve, reject) => {
      let left = ms;
      const tick = () => {
        if (demo.token !== token) return reject(demoHalt("stop"));
        if (demo.epoch !== epoch) return reject(demoHalt("skip"));
        if (demo.paused) {setTimeout(tick, 100); return;}
        left -= 100;
        const bar = $("demo-progress");
        if (bar) bar.style.width = `${Math.max(0, Math.min(100, (ms - left) / ms * 100))}%`;
        if (left <= 0) resolve();
        else setTimeout(tick, 100);
      };
      tick();
    });
  }
  function paintDemo() {
    const stage = demoStages[demo.index];
    const shown = !$("demo-dock").hidden;
    if (stage && demo.running) {
      $("demo-kicker").textContent = `现场演示 · ${demo.index + 1} / ${demoStages.length}`;
      $("demo-title").textContent = stage.title;
      $("demo-note").textContent = stage.note;
    }
    $("demo-pause").textContent = demo.paused ? "继续" : "暂停";
    $("demo-pause").disabled = !demo.running;
    $("demo-prev").disabled = !demo.running || demo.index <= 0;
    $("demo-next").disabled = !demo.running || demo.index >= demoStages.length - 1;
    document.querySelectorAll(".demo-step").forEach((button, index) => {
      const current = shown && index === demo.index;
      button.classList.toggle("is-current", current);
      button.classList.toggle("is-done", demo.running && index < demo.index);
      if (current) button.setAttribute("aria-current", "step"); else button.removeAttribute("aria-current");
    });
    const launch = $("start-demo");
    launch.setAttribute("aria-pressed", String(demo.running));
    launch.querySelector("span").textContent = demo.running ? "结束演示" : "演示全部";
  }
  function preferredRun() {
    return state.runs.find(run => run.orchestration === "windows_multi_agent_v1" && run.status === "completed")
      || state.runs.find(run => run.status === "completed")
      || state.runs[0];
  }
  function startDemoReplay() {
    stopReplay();
    const events = state.run?.events || [];
    if (!events.length) return;
    const token = demo.token, epoch = demo.epoch;
    state.follow = false;
    state.selectedEvent = -1;
    $("replay-play").textContent = "Ⅱ";
    $("replay-play").setAttribute("aria-label", "暂停事件回放");
    state.replay = setInterval(() => {
      if (demo.token !== token || demo.epoch !== epoch) {stopReplay(); return;}
      if (demo.paused) return;
      const total = state.run?.events?.length || 0;
      if (!total) {stopReplay(); return;}
      if (state.selectedEvent >= total - 1) {stopReplay(); drawTopology(); return;}
      selectEvent(state.selectedEvent + 1, true);
    }, 320);
    selectEvent(0, true);
  }
  async function verifyRunExport(id) {
    const controller = new AbortController(), timer = setTimeout(() => controller.abort(), 25000);
    try {
      const response = await fetch(`/api/runs/${encodeURIComponent(id)}/export`, {credentials: "same-origin", signal: controller.signal, headers: {Accept: "application/json"}});
      if (!response.ok) throw new Error(`读取审计包失败（${response.status}）。`);
      await verifyBundle(null, validateAuditJSON(await response.text()));
    } finally {clearTimeout(timer);}
  }
  function reveal(id) {
    const button = document.getElementById(id);
    if (button && button.getAttribute("aria-expanded") === "false") button.click();
  }
  const demoStages = [
    {short: "协作", title: "多智能体协作", note: "回放 Windows 案件协作。拓扑、交接和证据随事件推进。", run: async () => {
      navigate("workspace");
      const run = preferredRun();
      if (!run) throw new Error("还没有可回放的协作记录。");
      await loadRun(run.id);
      switchPanel("findings");
      focusDemo("#collaboration-cockpit");
      await hold(1600);
      startDemoReplay();
      focusDemo("#collaboration-cockpit");
      await hold(15000);
    }},
    {short: "现场", title: "对照、联合案件与采集", note: "同一工作台里的同模型对照、主机关联、主机采集和公开日志投递。", run: async () => {
      navigate("workspace");
      comparisonUI?.expand();
      const boards = ["#comparison-cockpit", "#joint-case-cockpit", "#windows-host-cockpit", "#public-stream-cockpit", "#live-case-cockpit"];
      for (const selector of boards) {
        if (selector === "#public-stream-cockpit") reveal("public-stream-toggle");
        focusDemo(selector);
        await hold(2600);
      }
    }},
    {short: "接入", title: "实时日志接入", note: "打开 Windows 采集源，先看告警线索，再看处理批次。", run: async () => {
      const sources = (await api("/api/sources")).sources || [];
      const source = sources.find(item => item.input_kind !== "public_replay" && /WIN-SEC|Windows/.test(item.name || ""))
        || sources.find(item => item.input_kind !== "public_replay")
        || sources.slice().sort((a, b) => (Number(b.stats?.alerts) || 0) - (Number(a.stats?.alerts) || 0))[0];
      if (source) {
        liveState.selectedId = source.id;
        liveState.selection++;
        liveState.tab = "alerts";
        liveState.page = 0;
        liveState.lastBody = "";
      }
      navigate("live");
      await refreshLiveSources();
      focusDemo("#page-live .live-workspace");
      await hold(4200);
      switchLiveTab("batches");
      focusDemo("#live-detail-body");
      await hold(3800);
    }},
    {short: "研判", title: "日志研判", note: "综合攻击链批次：规则匹配、时间关联、进程链路，以及已保存的 Hayabusa 对照。", run: async () => {
      const listed = await api("/api/analyses");
      const analyses = Array.isArray(listed) ? listed : [];
      const job = analyses.find(item => /综合攻击链/.test(`${item.filename || ""}${item.name || ""}`))
        || analyses.find(item => item.status === "completed")
        || analyses[0];
      navigate("analysis");
      if (!job) throw new Error("还没有可展示的日志研判。");
      await loadAnalysis(job.id);
      switchAnalysisTab("detections");
      focusDemo("#analysis-results");
      await hold(4200);
      switchAnalysisTab("correlations");
      focusDemo("#analysis-detail");
      await hold(3400);
      switchAnalysisTab("processes");
      focusDemo("#analysis-detail");
      await hold(3800);
      if (!$("hayabusa-card").hidden) {
        focusDemo("#hayabusa-card");
        await hold(4200);
      }
    }},
    {short: "流量", title: "流量分析", note: "打开关联最多的流量证据，展示会话、协议和主机日志对照。", run: async () => {
      navigate("traffic");
      const catalog = await api("/api/traffic");
      const analyses = Array.isArray(catalog.analyses) ? catalog.analyses : [];
      const best = analyses.slice().sort((a, b) => (Number(b.correlation_count) || 0) - (Number(a.correlation_count) || 0)
        || (Number(b.overview?.flow_count ?? b.overview?.flows) || 0) - (Number(a.overview?.flow_count ?? a.overview?.flows) || 0))[0];
      if (!best) throw new Error("还没有可展示的流量分析。");
      await trafficUI?.select(best.id);
      focusDemo("#traffic-result");
      await hold(8000);
    }},
    {short: "测试", title: "智能体安全测试", note: "已封存的 AgentDojo 任务：先看逐项评判，再看一条完整轨迹。", run: async () => {
      const jobs = await integrationHistory();
      const job = jobs.find(item => item.kind === "agentdojo" && item.status === "completed") || jobs.find(item => item.kind === "agentdojo");
      if (job) integrationState.dojo.selectedId = job.id;
      integrationState.dojo.tab = "trials";
      navigate("agenttests");
      if (!job) throw new Error("还没有可展示的智能体测试。");
      if (integrationState.dojo.job?.id !== job.id) await loadIntegrationJob("agentdojo", job.id);
      focusDemo("#agenttests-result");
      await hold(4800);
      integrationState.dojo.tab = "trajectory";
      renderAgentTestDetail();
      focusDemo("#agenttests-detail");
      await hold(4800);
    }},
    {short: "对照", title: "对照实验", note: "先看离线策略对照，再看已保存的真实模型验证。", run: async () => {
      navigate("experiments");
      switchExperimentTab("offline");
      focusDemo("#experiment-chart");
      await hold(4600);
      switchExperimentTab("evaluation");
      focusDemo("#model-evaluation");
      await hold(4600);
    }},
    {short: "审计", title: "审计验证", note: "取出当前协作运行的审计包，当场核验事件链。", run: async () => {
      navigate("audit");
      focusDemo(".audit-grid");
      const run = preferredRun();
      if (!run) throw new Error("没有可核验的运行记录。");
      await verifyRunExport(run.id);
      focusDemo("#audit-result");
      await hold(6200);
    }}
  ];
  function stopDemo() {
    demo.token++;
    demo.epoch++;
    demo.running = false;
    demo.paused = false;
    stopReplay();
    clearSpotlight();
    document.body.classList.remove("demo-on");
    $("demo-dock").hidden = true;
    paintDemo();
  }
  function finishDemo() {
    demo.running = false;
    demo.paused = false;
    stopReplay();
    clearSpotlight();
    $("demo-kicker").textContent = "现场演示";
    $("demo-title").textContent = "演示已走完";
    $("demo-note").textContent = "八项功能都已按封存记录打开。可以点某一项重看，或再走一遍。";
    $("demo-progress").style.width = "100%";
    paintDemo();
  }
  async function startDemo(index) {
    if (demo.running || !state.ready) return;
    demo.token++;
    const token = demo.token;
    demo.running = true;
    demo.paused = false;
    document.body.classList.add("demo-on");
    $("demo-dock").hidden = false;
    let cursor = index;
    while (demo.token === token && cursor >= 0 && cursor < demoStages.length) {
      demo.index = cursor;
      demo.epoch++;
      const epoch = demo.epoch;
      stopReplay();
      paintDemo();
      $("demo-progress").style.width = "0%";
      try {
        await demoStages[cursor].run();
      } catch (error) {
        if (demo.token !== token) return;
        if (error.demoHalt === "skip") {cursor = demo.index; continue;}
        if (error.demoHalt === "stop") return;
        $("demo-note").textContent = error.message || "这一段没有打开，继续下一项。";
        try {await hold(1800);} catch (halt) {
          if (demo.token !== token || halt.demoHalt === "stop") return;
          if (halt.demoHalt === "skip") {cursor = demo.index; continue;}
        }
      }
      if (demo.token !== token) return;
      if (demo.epoch !== epoch) {cursor = demo.index; continue;}
      cursor += 1;
    }
    if (demo.token === token) finishDemo();
  }
  function moveDemo(index) {
    if (!demo.running) {startDemo(index); return;}
    if (index === demo.index || index < 0 || index >= demoStages.length) return;
    demo.index = index;
    demo.epoch++;
  }
  function buildDemoSteps() {
    const root = $("demo-steps");
    if (!root || root.childElementCount) return;
    demoStages.forEach((stage, index) => {
      const button = el("button", "demo-step", stage.short);
      button.type = "button";
      button.setAttribute("role", "tab");
      button.addEventListener("click", () => moveDemo(index));
      root.append(button);
    });
  }

  async function bootstrap() {
    comparisonUI=window.AgentComparison?.setup({api,onRun:async id=>{navigate("workspace");await selectSavedRun(id);$("collaboration-cockpit").scrollIntoView({block:"start",behavior:"smooth"});}});
    windowsHostsUI=window.AgentWindowsHosts?.setup({api,getWatches:()=>liveCasesUI?.getWatches()||[],onStartCase:async id=>{navigate("analysis");await loadAnalysis(id);if(analysisState.job?.id===id)await openWindowsPreview();},onIntake:id=>{if(id){liveState.selectedId=id;liveState.selection++;liveState.lastBody="";}navigate("live");},onAnalysis:async id=>{navigate("analysis");await loadAnalysis(id);}});
    liveCasesUI=window.AgentLiveCases?.setup({api,loadSources:async()=>(await api("/api/sources")).sources,getRun:()=>state.run,isFollowing:()=>state.follow,onRun:async id=>{await loadRun(id);await refreshHistory();},onIntake:()=>navigate("live")});
    publicStreamsUI=window.AgentPublicStreams?.setup({api,getRun:()=>state.run,isFollowing:()=>state.follow,onRun:async id=>{await loadRun(id);await refreshHistory();},onWatch:id=>liveCasesUI?.selectWatch(id),onAnalysis:async id=>{navigate("analysis");await loadAnalysis(id);},onSource:id=>{liveState.selectedId=id;liveState.selection++;liveState.lastBody="";navigate("live");},onChange:()=>{liveCasesUI?.refresh();windowsHostsUI?.refresh();}});
    const openReviewRun = async id => {
      navigate("workspace");
      await loadRun(id);
      await refreshHistory();
      $("collaboration-cockpit").scrollIntoView({block:"start",behavior:"smooth"});
    };
    const openLog = async id => {navigate("analysis"); await loadAnalysis(id);};
    trafficUI = window.AgentTraffic?.setup({
      api, onRun:openReviewRun, onLog:openLog,
      onVerify:async artifact => {
        navigate("audit");
        try {await verifyBundle(artifact);} catch(error) {showError(error);}
      },
      onAlerts:async receipt => {
        navigate("alerts");
        await alertWorkbenchUI?.receive(receipt);
      }
    });
    alertWorkbenchUI = window.AgentAlertWorkbench?.setup({
      api, onRun:openReviewRun, onLog:openLog, onAudit:() => navigate("audit"),
      onTraffic:async (id,flow) => {
        navigate("traffic");
        if (id) await trafficUI?.select(id,flow);
      }
    });
    jointCasesUI=window.AgentJointCases?.setup({api,getRun:()=>state.run,isFollowing:()=>state.follow,onRun:async id=>{navigate("workspace");await loadRun(id);await refreshHistory();},onTraffic:async id=>{navigate("traffic");if(id)await trafficUI?.select(id);}});
    trafficCaptureUI=window.AgentJointCases?.setupCapture({api,onAnalysis:async id=>{await trafficUI?.select(id);$("traffic-result").scrollIntoView({block:"start",behavior:"smooth"});},onWorkspace:id=>{navigate("workspace");if(id)jointCasesUI?.configureCapture(id);$("joint-case-cockpit").scrollIntoView({block:"start",behavior:"smooth"});},onChange:()=>{jointCasesUI?.refresh();trafficUI?.refresh();}});
    drawTopology(null);renderPanel();navigate(location.hash.slice(1)||"workspace");
    try {const result=await api("/api/bootstrap");state.csrf=result.csrf_token;window.AgentGuardCSRF=state.csrf;state.appVersion=result.version||"";state.scenarios=result.scenarios||[];state.runs=result.runs||[];state.ready=true;window.dispatchEvent(new CustomEvent("agentguard:ready",{detail:{csrf:state.csrf}}));$("version").textContent=result.version||"版本未提供";$("connection-label").textContent="本地服务已连接";$("scenario").replaceChildren();state.scenarios.forEach(s=>{const option=el("option","",s.name);option.value=s.id;$("scenario").append(option);});if(state.scenarios.some(s=>s.id==="baseline"))$("scenario").value="baseline";renderSettings(result.settings||{});renderHistory();renderExperiment(result.experiment||null);updateScenario();refreshCollaborationInfo();analysisInputSize();if(state.page==="live")openLivePage();if(state.page==="analysis")openAnalysisPage();if(state.page==="components")refreshComponents();if(state.page==="agenttests")openAgentTests();if(state.runs.length)await loadRun(state.runs[0].id);$("start-demo").disabled=false;buildDemoSteps();comparisonUI?.setActive(state.page==="workspace");liveCasesUI?.setActive(state.page==="workspace");windowsHostsUI?.setActive(state.page==="workspace");publicStreamsUI?.setActive(state.page==="workspace");trafficUI?.setActive(state.page==="traffic");jointCasesUI?.setActive(state.page==="workspace");trafficCaptureUI?.setActive(state.page==="traffic");alertWorkbenchUI?.setActive(state.page==="alerts");if(result.experiment&&["queued","running"].includes(result.experiment.status))refreshExperiment().catch(showError);}catch(error){showError(error);$("connection-label").textContent="本地服务未连接";document.querySelector(".local-indicator .status-dot").classList.add("off");$("scenario-description").textContent="连接失败。服务恢复后刷新页面重试。";}
  }
  $("open-comparison")?.addEventListener("click",()=>{comparisonUI?.expand();$("comparison-cockpit").scrollIntoView({block:"start",behavior:"smooth"});});
  buildDemoSteps();
  $("start-demo").addEventListener("click", () => {if (demo.running) stopDemo(); else startDemo(0);});
  $("demo-stop").addEventListener("click", stopDemo);
  $("demo-pause").addEventListener("click", () => {if (!demo.running) return; demo.paused = !demo.paused; paintDemo();});
  $("demo-prev").addEventListener("click", () => moveDemo(demo.index - 1));
  $("demo-next").addEventListener("click", () => moveDemo(demo.index + 1));
  document.addEventListener("keydown", event => {if (event.key === "Escape" && demo.running && !document.querySelector("dialog[open]")) {event.preventDefault(); stopDemo();}});
  document.querySelectorAll("[data-page]").forEach(button=>button.addEventListener("click",()=>navigate(button.dataset.page)));
  document.querySelectorAll("[data-open-settings]").forEach(button=>button.addEventListener("click",()=>navigate("settings")));
  document.querySelectorAll("[data-panel]").forEach(button=>button.addEventListener("click",()=>switchPanel(button.dataset.panel)));
  document.querySelectorAll("[data-experiment-tab]").forEach(button=>{button.addEventListener("click",()=>switchExperimentTab(button.dataset.experimentTab));button.addEventListener("keydown",event=>{if(["ArrowLeft","ArrowRight","Home","End"].includes(event.key)){event.preventDefault();const tab=event.key==="Home"?"offline":event.key==="End"?"evaluation":state.experimentTab==="offline"?"evaluation":"offline";switchExperimentTab(tab);$(`tab-${tab}`).focus();}});});
  $("refresh-evaluation").addEventListener("click",refreshEvaluation);$("evaluation-model-filter").addEventListener("change",renderEvaluationRows);$("evaluation-policy-filter").addEventListener("change",renderEvaluationRows);
  window.addEventListener("hashchange",()=>navigate(location.hash.slice(1)));$("start-run").addEventListener("click",startRun);$("scenario").addEventListener("change",updateScenario);$("mode").addEventListener("change",updateScenario);
  ["run-objective","run-parallel","run-max-calls","run-budget"].forEach(id=>$(id).addEventListener("input",renderWorkflowConfig));
  $("run-orchestration").addEventListener("change",updateScenario);
  $("collaboration-history")?.addEventListener("change",event=>{if(event.target.value)selectSavedRun(event.target.value).catch(showError);});
  $("refresh-history").addEventListener("click",()=>refreshHistory().catch(showError));$("import-button").addEventListener("click",openImport);$("import-json-button").addEventListener("click",()=>$("custom-file").click());$("custom-file").addEventListener("change",async event=>{const file=event.target.files[0];if(file)try{await importCustom(file);}catch(error){importError(error);}event.target.value="";});$("clear-custom").addEventListener("click",()=>{state.custom=null;updateScenario();});
  $("export-run").addEventListener("click",()=>{if(state.runId){const link=el("a");link.href=`/api/runs/${encodeURIComponent(state.runId)}/export`;link.download=`agentguard-${state.runId}.json`;document.body.append(link);link.click();link.remove();}});
  $("replay-slider").addEventListener("input",event=>selectEvent(Number(event.target.value)));$("follow-live").addEventListener("click",()=>{stopReplay();state.follow=true;renderEvents();drawTopology();renderPanel();});
  $("replay-play").addEventListener("click",toggleReplay);
  $("settings-form").addEventListener("submit",saveSettings);$("clear-key").addEventListener("click",clearKey);$("start-experiment").addEventListener("click",startExperiment);
  $("verify-current").addEventListener("click",()=>verifyCurrentRun().catch(showError));
  $("audit-file").addEventListener("change",async event=>{const file=event.target.files[0];if(file)try{await uploadAudit(file);}catch(error){showError(error);}event.target.value="";});
  ["dragenter","dragover"].forEach(type=>$("audit-drop").addEventListener(type,event=>{event.preventDefault();$("audit-drop").classList.add("dragging");}));["dragleave","drop"].forEach(type=>$("audit-drop").addEventListener(type,event=>{event.preventDefault();$("audit-drop").classList.remove("dragging");}));$("audit-drop").addEventListener("drop",event=>{const file=event.dataTransfer.files[0];if(file)uploadAudit(file).catch(showError);});
  $("cancel-run").addEventListener("click",cancelRun);$("close-import").addEventListener("click",()=>$("import-dialog").close());
  $("import-dialog").addEventListener("close",()=>{state.importRevision++;});
  $("auth-log-file").addEventListener("change",event=>readImportFile(event.target.files[0],"auth_log").catch(importError));$("sshd-config-file").addEventListener("change",event=>readImportFile(event.target.files[0],"sshd_config").catch(importError));
  for(const id of ["import-name","config-treatment","manual-password","manual-root","manual-bind","manual-context","partial-ack","listener-ack"])$(id).addEventListener("input",()=>{invalidateImport();$("manual-config").hidden=$("config-treatment").value!=="manual";});
  $("preview-import").addEventListener("click",previewImport);$("apply-import").addEventListener("click",()=>{if(!state.importPreview?.ready)return;state.custom=state.importPreview.custom_data;updateScenario();$("import-dialog").close();notify("已采用预览输入，尚未开始分析。请确认执行模式后点击开始。");});
  $("analysis-file-button").addEventListener("click",()=>$("analysis-file").click());$("analysis-file").addEventListener("change",event=>{readAnalysisFile(event.target.files[0]).catch(analysisError);event.target.value="";});
  $("analysis-format").addEventListener("change",updateAnalysisFormatHint);$("analysis-sample").addEventListener("click",()=>loadAnalysisSample(false));$("analysis-text").addEventListener("input",()=>{analysisState.fileRevision++;analysisInputSize();});$("analysis-start").addEventListener("click",()=>startAnalysis().catch(analysisError));$("analysis-cancel").addEventListener("click",()=>cancelAnalysis().catch(analysisError));
  document.querySelectorAll("[data-analysis-tab]").forEach(button=>button.addEventListener("click",()=>switchAnalysisTab(button.dataset.analysisTab)));document.querySelectorAll("[data-analysis-components]").forEach(button=>button.addEventListener("click",()=>navigate("components")));
  $("analysis-search").addEventListener("input",()=>{analysisState.page=0;renderAnalysisDetail();});$("refresh-components").addEventListener("click",refreshComponents);$("refresh-analyses").addEventListener("click",()=>refreshAnalysisHistory().catch(analysisError));$("analysis-history").addEventListener("change",event=>{if(event.target.value)loadAnalysis(event.target.value).catch(analysisError);});
  $("analysis-export").addEventListener("click",()=>{if(!analysisState.job)return;const link=el("a");link.href=`/api/analyses/${encodeURIComponent(analysisState.job.id)}/export`;link.download=`agentguard-analysis-${analysisState.job.id}.json`;document.body.append(link);link.click();link.remove();});
  $("analysis-report").addEventListener("click",exportAnalysisReport);
  $("live-new-source").addEventListener("click",openLiveCreate);$("live-empty-create").addEventListener("click",openLiveCreate);$("live-close-create").addEventListener("click",()=>$("live-create-dialog").close());
  document.querySelectorAll('input[name="live-kind"]').forEach(input=>input.addEventListener("change",updateLiveCreateKind));$("live-source-format").addEventListener("change",updateLiveCreateKind);$("live-create-form").addEventListener("submit",event=>createLiveSource(event).catch(liveCreateError));$("live-refresh").addEventListener("click",()=>refreshLiveSources());
  document.querySelectorAll("[data-live-tab]").forEach(button=>button.addEventListener("click",()=>switchLiveTab(button.dataset.liveTab)));$("live-source-toggle").addEventListener("click",()=>liveSourceAction(liveState.source?.status==="active"?"pause":"resume").catch(liveError));
  $("live-token-close").addEventListener("click",()=>{clearLiveToken();$("live-token-dialog").close();});$("live-token-dialog").addEventListener("close",clearLiveToken);$("live-token-copy").addEventListener("click",()=>{if(liveState.token)copyLiveText(liveState.token,"已复制接入令牌。请保存到采集器环境配置，勿公开共享。");});
  $("windows-agent-open").addEventListener("click",()=>openWindowsPreview().catch(windowsError));
  $("windows-agent-close").addEventListener("click",()=>{if(!windowsUI.starting)$("windows-agent-dialog").close();});
  $("windows-agent-dialog").addEventListener("cancel",event=>{if(windowsUI.starting)event.preventDefault();});
  $("windows-agent-dialog").addEventListener("close",()=>{windowsUI.revision++;windowsUI.preview=null;windowsUI.loading=false;});
  $("windows-agent-form").addEventListener("submit",startWindowsRun);
  ["windows-agent-mode","windows-agent-parallel","windows-agent-calls","windows-agent-budget"].forEach(id=>$(id).addEventListener("input",renderWindowsConfig));
  $("windows-agent-hayabusa").addEventListener("change",()=>{windowsUI.hayTouched=true;renderWindowsConfig();refreshWindowsPreview();});
  $("windows-agent-context-scope").addEventListener("change",refreshWindowsPreview);$("windows-agent-context-window").addEventListener("change",()=>{if($("windows-agent-context-window").checkValidity())refreshWindowsPreview();else{$("windows-agent-context-window").reportValidity();$("windows-agent-start").disabled=true;}});
  $("windows-agent-job").addEventListener("change",()=>refreshWindowsPreview());
  $("agenttests-refresh").addEventListener("click",()=>openAgentTests(true));$("agenttests-form").addEventListener("submit",startAgentTest);
  document.querySelectorAll('input[name="agenttests-mode"]').forEach(input=>input.addEventListener("change",renderAgentTestConfig));["agenttests-task","agenttests-budget","agenttests-max-calls"].forEach(id=>$(id).addEventListener("input",renderAgentTestConfig));
  $("agenttests-history").addEventListener("change",event=>{if(event.target.value)loadIntegrationJob("agentdojo",event.target.value).catch(error=>integrationError("agentdojo",error));});$("agenttests-cancel").addEventListener("click",()=>cancelIntegration("agentdojo"));$("agenttests-export").addEventListener("click",()=>integrationDownload(integrationState.dojo.job));
  document.querySelectorAll("[data-agenttests-tab]").forEach(button=>button.addEventListener("click",()=>{integrationState.dojo.tab=button.dataset.agenttestsTab;renderAgentTestDetail();}));
  $("hayabusa-start").addEventListener("click",startHayabusa);$("hayabusa-cancel").addEventListener("click",()=>cancelIntegration("hayabusa"));
  bootstrap();
})();
