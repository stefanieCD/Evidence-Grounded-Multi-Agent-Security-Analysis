// Isolated default-follow priority contracts. No application requests or model calls.
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {chromium}=require(process.env.AGENTGUARD_PLAYWRIGHT||'playwright-core');
(async()=>{const b=await chromium.launch({headless:true,...(process.env.AGENTGUARD_CHROME?{executablePath:process.env.AGENTGUARD_CHROME}:{})}),p=await b.newPage();let checks=0;const check=(name,value)=>{assert(value,name);checks++;};try{
 await p.setContent('<section id="joint-case-cockpit"></section>');await p.addScriptTag({content:fs.readFileSync(path.join(__dirname,'../agentguard/static/joint-cases.js'),'utf8')});
 const setup=async(current,status='completed')=>p.evaluate(async({current,status})=>{window.controller?.setActive(false);window.current=current;window.opens=[];window.calls=[];window.w={id:'paired-watch',status:'active',active_run_id:null,stats:{},cases:[{latest_run_id:'paired-old'}]};window.session={id:'paired-session',dataset_id:'paired-data',watch_id:'paired-watch',status,created_at:'2026-10-21T00:00:00Z'};const api=async(url,method='GET')=>{window.calls.push({url,method});return url==='/api/joint-cases'?{watches:[window.w]}:url==='/api/paired-replays'?{datasets:[{id:'paired-data',title:'Isolated fixture'}],sessions:[window.session]}:url==='/api/sources'?{sources:[]}:url==='/api/traffic'?{feeds:[]}:url==='/api/collaboration'?{api_available:false}:{sessions:[]};};window.controller=AgentJointCases.setup({api,getRun:()=>window.current,isFollowing:()=>true,onRun:async id=>{window.opens.push(id);window.current={id,status:'completed',finished_at:'fixture'};}});window.controller.setActive(true);await new Promise(r=>setTimeout(r,50));},{current,status});
 await setup({id:'public-new-active',status:'running'});
 check('Completed paired default cannot replace an active public run',await p.evaluate(()=>window.current.id==='public-new-active'&&window.opens.length===0));
 await p.evaluate(()=>window.controller.refresh());check('Repeated background refresh still respects other running lineage',await p.evaluate(()=>window.current.id==='public-new-active'&&window.opens.length===0));
 await setup({id:'public-new-completed',status:'completed',finished_at:'fixture'});
 check('Completed paired default cannot replace the newest completed run',await p.evaluate(()=>window.current.id==='public-new-completed'&&window.opens.length===0));
 await setup({id:'public-new-active',status:'degraded'},'active');
 check('In-flight degraded run still owns the current workbench',await p.evaluate(()=>window.current.id==='public-new-active'&&window.opens.length===0));
 await setup(null);
 check('Empty workbench can show its default completed paired run',await p.evaluate(()=>window.current.id==='paired-old'));
 await setup({id:'paired-old',status:'completed',finished_at:'fixture'});
 await p.evaluate(async()=>{window.w.active_run_id='paired-next';window.w.cases.push({latest_run_id:'paired-next'});await window.controller.refresh();});
 check('The already-selected paired lineage follows its next run',await p.evaluate(()=>window.current.id==='paired-next'));
 await setup({id:'public-new-completed',status:'completed',finished_at:'fixture'});
 await p.evaluate(()=>window.controller.selectWatch('paired-watch'));
 check('Explicit paired selection still switches to requested run',await p.evaluate(()=>window.current.id==='paired-old'));
 check('Follow priority never starts acquisition or a model',await p.evaluate(()=>window.calls.every(c=>c.method==='GET')));
 await p.evaluate(()=>window.controller.setActive(false));console.log(JSON.stringify({status:'passed',checks,scope:'Isolated default-follow ownership; no network or model calls'}));
}finally{await b.close();}})().catch(e=>{console.error(e);process.exitCode=1;});
