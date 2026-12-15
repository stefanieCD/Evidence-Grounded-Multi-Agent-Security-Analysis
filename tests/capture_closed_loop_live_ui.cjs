/* GET/HEAD-only observer of real public-stream execution; never replays or starts tasks. */
const fs=require('node:fs'),path=require('node:path');
const {chromium}=require(process.env.AGENTGUARD_PLAYWRIGHT||'playwright-core');
const base=process.env.AGENTGUARD_BASE_URL||'http://127.0.0.1:8765',dataset=process.env.AGENTGUARD_DATASET,output=process.env.AGENTGUARD_UI_OUTPUT;
if(!dataset||!output||!['127.0.0.1','localhost','[::1]'].includes(new URL(base).hostname))throw new Error('Dataset, output folder and loopback origin are required');
(async()=>{
 fs.mkdirSync(output,{recursive:true});const browser=await chromium.launch({headless:true,...(process.env.AGENTGUARD_CHROME?{executablePath:process.env.AGENTGUARD_CHROME}:{})}),page=await browser.newPage({viewport:{width:1512,height:1100}});
 const previousFile=path.join(output,'live-capture-index.json'),previous=fs.existsSync(previousFile)?JSON.parse(fs.readFileSync(previousFile,'utf8')):{};
 const errors=previous.errors||[],blocked=previous.blocked||[],shots=previous.shots||[],observations=previous.observations||[],seen=new Set(shots.map(s=>s.name));let sessionId=null,completed=false,lastRun=null,selectedSession=null;
 const report=()=>fs.writeFileSync(path.join(output,'live-capture-index.json'),JSON.stringify({dataset,session_id:sessionId,completed,read_only:true,shots,observations,errors,blocked},null,2));
 try{
  page.on('pageerror',e=>errors.push(e.message));await page.route('**/*',route=>{const r=route.request(),u=new URL(r.url());if(!['GET','HEAD'].includes(r.method())||u.origin!==new URL(base).origin){blocked.push({method:r.method(),path:u.pathname});return route.abort();}return route.continue();});
  await page.goto(base+'/#workspace');await page.waitForSelector('#collaboration-history');console.log(JSON.stringify({ready:true,dataset,read_only:true}));
  const capture=async(name,selector,context)=>{if(seen.has(name))return;const target=page.locator(selector);if(!await target.count())return;await target.screenshot({path:path.join(output,name+'.png')});seen.add(name);shots.push({name,at:new Date().toISOString(),...context});report();console.log(JSON.stringify({captured:name,...context}));};
  for(let tick=0;tick<1200;tick++){
   const state=await page.evaluate(()=>fetch('/api/public-streams').then(r=>r.json()));const session=state.sessions?.find(s=>s.dataset_id===dataset);
   if(session){sessionId=session.id;const id=session.active_run_id||session.latest_run_id;const context={session_id:session.id,status:session.status,stage:session.stage,cursor:session.cursor,run_id:id||null};
    const signature=JSON.stringify(context);if(observations.at(-1)?.signature!==signature){observations.push({at:new Date().toISOString(),signature,...context});report();}
    if(id){
     if(selectedSession!==session.id){if(await page.locator('#public-stream-toggle').getAttribute('aria-expanded')!=='true')await page.locator('#public-stream-toggle').click();if(await page.locator(`#public-stream-session option[value="${session.id}"]`).count()){await page.locator('#public-stream-session').selectOption(session.id);selectedSession=session.id;}}
     const option=page.locator(`#collaboration-history option[value="${id}"]`);
     if(id!==lastRun){if(await option.count())await page.locator('#collaboration-history').selectOption(id);else if(selectedSession===session.id&&await page.locator('#public-stream-run').count())await page.locator('#public-stream-run').click();if(await page.locator('.ag-collaboration-map').getAttribute('data-run-id')===id)lastRun=id;await page.evaluate(()=>window.scrollTo(0,0));}
     const run=await page.evaluate(id=>fetch('/api/runs/'+id).then(r=>r.json()),id),graph=page.locator('.ag-collaboration-map');
     if(await graph.count()&&await graph.getAttribute('data-run-id')===id){
      const active=await graph.locator('[data-graph-node^="task:"][data-status="running"]').count(),taskEvents=(run.events||[]).map(e=>e.kind),prefix=id;
      if(!run.finished_at&&active>=2)await capture(prefix+'-parallel','.ag-collaboration-map',{...context,active_task_nodes:active});
      if(!run.finished_at&&await graph.locator('[data-graph-node="critic"][data-status="running"]').count())await capture(prefix+'-review','.ag-collaboration-map',context);
      if(!run.finished_at&&taskEvents.includes('evidence_requested'))await capture(prefix+'-supplement','.ag-collaboration-map',context);
      if(!run.finished_at&&taskEvents.includes('followup_scheduled'))await capture(prefix+'-followup','.ag-collaboration-map',context);
      if(!run.finished_at&&await graph.locator('.ag-health-card.backoff,.ag-health-card.retrying').count())await capture(prefix+'-retry','.ag-collaboration-map',context);
      if(!run.finished_at&&taskEvents.includes('model_budget_guard'))await capture(prefix+'-budget-guard','.ag-collaboration-map',context);
      if(run.finished_at&&await graph.getAttribute('data-mode')==='history'){
       await capture(prefix+'-final','.ag-collaboration-map',{...context,run_status:run.status});
       const panel=page.locator('#graph-dispatch-panel');if(!await panel.evaluate(e=>e.open))await panel.locator('summary').click();
       await capture(prefix+'-dispatch-and-pending','#graph-dispatch-panel',{...context,run_status:run.status});
       if(session.status==='completed'){
        await page.evaluate(()=>window.scrollTo(0,0));await page.screenshot({path:path.join(output,'completed-first-screen.png')});shots.push({name:'completed-first-screen',at:new Date().toISOString(),...context});completed=true;report();break;
       }
      }
     }
    }
   }
   await new Promise(resolve=>setTimeout(resolve,1000));
  }
  report();console.log(JSON.stringify({finished:true,completed,shots:shots.length,errors,blocked}));if(errors.length||blocked.length)process.exitCode=1;
 }finally{report();await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
