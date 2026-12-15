// Real read-only continuation preview; launch POST is intercepted in the
// browser and deliberately rejected, so this cannot create a paid run.
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {chromium}=require(process.env.AGENTGUARD_PLAYWRIGHT||'playwright-core');
const base=process.env.AGENTGUARD_BASE_URL||'http://127.0.0.1:8765',sourceId=process.env.AGENTGUARD_SOURCE_RUN||'dc4b5aba0a4b4022';
const output=path.resolve(process.env.AGENTGUARD_QA_OUTPUT||path.join(__dirname,'../output/v0.10.0/frontend-continuation'));
(async()=>{
  fs.mkdirSync(output,{recursive:true});const source=await fetch(base+'/api/runs/'+sourceId).then(r=>r.json()),original=JSON.stringify(source);
  const report={status:'running',scope:'Real read-only preview; start intercepted and rejected; original run retained',checks:[],errors:[],blocked:[],launches:[],previews:[]};
  const browser=await chromium.launch({headless:true,...(process.env.AGENTGUARD_CHROME?{executablePath:process.env.AGENTGUARD_CHROME}:{})}),page=await browser.newPage({viewport:{width:1440,height:1100}});
  let latest=null;const check=(label,condition)=>{assert(condition,label);report.checks.push(label);};
  page.on('pageerror',error=>report.errors.push(error.message));
  await page.route('**/*',async route=>{const request=route.request(),url=new URL(request.url());if(url.origin!==base)return route.abort();
    if(url.pathname==='/api/runs'&&request.method()==='POST'){report.launches.push(request.postDataJSON());return route.fulfill({status:400,contentType:'application/json',body:JSON.stringify({error:'隔离前端验收：启动已被拦截，没有创建运行'})});}
    if(request.method()!=='GET'&&!(request.method()==='POST'&&url.pathname.endsWith('/windows-preview'))){report.blocked.push({method:request.method(),path:url.pathname});return route.abort();}return route.continue();
  });
  page.on('response',async response=>{if(response.url().includes('/windows-preview')&&response.ok()){latest=await response.json();report.previews.push({request:response.request().postDataJSON(),source_run_id:latest.continuation?.source_run_id,inherited_count:latest.continuation?.disclosed_evidence_ids?.length});}});
  try{
    await page.goto(base+'/#workspace');await page.waitForFunction(id=>[...document.querySelector('#collaboration-history').options].some(option=>option.value===id),sourceId);
    await page.locator('#collaboration-history').selectOption(sourceId);await page.waitForFunction(id=>document.querySelector('#collaboration-graph').dataset.runId===id,sourceId);
    await page.locator('#graph-continue-investigation').click();await page.waitForFunction(()=>!document.querySelector('#windows-agent-start').disabled);
    check('Existing sealed run opens a new-run continuation preview',(await page.locator('#windows-agent-title').innerText()).includes('创建新运行')&&latest.continuation.source_run_id===sourceId);
    check('Preview is bound to the exact original run',report.previews.at(-1).request.continuation_run_id===sourceId);
    check('Inherited evidence is shown separately from original seeds',latest.selected_incident.initial_evidence_ids.length===latest.continuation.disclosed_evidence_ids.length&&(await page.locator('#windows-continuation-note').innerText()).includes(`继承已披露 ${latest.continuation.disclosed_evidence_ids.length} 条证据`)&&(await page.locator('.windows-incident-picker').innerText()).includes('继承授权'));
    check('Original incident cannot be changed',await page.locator('#windows-incident-select').isDisabled()&&await page.locator('#windows-incident-select').inputValue()===source.collaboration.investigation.incident.id);
    check('Continuation preserves original context without hidden expansion',await page.locator('#windows-agent-context-scope').isDisabled()&&await page.locator('#windows-agent-context-window').isDisabled()&&await page.locator('#windows-agent-context-scope').inputValue()===(source.windows_case.context?'same_host':'incident')&&!Object.hasOwn(report.previews.at(-1).request,'context_scope'));
    check('Original Hayabusa source is locked',await page.locator('#windows-agent-hayabusa').isDisabled()&&await page.locator('#windows-agent-job').isDisabled()&&await page.locator('#windows-agent-job').inputValue()===source.windows_case.source.hayabusa_job_id);
    check('Continuation text does not suggest rerunning the engine',(await page.locator('.windows-preview-hayabusa').innerText()).includes('本次不重新运行引擎')&&!(await page.locator('.windows-preview-hayabusa').innerText()).includes('可先运行对照'));
    check('Continuation task scope is unresolved problems only',(await page.locator('#windows-agent-preview').innerText()).includes('仅对未解决的问题追加核查'));
    await page.locator('#windows-agent-dialog').screenshot({path:path.join(output,'continuation-preview-desktop.png')});
    await page.setViewportSize({width:390,height:844});check('Mobile continuation controls remain in the dialog',await page.locator('#windows-agent-start').evaluate(node=>{const r=node.getBoundingClientRect();return r.left>=0&&r.right<=window.innerWidth;}));
    await page.locator('#windows-agent-dialog').screenshot({path:path.join(output,'continuation-preview-mobile.png')});
    await page.locator('#windows-agent-start').click();await page.waitForFunction(()=>!document.querySelector('#windows-agent-error').hidden);
    const launch=report.launches[0];check('New-run request preserves source ID and bound provenance',report.launches.length===1&&launch.continuation_run_id===sourceId&&launch.analysis_id===source.windows_case.source.analysis_id&&launch.incident_id===source.collaboration.investigation.incident.id&&launch.hayabusa_mode==='reuse'&&launch.hayabusa_job_id===source.windows_case.source.hayabusa_job_id);
    check('Intercepted launch cannot modify the original run',JSON.stringify(await fetch(base+'/api/runs/'+sourceId).then(r=>r.json()))===original);
    check('No unexpected mutations or browser errors',report.blocked.length===0&&report.errors.length===0);
    report.status='passed';console.log(JSON.stringify({status:report.status,checks:report.checks.length,readonly_previews:report.previews.length,intercepted_launches:report.launches.length,errors:report.errors}));
  }catch(error){report.status='failed';report.failure=String(error.stack||error);await page.screenshot({path:path.join(output,'continuation-preview-failure.png'),fullPage:true});throw error;}
  finally{fs.writeFileSync(path.join(output,'continuation-preview-qa.json'),JSON.stringify(report,null,2));await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
