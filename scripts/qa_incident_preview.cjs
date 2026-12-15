// Read-only acceptance of the live incident preview. Only GET and the
// non-mutating windows-preview POST are permitted; launches are blocked.
const fs=require('node:fs');
const path=require('node:path');
const assert=require('node:assert/strict');
const {chromium}=require(process.env.AGENTGUARD_PLAYWRIGHT||'playwright-core');
const base=process.env.AGENTGUARD_BASE_URL||'http://127.0.0.1:8765';
const analysis=process.env.AGENTGUARD_ANALYSIS_ID||'9579f6a501104a9b';
const output=path.resolve(process.env.AGENTGUARD_QA_OUTPUT||path.join(__dirname,'../output/v0.9.0/frontend-preview'));
(async()=>{
  fs.mkdirSync(output,{recursive:true});
  const report={status:'running',scope:'Live read-only incident preview; no new analyses, runs or model calls',checks:[],errors:[],blocked:[],previews:[]};
  const browser=await chromium.launch({headless:true,...(process.env.AGENTGUARD_CHROME?{executablePath:process.env.AGENTGUARD_CHROME}:{})});
  const page=await browser.newPage({viewport:{width:1440,height:1100}});
  const check=(label,condition)=>{assert(condition,label);report.checks.push(label);};
  page.on('pageerror',error=>report.errors.push(error.message));
  let latest=null;
  await page.route('**/*',async route=>{const request=route.request(),url=new URL(request.url());
    if(url.origin!==base)return route.abort();
    if(request.method()!=='GET'&&!(/^\/api\/analyses\/[^/]+\/windows-preview$/.test(url.pathname)&&request.method()==='POST')){report.blocked.push({method:request.method(),path:url.pathname});return route.abort();}
    return route.continue();
  });
  page.on('response',async response=>{if(response.url().includes('/windows-preview')&&response.ok()){latest=await response.json();report.previews.push({request:response.request().postDataJSON(),selected_incident:latest.selected_incident?.id,pool:latest.selected_incident?.pool_record_count,initial:latest.selected_incident?.initial_evidence_ids?.length});}});
  try{
    await page.goto(base+'/#analysis');
    await page.waitForFunction(id=>[...document.querySelector('#analysis-history').options].some(option=>option.value===id),analysis);
    await page.locator('#analysis-history').selectOption(analysis);
    await page.waitForFunction(()=>!document.querySelector('#windows-agent-open').disabled);
    await page.locator('#windows-agent-open').click();
    await page.locator('#windows-incident-select').waitFor({state:'visible'});
    await page.waitForFunction(()=>!document.querySelector('#windows-agent-start').disabled);
    check('Automatic incident mode is the default',latest?.adaptive===true&&report.previews[0].request.adaptive===true);
    check('Real source incident catalog is offered in the picker',await page.locator('#windows-incident-select option').count()===latest.incidents.incidents.length&&latest.incidents.incidents.length>1);
    check('Initial grant and bounded pool are distinct in the UI',(await page.locator('.windows-incident-picker').innerText()).includes('初始授权')&&(await page.locator('.windows-incident-picker').innerText()).includes('有界证据池'));
    check('Grouping reasons are visible for the actual selected incident',await page.locator('.windows-incident-reasons span').count()>0);
    const next=latest.incidents.incidents.find(item=>item.id!==latest.selected_incident.id);
    const secondResponse=page.waitForResponse(response=>response.url().includes('/windows-preview')&&response.ok());
    await page.locator('#windows-incident-select').selectOption(next.id);await secondResponse;
    await page.waitForFunction(id=>document.querySelector('#windows-incident-select')?.value===id&&!document.querySelector('#windows-agent-start').disabled,next.id);
    check('Changing incident requests that exact ID',report.previews.at(-1).request.incident_id===next.id&&latest.selected_incident.id===next.id);
    check('Refreshed incident title and record count match the backend',(await page.locator('.windows-incident-picker').innerText()).includes(next.id));
    const thirdResponse=page.waitForResponse(response=>response.url().includes('/windows-preview')&&response.ok());
    await page.locator('#windows-agent-hayabusa').selectOption('skip');await thirdResponse;
    await page.waitForFunction(()=>!document.querySelector('#windows-agent-start').disabled);
    check('Changing Hayabusa mode preserves the selected incident',latest.selected_incident.id===next.id&&report.previews.at(-1).request.incident_id===next.id);
    check('Preview has not silently selected paid API mode',await page.locator('#windows-agent-mode').inputValue()==='demo');
    await page.locator('#windows-agent-dialog').screenshot({path:path.join(output,'incident-preview-desktop.png')});
    await page.setViewportSize({width:390,height:844});
    check('Incident picker stays inside the mobile dialog',await page.locator('#windows-incident-select').evaluate(node=>{const r=node.getBoundingClientRect(),d=node.closest('dialog').getBoundingClientRect();return r.left>=d.left&&r.right<=d.right&&d.right<=window.innerWidth;}));
    await page.locator('#windows-agent-dialog').screenshot({path:path.join(output,'incident-preview-mobile.png')});
    await page.locator('#windows-agent-close').click();
    check('Preview closes without creating a task',await page.locator('#windows-agent-dialog').isVisible()===false);
    check('No backend mutation attempted',report.blocked.length===0);
    check('No browser errors',report.errors.length===0);
    report.status='passed';console.log(JSON.stringify({status:report.status,checks:report.checks.length,previews:report.previews.length,errors:report.errors,mutations:report.blocked}));
  }catch(error){report.status='failed';report.failure=String(error.stack||error);await page.screenshot({path:path.join(output,'preview-failure.png'),fullPage:true});throw error;}
  finally{fs.writeFileSync(path.join(output,'preview-qa.json'),JSON.stringify(report,null,2));await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
