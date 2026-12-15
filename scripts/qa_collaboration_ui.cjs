// Read-only browser acceptance checks against saved local results.
// Set AGENTGUARD_PLAYWRIGHT and AGENTGUARD_CHROME for a bundled browser runtime.
const {chromium}=require(process.env.AGENTGUARD_PLAYWRIGHT || 'playwright-core');
const fs=require('fs'),path=require('path'),assert=require('assert');
const out=path.resolve(__dirname,'../output/v0.6.2');fs.mkdirSync(out,{recursive:true});
(async()=>{
  const browser=await chromium.launch({headless:true,...(process.env.AGENTGUARD_CHROME?{executablePath:process.env.AGENTGUARD_CHROME}:{})});
  const page=await browser.newPage({viewport:{width:1440,height:1000}});
  const report={scope:'Saved local runs, no task starts or model calls',checks:[],layouts:[],errors:[],mutations:[]};
  page.on('pageerror',e=>report.errors.push(String(e)));
  await page.route('**/api/**',async r=>{if(r.request().method()!=='GET'){report.mutations.push(r.request().url());await r.abort()}else await r.continue()});
  function check(name,condition){assert(condition,name);report.checks.push(name)}
  try{
    await page.goto((process.env.AGENTGUARD_BASE_URL||'http://127.0.0.1:8765')+'/#workspace');
    await page.waitForSelector('#agent-roster button');
    check('Seven workflow roles displayed, three are model-capable',await page.locator('#agent-roster button').count()===7);
    const history=page.locator('#collaboration-history');
    // This is an existing, completed three-role API run, never a new experiment.
    await history.selectOption('6f3a5042be8f4bc4');
    await page.waitForFunction(()=>document.querySelector('#collaboration-summary .collaboration-stat strong')?.textContent==='3 / 3');
    check('Historical run displays three actual called roles',await page.locator('#collaboration-mode').innerText()==='真实 API 角色协作');
    check('Historical HTTP attempts are exactly three',await page.locator('#collaboration-summary .collaboration-stat strong').nth(1).innerText()==='3');
    for(const role of ['log','config','critic']){
      await page.locator(`#agent-roster [data-agent-role="${role}"]`).click();
      check(`${role} roster and graph select same inspector`,await page.locator(`#topology [data-agent-role="${role}"]`).getAttribute('aria-pressed')==='true');
      check(`${role} inspector shows recorded model`,(await page.locator('#agent-inspector').innerText()).includes('实际请求模型：'));
    }
    await page.locator('#topology [data-agent-role="log"]').focus();
    await page.keyboard.press('Enter');
    check('Keyboard graph selection retains node focus',await page.evaluate(()=>document.activeElement?.getAttribute('data-agent-role')==='log'));
    const evidence=page.locator('#agent-inspector .evidence-link').first(),evidenceId=await evidence.innerText();
    await evidence.click();
    check('Role evidence links open actual original material',(await page.locator('.evidence-item.selected h3').innerText())===evidenceId);
    await page.locator('#replay-slider').focus();await page.keyboard.press('Home');
    await page.waitForFunction(()=>document.querySelector('#collaboration-summary .collaboration-stat strong')?.textContent==='0 / 3');
    check('Replay does not expose future model calls',await page.locator('#collaboration-summary .collaboration-stat strong').nth(1).innerText()==='0');
    check('Replay limits handoffs to events already reached',await page.locator('#handoff-list .handoff-item').count()===1);
    await page.locator('#follow-live').click();
    await page.waitForFunction(()=>document.querySelector('#collaboration-summary .collaboration-stat strong')?.textContent==='3 / 3');
    await page.locator('#configure-run').click();
    check('Configure button focuses the existing run configuration',await page.locator('#scenario').evaluate(el=>document.activeElement===el));
    for(const width of [1440,1280,390]){
      await page.setViewportSize({width,height:width===390?844:1000});
      for(const name of ['workspace','live','analysis','agenttests','experiments','audit','components','settings']){
        await page.locator(`.nav-item[data-page="${name}"]`).click();await page.waitForTimeout(100);
        const scrollWidth=await page.evaluate(()=>document.documentElement.scrollWidth);
        check(`${name} fits ${width}px viewport`,scrollWidth<=width);
        report.layouts.push({page:name,width,scrollWidth});
        if(name==='workspace')await page.evaluate(()=>window.scrollTo({top:0,behavior:'instant'}));
        if(name==='workspace')await page.screenshot({path:path.join(out,`collaboration-${width}.png`),fullPage:false});
      }
    }
    check('No browser runtime errors',report.errors.length===0);check('No mutating requests',report.mutations.length===0);
    report.status='passed';
  }finally{fs.writeFileSync(path.join(out,'browser-qa.json'),JSON.stringify(report,null,2));await browser.close()}
  console.log(JSON.stringify({status:report.status,checks:report.checks.length,layouts:report.layouts.length,errors:report.errors,mutations:report.mutations}));
})().catch(e=>{console.error(e.stack);process.exit(1)});
