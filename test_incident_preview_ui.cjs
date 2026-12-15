// Oversized/default-skipped incident UI states are isolated response fixtures.
// The live app supplies only existing GET data; no backend writes/model calls.
const assert=require('node:assert/strict');
const {chromium}=require(process.env.AGENTGUARD_PLAYWRIGHT||'playwright-core');
const base=process.env.AGENTGUARD_BASE_URL||'http://127.0.0.1:8765';
const analysis=process.env.AGENTGUARD_ANALYSIS_ID||'9579f6a501104a9b';
const bad={id:'INC-0000000000000001',title:'超限案件测试夹具',host:'TEST-HOST',record_count:80,record_ids:['L000001'],seed_record_ids:['L000001'],severity:'high',start_time:'2026-10-22T00:00:00Z',grouping_reasons:['同主机进程关联']};
const good={...bad,id:'INC-0000000000000002',title:'可运行案件测试夹具',record_count:3,record_ids:['L000002','L000003','L000004'],seed_record_ids:['L000002'],severity:'medium'};
const catalog={schema_version:1,analysis_id:analysis,total_records:83,incidents:[bad,good]};
const failureReason='案件关键字段超限；<img src=x onerror="window.previewInjected=true">';
const valid=skipped=>({eligible:true,adaptive:true,analysis_id:analysis,reasons:[],incidents:catalog,selected_incident:{...good,initial_evidence_ids:['E001'],pool_record_count:3,total_record_count:83,skipped_higher_ranked_incidents:skipped?[{id:bad.id,reason:failureReason}]:[]},source:{filename:'隔离 UI 夹具.xml'},selection:{total_records:83,selected_records:3,omitted_records:80,unrequested_records:80},coverage:{},indicators:[],role_catalog:[],indicator_count:0,hayabusa:{available:false,reason:'隔离 UI 夹具不启动引擎',recommended_mode:'skip',jobs:[]},limits:{max_parallel:3,max_calls:16,max_budget_cny:5}});
(async()=>{
  const browser=await chromium.launch({headless:true,...(process.env.AGENTGUARD_CHROME?{executablePath:process.env.AGENTGUARD_CHROME}:{})});
  const page=await browser.newPage({viewport:{width:1280,height:1000}}),errors=[],blocked=[],requests=[];
  let allInvalid=false,checks=0;const check=(label,condition)=>{assert(condition,label);checks++;};
  page.on('pageerror',error=>errors.push(error.message));
  await page.route('**/*',async route=>{const request=route.request(),url=new URL(request.url());if(url.origin!==base)return route.abort();
    if(request.method()==='POST'&&url.pathname.endsWith('/windows-preview')){const payload=request.postDataJSON();requests.push(payload);const result=allInvalid||payload.incident_id===bad.id?{eligible:false,adaptive:true,analysis_id:analysis,incidents:catalog,selected_incident:null,reasons:[failureReason]}:valid(!payload.incident_id);return route.fulfill({status:200,contentType:'application/json',body:JSON.stringify(result)});}
    if(request.method()!=='GET'){blocked.push(url.pathname);return route.abort();}return route.continue();
  });
  const ready=()=>page.waitForFunction(()=>!document.querySelector('#windows-agent-start').disabled);
  try{
    await page.goto(base+'/#analysis');
    await page.waitForFunction(id=>[...document.querySelector('#analysis-history').options].some(option=>option.value===id),analysis);
    await page.locator('#analysis-history').selectOption(analysis);
    await page.waitForFunction(()=>!document.querySelector('#windows-agent-open').disabled);
    await page.locator('#windows-agent-open').click();await ready();
    check('Skipped higher-ranked case has a visible warning',(await page.locator('.windows-incident-warning').innerText()).includes('已自动跳过 1 个排序靠前的案件'));
    check('Automatic fallback remains the selected valid case',await page.locator('#windows-incident-select').inputValue()===good.id);
    await page.locator('.windows-incident-warning summary').click();
    check('Skipped-case reason is safely rendered as text',(await page.locator('.windows-incident-warning').innerText()).includes('<img src=x')&&await page.locator('.windows-incident-warning img').count()===0&&!await page.evaluate(()=>window.previewInjected));
    await page.locator('#windows-incident-select').selectOption(bad.id);
    await page.locator('.windows-incident-unavailable').waitFor({state:'visible'});
    check('An ineligible explicit case keeps its picker and selected identity',await page.locator('#windows-incident-select').isVisible()&&await page.locator('#windows-incident-select').inputValue()===bad.id);
    check('Ineligible case cannot launch',await page.locator('#windows-agent-start').isDisabled());
    check('Uncomputed pool/grant counts are unknown rather than zero',(await page.locator('.windows-incident-detail .collaboration-stat').allTextContents()).slice(-2).every(text=>text.includes('—')));
    await page.locator('#windows-incident-select').selectOption(good.id);await ready();
    check('Selecting a valid case recovers without closing the dialog',await page.locator('#windows-agent-dialog').isVisible()&&await page.locator('#windows-incident-select').inputValue()===good.id&&requests.at(-1).incident_id===good.id);
    check('Previous fallback warning does not persist for explicit valid choice',await page.locator('.windows-incident-warning').count()===0);
    allInvalid=true;await page.locator('#windows-agent-close').click();await page.locator('#windows-agent-open').click();
    await page.locator('.windows-incident-unavailable').waitFor({state:'visible'});
    check('All-ineligible preview retains catalog with an explicit placeholder',await page.locator('#windows-incident-select option').count()===3&&await page.locator('#windows-incident-select').inputValue()==='');
    check('All-ineligible preview never silently chooses or starts a case',await page.locator('#windows-agent-start').isDisabled()&&!requests.at(-1).incident_id);
    await page.setViewportSize({width:390,height:844});
    check('Recovery picker fits the mobile dialog',await page.locator('#windows-incident-select').evaluate(node=>{const rect=node.getBoundingClientRect();return rect.left>=0&&rect.right<=window.innerWidth;}));
    check('No browser errors or backend mutations',errors.length===0&&blocked.length===0);
    console.log(JSON.stringify({status:'passed',checks,fixture_previews:requests.length,scope:'Isolated preview responses; existing live GET data only; no model calls'}));
  }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
