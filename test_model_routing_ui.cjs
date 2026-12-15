// All settings writes are intercepted fixtures; the live app supplies GET data only.
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {chromium}=require(process.env.AGENTGUARD_PLAYWRIGHT||'playwright-core');
const base=process.env.AGENTGUARD_BASE_URL||'http://127.0.0.1:8765';
const a='Qwen/Qwen3.5-35B-A3B',b='zai-org/GLM-5.3-Flash';
const roles=[{id:'planner',label:'规划者'},{id:'process',label:'进程行为'},{id:'critic',label:'交叉复核'}];
const routing={roles,allowed_models:[a,b],catalog:[{id:a,label:a,input_cny_per_million:0.7,output_cny_per_million:2.8},{id:b,label:b,input_cny_per_million:0.7,output_cny_per_million:2.8}],valid:true,policy_note:'隔离测试：本地按角色选择，仅使用核价池。',config:{routing_mode:'fixed',role_models:{process:a,critic:b},model_pool:[a,b],default_model:a}};
const settings={base_url:'https://api.siliconflow.cn/v1',model:a,configured:true,has_key:true,...routing.config};delete settings.default_model;
(async()=>{const browser=await chromium.launch({headless:true,...(process.env.AGENTGUARD_CHROME?{executablePath:process.env.AGENTGUARD_CHROME}:{})}),page=await browser.newPage({viewport:{width:1368,height:978}});let checks=0;const errors=[],writes=[],blocked=[];const check=(label,condition)=>{assert(condition,label);checks++;};page.on('pageerror',error=>errors.push(error.message));
  await page.route('**/*',async route=>{const request=route.request(),url=new URL(request.url());if(url.origin!==base)return route.abort();
    if(url.pathname==='/api/settings'&&request.method()==='POST'){const body=request.postDataJSON();writes.push(body);return route.fulfill({status:200,contentType:'application/json',body:JSON.stringify({...settings,...body})});}
    if(request.method()!=='GET'){blocked.push(url.pathname);return route.abort();}
    if(['/api/bootstrap','/api/collaboration'].includes(url.pathname)){const response=await route.fetch(),body=await response.json();if(url.pathname.endsWith('bootstrap'))body.settings=settings;else body.model_routing=routing;return route.fulfill({response,body:JSON.stringify(body)});}return route.continue();
  });
  try{await page.goto(base+'/#settings');await page.locator('[data-role-model="critic"]').waitFor();
    check('Fixed role settings retain distinct configured choices',await page.locator('[data-role-model="process"]').inputValue()===a&&await page.locator('[data-role-model="critic"]').inputValue()===b);
    check('Role dropdowns contain only server-priced models',JSON.stringify(await page.locator('[data-role-model="critic"] option').evaluateAll(options=>options.map(option=>option.value)))===JSON.stringify(['',a,b]));
    check('Fixed mode makes inherited default explicit',(await page.locator('[data-role-model="planner"]').innerText()).includes('沿用默认模型')&&await page.locator('#model-pool-settings').isHidden());
    await page.locator('#model-routing-mode').selectOption('dispatcher');
    check('Dispatcher mode describes local selection and reveals allowlist',await page.locator('#model-pool-settings').isVisible()&&(await page.locator('#model-routing-description').innerText()).includes('本地调度器'));
    await page.locator(`[data-routing-model="${a}"]`).uncheck();await page.locator('[data-role-model="process"]').selectOption('');
    check('An unpinned role is visibly delegated without inventing a model',(await page.locator('[data-role-model="process"]').innerText()).includes('由本地调度器选择')&&await page.locator('[data-role-model="process"]').inputValue()==='');
    await page.locator('#save-settings').click();check('Pool validation blocks excluding the default model before submission',writes.length===0&&(await page.locator('#settings-feedback').innerText()).includes('必须包含默认模型'));await page.locator('#model-name').fill(b);
    await page.locator('#save-settings').click();await page.waitForFunction(()=>document.querySelector('#settings-feedback').textContent.includes('已保存'));
    check('Captured settings retain role override and pool exactly',writes.length===1&&writes[0].routing_mode==='dispatcher'&&JSON.stringify(writes[0].role_models)===JSON.stringify({critic:b})&&JSON.stringify(writes[0].model_pool)===JSON.stringify([b]));
    check('Blank password is not submitted and no key is exposed',!Object.hasOwn(writes[0],'api_key')&&await page.locator('#api-key').inputValue()==='');
    await page.setViewportSize({width:390,height:844});check('Routing settings fit mobile without page overflow',await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth));
    check('Fixture settings writes never reach backend; no browser errors',errors.length===0&&blocked.length===0);console.log(JSON.stringify({status:'passed',checks,intercepted_settings:writes.length,scope:'Fixture-only settings writes; GET-only live data; no model calls'}));
  }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
