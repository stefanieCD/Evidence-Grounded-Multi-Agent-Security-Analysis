/* Real loopback API and a fresh store. No live inputs, model calls or credentials. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const readline = require('node:readline');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const {chromium} = require(process.env.AGENTGUARD_PLAYWRIGHT || 'playwright-core');

const PROJECT = path.resolve(__dirname,'..');
const temp = fs.mkdtempSync(path.join(os.tmpdir(),'agentguard-ui-'));
const program = [
  'from pathlib import Path',
  'import sys, threading',
  'from agentguard.server import create_server',
  'server = create_server(Path(sys.argv[1]) / "db", 0)',
  'threading.Thread(target=server.serve_forever, daemon=True).start()',
  'print(server.server_port, flush=True)',
  'try: sys.stdin.readline()',
  'finally: server.shutdown(); server.server_close()'
].join('\n');

async function test() {
  const server = spawn(process.env.AGENTGUARD_PYTHON || (process.platform === 'win32' ? 'python':'python3'),
    ['-u','-c',program,temp],{cwd:PROJECT, stdio:['pipe','pipe','inherit']});
  const stopped = once(server,'exit');
  const address = readline.createInterface({input:server.stdout});
  let browser;
  try {
    const port = await Promise.race([once(address,'line').then(([line]) => Number(line)),
      stopped.then(() => {throw Error('Local test server terminated before startup');})]);
    const base = 'http://127.0.0.1:'+port;
    browser = await chromium.launch({headless:true,...(process.env.AGENTGUARD_CHROME ?
      {executablePath:process.env.AGENTGUARD_CHROME} : {})});
    const page = await browser.newPage({viewport:{width:1440,height:1060},locale:'zh-CN',timezoneId:'Asia/Shanghai'});
    const errors = [];
    page.on('pageerror',e => errors.push(e.message));
    await page.route('**/*',route => {
      if (new URL(route.request().url()).origin !== base) {
        errors.push('Unexpected external request');
        return route.abort();
      }
      return route.continue();
    });
    page.setDefaultTimeout(8000);
    const desk = page.locator('#alert-workbench-root');
    const click = async name => desk.getByRole('button',{name,exact:true}).first().click();
    const shots = process.env.AGENTGUARD_QA;
    const screenshot = async label => {
      if (shots) await page.screenshot({path:path.join(shots,label+'.png'),animations:'disabled'});
    };
    const fit = async () => {
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
      assert(overflow <= 1, 'Page overflows viewport by '+overflow+' pixels');
    };
    try {
      await page.goto(base+'/#alerts');
      await desk.locator('.aw-empty').waitFor();
      await fit();
      await screenshot('empty');
      await click('演示场景');
      await click('加载工控演示日');
      await desk.getByText('69 个事件',{exact:true}).waitFor();
      await page.evaluate(() => window.scrollTo({top:0,behavior:'instant'}));
      await screenshot('soc-day');
      await desk.getByText('评分依据、映射与事件标注',{exact:true}).click();
      await click('真实事件');
      await desk.getByText('已更新事件标注和队列排序。',{exact:true}).waitFor();
      await desk.getByText('评分依据、映射与事件标注',{exact:true}).click();
      await click('撤销标注');
      await desk.getByText('已更新事件标注和队列排序。',{exact:true}).waitFor();
      await click('告警接入');
      await click('演示网关告警');
      await desk.getByText('等待独立会话',{exact:true}).waitFor();
      assert.equal(await desk.getByText('多 Agent 复核 ↗',{exact:true}).count(),0);
      await click('开始顺序研判');
      await desk.getByText('本机建议',{exact:true}).waitFor();
      assert.deepEqual(await desk.locator('.aw-role strong').allTextContents(),
        ['01  日志','02  流量','03  资产','04  协议']);
      await desk.getByLabel('复核进度选择').selectOption('waiting');
      const text = '复核笔记 <b>仅作为文本</b>';
      await desk.getByLabel('复核说明').fill(text);
      await click('保存记录');
      await desk.getByText(/1 条记录 ·/).waitFor();
      assert.equal(await desk.locator('.aw-entry b').count(),0);
      await click('补入模拟会话');
      await desk.getByText('已有独立会话',{exact:true}).waitFor();
      await desk.getByText('补证前的研判记录',{exact:true}).waitFor();
      assert.equal(await desk.locator('.aw-decisions .pill').textContent(),'待复核');
      await click('开始顺序研判');
      await desk.locator('.aw-detail > .aw-review').waitFor();
      await desk.getByLabel('复核说明').fill('已复核补入的独立会话，保留业务授权缺口。');
      await click('保存记录');
      await desk.getByText(/2 条记录 ·/).waitFor();
      const download = page.waitForEvent('download');
      await desk.getByRole('link',{name:'导出复核包'}).click();
      const bundleFile = path.join(temp,'audit.json');
      await (await download).saveAs(bundleFile);
      const bundle = JSON.parse(fs.readFileSync(bundleFile,'utf8'));
      assert.equal(bundle.alert.decisions[0].note,text);
      assert.equal(bundle.alert.decisions[1].action,'reviewed');
      await click('验证复核包 ↗');
      await page.locator('#audit-file').setInputFiles(bundleFile);
      await page.locator('#audit-result').getByText('内部一致性校验通过',{exact:true}).waitFor();
      const back = () => page.locator('[data-page="alerts"]').first().click();
      await back();
      await click('查看封存窗口 ↗');
      await page.locator('#traffic-conversations').waitFor();
      assert.equal(await page.locator('#traffic-search').inputValue(),bundle.alert.supplement.flow_id);
      await back();
      await click('多 Agent 复核 ↗');
      await page.locator('#page-workspace').waitFor();
      await page.waitForFunction(() => document.querySelector('#run-state')?.textContent.includes('完成'));
      await screenshot('run');
      await page.locator('#return-to-alert').click();
      await desk.getByText('多 Agent 复核 · 完成',{exact:true}).waitFor();
      const combined = page.waitForEvent('download');
      await desk.getByRole('link',{name:'导出复核包'}).click();
      await (await combined).saveAs(bundleFile);
      const saved = JSON.parse(fs.readFileSync(bundleFile,'utf8'));
      assert.equal(saved.flow_run.id,saved.alert.flow_review.run_id);
      assert.equal(saved.flow_run.collaboration.metrics.model_calls,0);
      assert.equal(saved.flow_run.collaboration.metrics.tasks_completed,3);
      await click('演示场景');
      await click('加载工控演示日');
      await desk.getByText('70 个事件',{exact:true}).waitFor();
      await fit();
      await page.evaluate(() => window.scrollTo({top:0,behavior:'instant'}));
      await screenshot('queue');
      await click('下一页');
      await desk.getByText('2 / 9',{exact:true}).waitFor();
      await desk.getByLabel('搜索事件或告警').fill('203.0.113.41');
      assert.equal(await desk.locator('.aw-row').count(),1);
      await desk.locator('.aw-detail .aw-alert-title').getByText('模拟网关',{exact:false}).waitFor();
      await desk.getByLabel('复核说明').fill('保留草稿');
      await click('重置');
      await desk.getByLabel('告警来源').selectOption('gateway');
      assert.equal(await desk.getByLabel('复核说明').inputValue(),'保留草稿');
      await page.evaluate(() => window.scrollTo({top:0,behavior:'instant'}));
      await screenshot('gateway');
      await click('候选路径');
      await desk.locator('.aw-step').first().click();
      await desk.locator('.aw-detail').waitFor();
      await click('告警接入');
      await desk.locator('.aw-feed-form').waitFor();
      await screenshot('gateway-intake');
      await fit();
      await click('资产与情报');
      await desk.locator('.aw-asset-list').waitFor();
      await fit();
      for (const width of [1024,390,320]) {
        await page.setViewportSize({width,height:860});
        for (const [tab,selector] of [['候选路径','.aw-paths'],['演示场景','.aw-samples'],
          ['告警接入','.aw-feed-form'],['资产与情报','.aw-asset-list'],['事件队列','.aw-detail']]) {
          await click(tab);
          await desk.locator(selector).waitFor();
          await fit();
        }
        await page.evaluate(() => window.scrollTo({top:0,behavior:'instant'}));
        await screenshot('queue-'+width);
      }
      // Go through the actual file picker form, without sharing a file or a
      // database with the developer's instance. A file feed is distinct from
      // the built-in demo even when the observations are byte-identical.
      await page.setViewportSize({width:1440,height:1060});
      await click('告警接入');
      const sample = path.join(PROJECT,'examples','gateway-eve.jsonl');
      const [event,flow] = fs.readFileSync(sample,'utf8').trim().split(/\r?\n/);
      const source = path.join(fs.realpathSync(temp),'eve.json');
      fs.writeFileSync(source,event+'\n');
      await desk.getByLabel('EVE 文件绝对路径').fill(source);
      await desk.getByLabel('起始位置').selectOption('beginning');
      await desk.getByLabel('轮询间隔').selectOption('60');
      await click('接入并同步告警');
      const feed = desk.locator('.aw-feed');
      await feed.getByText(/等待会话 1 条/).waitFor();
      await click('查看告警');
      await desk.getByText('等待独立会话',{exact:true}).waitFor();
      await desk.getByLabel('复核说明').fill('待核对追加的会话');
      fs.appendFileSync(source,flow+'\n');
      await click('告警接入');
      await click('立即读取');
      await feed.getByText(/补到会话 1 条/).waitFor();
      await click('查看告警');
      await desk.getByText('已有独立会话',{exact:true}).waitFor();
      assert.equal(await desk.getByLabel('复核说明').inputValue(),'待核对追加的会话');
      await desk.getByText('记录或证据已更新，我已按新版材料核对草稿',{exact:true}).waitFor();
      await desk.getByLabel('复核说明').fill('已读追加会话');
      await click('告警接入');
      await click('查看告警');
      await desk.getByLabel('已核对新版证据与草稿').check();
      await click('保存记录');
      await desk.getByText(/1 条记录 · 已读追加会话/).waitFor();
      await click('告警接入');
      await click('停止同步告警');
      await feed.getByRole('button',{name:'同步当前和后续窗口'}).waitFor();
      await click('暂停读取');
      await feed.getByText('已暂停',{exact:true}).waitFor();
      await click('资产与情报');
      for (const [name,ip] of [['现场终端','203.0.113.41'],['测试控制器','203.0.113.42']]) {
        await desk.getByLabel('资产名称').fill(name);
        await desk.getByLabel('IP 地址',{exact:true}).fill(ip);
        await desk.getByLabel('网络区域').fill('验证区');
        await click('登记资产');
        await desk.locator('.aw-asset').getByText(name,{exact:true}).first().waitFor();
      }
      const terminal = desk.locator('.aw-asset').filter({hasText:'现场终端'}).first();
      await terminal.getByText('维护访问对象').click();
      await terminal.getByRole('checkbox',{name:/测试控制器/}).check();
      await terminal.getByRole('button',{name:'保存访问对象'}).click();
      await terminal.getByText('访问对象 · 测试控制器',{exact:true}).waitFor();
      await fit();
      await click('告警接入');
      await click('查看告警');
      await click('开始顺序研判');
      await desk.getByText(/人工资产表登记了源资产到目的资产的访问关系/).waitFor();
      assert.deepEqual(errors,[]);
      console.log('PASS · Loopback gateway, sequential review, audit download, local agents, filters, paths and responsive layout');
    } catch (error) {
      await screenshot('failure');
      console.error('Browser errors:',errors);
      console.error('Current page:',page.url(),(await page.locator('.page.active').innerText()).slice(0,360));
      throw error;
    }
  } finally {
    if (browser) await browser.close();
    address.close();
    if (server.exitCode === null) server.stdin.end();
    await stopped;
    fs.rmSync(temp,{recursive:true,force:true});
  }
}
test().catch(error => {console.error(error);process.exitCode=1;});
