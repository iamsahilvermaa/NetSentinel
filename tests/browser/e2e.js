const {chromium}=require(process.env.PLAYWRIGHT_PATH||'playwright');
const http=require('http'),fs=require('fs'),path=require('path');
const DIR=process.argv[2], MODE=process.argv[3]||'full', SHOTS=process.argv[4]||'';
let pass=0,fail=0; const failures=[];
const ok=(n,c,d)=>{if(c){pass++;console.log('  PASS  '+n)}else{fail++;failures.push(n);console.log('  FAIL  '+n+(d!==undefined?'   -> '+d:''))}};

// static server + /api proxy to the Java backend (mirrors vite.config.js: changeOrigin)
const types={'.html':'text/html','.js':'text/javascript','.css':'text/css'};
const server=http.createServer((req,res)=>{
  if(req.url.startsWith('/api/')){
    const h={...req.headers,host:'127.0.0.1:8080'};
    const p=http.request({host:'127.0.0.1',port:8080,path:req.url,method:req.method,headers:h},r=>{res.writeHead(r.statusCode,r.headers);r.pipe(res)});
    p.on('error',e=>{res.writeHead(502,{'content-type':'text/plain'});res.end('Bad gateway')});
    req.pipe(p);return;
  }
  let f=req.url.split('?')[0]; if(f==='/')f='/index.html';
  const fp=path.join(DIR,f); if(!fs.existsSync(fp)){res.writeHead(404);res.end();return}
  res.writeHead(200,{'content-type':types[path.extname(fp)]||'application/octet-stream'});fs.createReadStream(fp).pipe(res);
});
const sleep=ms=>new Promise(r=>setTimeout(r,ms));

(async()=>{
  await new Promise(r=>server.listen(5173,'127.0.0.1',r));
  const browser=await chromium.launch();
  const BASE='http://127.0.0.1:5173/';
  async function open(w,h,{pre}={}){
    const ctx=await browser.newContext({viewport:{width:w,height:h},acceptDownloads:true});
    const page=await ctx.newPage(); const errs=[];
    page.on('console',m=>{if(m.type()==='error')errs.push(m.text())});
    page.on('pageerror',e=>errs.push('PAGEERROR '+e.message));
    if(pre) await pre(page);
    await page.goto(BASE); await page.waitForSelector('.top');
    return {ctx,page,errs};
  }
  const asideVisible=p=>p.locator('aside').isVisible();
  const mainLeft=p=>p.evaluate(()=>Math.round(document.querySelector('.main').getBoundingClientRect().left));
  const asideRight=p=>p.evaluate(()=>Math.round(document.querySelector('aside').getBoundingClientRect().right));

  /* ================= SIDEBAR ================= */
  console.log('== Sidebar: desktop 1280x800');
  let {ctx,page,errs}=await open(1280,800);
  ok('sidebar visible by default',await asideVisible(page));
  const hasToggle=await page.locator('button.menu').count()>0;
  ok('toggle (hamburger) button exists',hasToggle);
  if(hasToggle){
    ok('main content offset by sidebar width',await mainLeft(page)>=254,await mainLeft(page));
    if(SHOTS) await page.screenshot({path:SHOTS+'/desktop-open.png'});
    await page.click('button.menu'); await sleep(400);
    ok('click toggle -> sidebar closes',!(await asideVisible(page)));
    ok('content reflows to full width when closed',await mainLeft(page)<=0,await mainLeft(page));
    ok('aria-expanded=false when closed',(await page.getAttribute('button.menu','aria-expanded'))==='false');
    if(SHOTS) await page.screenshot({path:SHOTS+'/desktop-closed.png'});
    await page.reload(); await page.waitForSelector('.top');
    ok('closed state persists after reload',!(await asideVisible(page)));
    await page.click('button.menu'); await sleep(400);
    ok('click toggle again -> sidebar reopens',await asideVisible(page));
  }
  await ctx.close();

  console.log('== Sidebar: short viewport 1280x420 (scrolling)');
  ({ctx,page}=await open(1280,420));
  const m=await page.evaluate(()=>{
    const aside=document.querySelector('aside');
    const scroller=[aside,...aside.querySelectorAll('*')].find(e=>{const s=getComputedStyle(e);return (s.overflowY==='auto'||s.overflowY==='scroll')&&e.scrollHeight>e.clientHeight});
    const last=[...document.querySelectorAll('.nav')].pop().getBoundingClientRect();
    return {has:!!scroller,top:scroller?scroller.scrollTop:0,lastBottom:Math.round(last.bottom),vh:innerHeight,asideScrollH:aside.scrollHeight,asideClientH:aside.clientHeight};
  });
  ok('sidebar has a scrollable region when content is taller than screen',m.has,JSON.stringify(m));
  ok('last item (Settings) initially below the fold',m.lastBottom>m.vh,JSON.stringify(m));
  if(m.has){
    await page.evaluate(()=>{const a=document.querySelector('aside');const s=[a,...a.querySelectorAll('*')].find(e=>{const c=getComputedStyle(e);return (c.overflowY==='auto'||c.overflowY==='scroll')&&e.scrollHeight>e.clientHeight});s.scrollTop=s.scrollHeight});
    await page.mouse.move(100,200); await page.mouse.wheel(0,400); await sleep(200);
    const inView=await page.evaluate(()=>{const b=[...document.querySelectorAll('.nav')].pop().getBoundingClientRect();return b.top>=0&&b.bottom<=innerHeight});
    ok('after scrolling, Settings is fully reachable in view',inView);
    await page.locator('.nav',{hasText:'Settings'}).click();
    ok('...and clickable (navigates to Settings)',(await page.textContent('h1'))==='Application settings');
    if(SHOTS) await page.screenshot({path:SHOTS+'/short-scrolled.png'});
  }
  await ctx.close();

  console.log('== Sidebar: tablet/mobile 390x800 (drawer)');
  ({ctx,page}=await open(390,800));
  ok('sidebar hidden by default on mobile',!(await asideVisible(page)));
  if(await page.locator('button.menu').count()){
    ok('no horizontal page overflow',await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),await page.evaluate(()=>document.documentElement.scrollWidth));
    await page.click('button.menu'); await sleep(400);
    ok('hamburger opens drawer',await asideVisible(page));
    ok('backdrop shown',await page.locator('.scrim').isVisible());
    if(SHOTS) await page.screenshot({path:SHOTS+'/mobile-open.png'});
    await page.mouse.click(380,400); await sleep(350);
    ok('tap on backdrop closes drawer',!(await asideVisible(page)));
    await page.click('button.menu'); await sleep(350);
    await page.keyboard.press('Escape'); await sleep(350);
    ok('Escape closes drawer',!(await asideVisible(page)));
    await page.click('button.menu'); await sleep(350);
    await page.click('button.sbclose'); await sleep(350);
    ok('close (✕) button closes drawer',!(await asideVisible(page)));
    await page.click('button.menu'); await sleep(350);
    await page.locator('.nav',{hasText:'DNS Monitoring'}).click(); await sleep(350);
    ok('choosing a page navigates and auto-closes drawer',(await page.textContent('h1'))==='DNS monitoring'&&!(await asideVisible(page)));
    await page.click('button.menu'); await sleep(350);
    await page.click('button.sbclose'); await sleep(350);
    ok('closed drawer is inert (not keyboard-focusable) and aria-hidden',(await page.locator('aside').getAttribute('inert'))!==null&&(await page.locator('aside').getAttribute('aria-hidden'))==='true');
  }
  await ctx.close();

  console.log('== Sidebar: live resize across breakpoint');
  ({ctx,page}=await open(1280,800));
  await page.setViewportSize({width:600,height:800}); await sleep(400);
  ok('shrinking to mobile closes sidebar',!(await asideVisible(page)));
  await page.setViewportSize({width:1280,height:800}); await sleep(400);
  ok('growing back to desktop reopens sidebar',await asideVisible(page));
  await ctx.close();

  if(MODE==='sidebar'){ await browser.close(); server.close(); console.log(`\nRESULT: ${pass} passed, ${fail} failed`); process.exit(0); }

  /* ================= FULL APP vs REAL JAVA API ================= */
  console.log('== App: boot + every page renders (real Java API, simulated adapter)');
  ({ctx,page,errs}=await open(1280,900));
  await page.waitForFunction(()=>document.querySelector('.tag')?.textContent==='CONNECTED',null,{timeout:8000}).catch(()=>{});
  ok('shows CONNECTED',(await page.textContent('.tag'))==='CONNECTED');
  const titles=['Security overview','Live monitoring','IP analyzer','Port scanner','Intrusion detection','Security alerts','DNS monitoring','Device discovery','Firewall / IP policy','Reports & analytics','Application settings'];
  const navs=page.locator('.nav');
  ok('11 navigation entries',(await navs.count())===11,await navs.count());
  for(let i=0;i<11;i++){ await navs.nth(i).click(); await sleep(150); ok(`page ${i+1}: "${titles[i]}" renders`,(await page.textContent('h1'))===titles[i]); }

  console.log('== Live monitoring');
  await navs.nth(1).click(); await sleep(200);
  const opts=await page.locator('select[aria-label="Network interface"] option').allTextContents();
  ok('interface list: "All active interfaces" first, then each adapter',opts.length===5&&opts[0].startsWith('All active interfaces')&&opts.includes('Fake test adapter'),JSON.stringify(opts));
  ok('"All active interfaces" is selected by default',(await page.inputValue('select[aria-label="Network interface"]'))==='ALL');
  const startBtn=page.locator('button',{hasText:'Start monitoring'}).first();
  await startBtn.click(); await sleep(3200);
  ok('Stop button shown while capturing',await page.locator('button',{hasText:'Stop monitoring'}).count()>0);
  ok('status pill ACTIVE',(await page.locator('.pill',{hasText:'ACTIVE'}).count())>0);
  const rows=await page.locator('tbody tr').count();
  ok('packet table populated from combined adapters',rows>=40,rows);
  const noneNeg=!/\b-1\b/.test(await page.locator('tbody').innerText());
  ok('no raw "-1" ports in table',noneNeg);
  await page.selectOption('select[aria-label="Filter"]','UDP'); await sleep(200);
  const udpRows=await page.locator('tbody tr').allInnerTexts();
  ok('protocol filter UDP only',udpRows.length>0&&udpRows.every(t=>t.includes('UDP')),udpRows.length);
  await page.selectOption('select[aria-label="Filter"]','ALL');
  await page.fill('input[aria-label="Search records"]','10.0.0.9'); await sleep(200);
  const srch=await page.locator('tbody tr').allInnerTexts();
  ok('search narrows rows to 10.0.0.9',srch.length>0&&srch.every(t=>t.includes('10.0.0.9')),srch.length);
  await page.fill('input[aria-label="Search records"]','zzz-none'); await sleep(200);
  ok('empty search shows "No matching records"',(await page.textContent('tbody')).includes('No matching records'));
  await page.fill('input[aria-label="Search records"]','');
  const [dl]=await Promise.all([page.waitForEvent('download'),page.click('button:has-text("Export CSV")')]);
  const csvPath=await dl.path(); const csv=fs.readFileSync(csvPath,'utf8');
  ok('Export CSV downloads packets file',dl.suggestedFilename()==='netsentinel_packets.csv'&&csv.split('\r\n').length>20&&csv.startsWith('"Time"'),dl.suggestedFilename());

  console.log('== Dashboard / alerts / IPs / devices / DNS');
  await navs.nth(0).click(); await sleep(2300);
  const metrics=await page.locator('.metric').allTextContents();
  ok('dashboard packet counter > 0',Number(metrics[0].replace(/,/g,''))>=20,metrics[0]);
  ok('dashboard shows alerts > 0',Number(metrics[1])>0,metrics[1]);
  ok('traffic chart drawn',await page.locator('svg.chart polyline, svg.chart circle').count()>0);
  ok('protocol bars rendered',await page.locator('.bar').count()>=2);
  await navs.nth(5).click(); await sleep(300);
  const alertText=await page.locator('tbody').innerText();
  ok('alerts page lists PORT_SCAN, DNS_WATCHLIST, UNUSUAL_PORT',['PORT_SCAN','DNS_WATCHLIST','UNUSUAL_PORT'].every(k=>alertText.includes(k)),alertText.slice(0,200));
  await page.selectOption('select[aria-label="Filter"]','HIGH'); await sleep(200);
  ok('severity filter HIGH',(await page.locator('tbody tr').allInnerTexts()).every(t=>t.includes('HIGH')));
  await page.click('button:has-text("Load saved alerts")'); await sleep(700);
  ok('"Load saved alerts" with DB down shows a readable error toast',/password|database|API error/i.test(await page.locator('.toast').textContent().catch(()=>'' )),await page.locator('.toast').textContent().catch(()=>'(none)'));
  await navs.nth(2).click(); await sleep(300);
  ok('IP analyzer lists 10.0.0.5',(await page.locator('tbody').innerText()).includes('10.0.0.5'));
  await navs.nth(7).click(); await sleep(300);
  const dev=await page.locator('tbody').innerText();
  ok('device discovery lists 192.168.1.1 with MAC and RECENTLY SEEN pill',dev.includes('192.168.1.1')&&dev.includes('de:ad:be:ef:00:01')&&dev.includes('RECENTLY SEEN'),dev.slice(0,150));
  await navs.nth(6).click(); await sleep(300);
  ok('DNS page shows blocked.example query',(await page.locator('tbody').last().innerText()).includes('blocked.example'));
  await page.fill('input[placeholder="domain.example"]','not a domain'); await page.click('.card button:has-text("Add")'); await sleep(250);
  ok('invalid domain -> toast, input kept',(await page.locator('.toast').textContent()).includes('valid domain')&&(await page.inputValue('input[placeholder="domain.example"]'))==='not a domain');
  await page.fill('input[placeholder="domain.example"]','Tracker.Example'); await page.click('.card button:has-text("Add")'); await sleep(2300);
  ok('valid domain added to watchlist (lower-cased)',(await page.locator('.listitem').allInnerTexts()).some(t=>t.startsWith('tracker.example')));
  await page.locator('.listitem',{hasText:'tracker.example'}).locator('button').click(); await sleep(2300);
  ok('watchlist entry removed',!(await page.locator('.listitem').allInnerTexts()).some(t=>t.startsWith('tracker.example')));

  console.log('== Firewall');
  await navs.nth(8).click(); await sleep(300);
  await page.fill('input[placeholder="IP address"]','999.9.9.9'); await page.click('button:has-text("Add rule")'); await sleep(250);
  ok('invalid IP rejected with toast',(await page.locator('.toast').textContent()).includes('valid IPv4'));
  await page.fill('input[placeholder="IP address"]','192.0.2.100'); await page.fill('input[placeholder="Description"]','test rule'); await page.click('button:has-text("Add rule")'); await sleep(2400);
  ok('rule row appears',(await page.locator('tbody').innerText()).includes('192.0.2.100'));
  ok('inputs cleared after success',(await page.inputValue('input[placeholder="IP address"]'))==='');
  await page.fill('input[placeholder="IP address"]','192.0.2.100'); await page.click('button:has-text("Add rule")'); await sleep(250);
  ok('duplicate rule rejected',(await page.locator('.toast').textContent()).includes('already exists'));
  await page.waitForTimeout(1500);
  const blockedMetric=(await page.locator('.metric').allTextContents())[1];
  ok('blocked evaluations counted after rule added',Number(blockedMetric.replace(/,/g,''))>0,blockedMetric);
  await page.locator('input[aria-label="Enable rule 1"]').uncheck(); await sleep(300);
  ok('rule can be disabled',!(await page.locator('input[aria-label="Enable rule 1"]').isChecked()));
  await page.locator('tbody button:has-text("Remove")').click(); await sleep(2300);
  ok('rule removed',(await page.locator('tbody').innerText()).includes('No matching records'));

  console.log('== Port scanner');
  await navs.nth(3).click(); await sleep(200);
  await page.click('button:has-text("Run scan")'); await sleep(1500);
  ok('common-port scan -> 14 rows',(await page.locator('tbody tr').count())===14,await page.locator('tbody tr').count());
  await page.selectOption('select:not([aria-label])','Single port'); await page.fill('input[aria-label="Port"]','8080'); await page.click('button:has-text("Run scan")'); await sleep(900);
  ok('single port 8080 is OPEN',(await page.locator('tbody').innerText()).includes('OPEN'));
  await page.fill('input[aria-label="Port"]','70000'); await page.click('button:has-text("Run scan")'); await sleep(300);
  ok('invalid port rejected',(await page.locator('.toast').textContent()).includes('Invalid port'));

  console.log('== Intrusion detection, settings, reports');
  await navs.nth(4).click(); await sleep(200);
  ok('IDS rules table lists 8 rules',(await page.locator('tbody tr').count())===8);
  await navs.nth(10).click(); await sleep(300);
  await page.locator('input[aria-label="Console logging"]').uncheck();
  await page.selectOption('.listitem select','1000');
  await page.click('button:has-text("Save settings")'); await sleep(500);
  ok('settings saved toast shown',/saved/i.test(await page.locator('.toast').textContent().catch(()=>'')));
  await navs.nth(0).click(); await navs.nth(10).click(); await sleep(300);
  ok('saved settings reload from Java (logs off, 1000 ms)',!(await page.locator('input[aria-label="Console logging"]').isChecked())&&(await page.inputValue('.listitem select'))==='1000');
  await page.click('button:has-text("Restore defaults")'); await sleep(1200);
  ok('restore defaults -> 2000 ms',(await page.inputValue('.listitem select'))==='2000');
  await navs.nth(9).click(); await sleep(800);
  ok('reports page shows DB error notice instead of crashing',(await page.locator('.notice').first().textContent().catch(()=>'')).length>5,await page.locator('.notice').allInnerTexts());
  await page.click('button:has-text("Export CSV")').catch(()=>{});
  await page.locator('.listitem button').first().click(); await sleep(700);
  ok('report export failure shows readable toast',/password|database|failed/i.test(await page.locator('.toast').textContent().catch(()=>'')),await page.locator('.toast').textContent().catch(()=>'(none)'));

  console.log('== Stop capture');
  await navs.nth(1).click(); await sleep(200);
  await page.locator('button',{hasText:'Stop monitoring'}).first().click(); await sleep(2600);
  ok('capture stopped (Start button back, pill STOPPED)',await page.locator('button',{hasText:'Start monitoring'}).count()>0&&(await page.locator('.pill',{hasText:'STOPPED'}).count())>0);
  ok('no console/page errors during the whole session',errs.filter(e=>!/Failed to load resource/.test(e)).length===0,JSON.stringify(errs.slice(0,5)));
  await ctx.close();

  console.log('== Backend offline behaviour');
  ({ctx,page,errs}=await open(1280,800,{pre:async p=>{await p.route('**/api/**',r=>r.fulfill({status:502,contentType:'text/plain',body:'Bad gateway'}))}}));
  await sleep(600);
  ok('shows OFFLINE tag',(await page.textContent('.tag'))==='OFFLINE');
  ok('notice mentions backend/port 8080 (not "Unexpected token")',/8080/.test(await page.textContent('.notice'))&&!/Unexpected token/.test(await page.textContent('.notice')),await page.textContent('.notice'));
  ok('Start button disabled while offline',await page.locator('button',{hasText:'Start monitoring'}).first().isDisabled());
  await ctx.close();

  await browser.close(); server.close();
  console.log(`\nRESULT: ${pass} passed, ${fail} failed`+(fail?'\nFAILED: '+failures.join(' | '):''));
  process.exit(fail?1:0);
})().catch(e=>{console.error('HARNESS ERROR',e);process.exit(2)});
