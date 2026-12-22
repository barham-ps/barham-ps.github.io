"use strict";
const assert=require('node:assert/strict');
const playwright=require('playwright');
const base='https://127.0.0.1:8765/';
(async()=>{
 const type=process.argv[2];
 assert.ok(['chromium','firefox','webkit'].includes(type));
 const browser=await playwright[type].launch();
 try{
  const context=await browser.newContext({viewport:{width:390,height:844},serviceWorkers:'block',ignoreHTTPSErrors:true});
  const page=await context.newPage();
  let adminLoads=0;
  // Local synthetic browser diagnostics only; never record remote URLs or credentials.
  page.on('pageerror',e=>console.error('Browser exception:',e.name,e.message.slice(0,200)));
  page.on('requestfailed',r=>{const u=new URL(r.url());if(u.hostname==='127.0.0.1')console.error('Local request failed:',u.protocol,u.pathname,r.failure()?.errorText);});
  await page.route('**/martyrs/admin.js*',r=>{adminLoads++;return r.abort();});
  await page.route('**/*.supabase.co/**',r=>r.abort());
  // Synthetic connection capability, identical across browser engines.
  await page.addInitScript(()=>{const connection=new EventTarget();connection.saveData=true;connection.effectiveType='4g';Object.defineProperty(navigator,'connection',{configurable:true,value:connection});});
  await page.goto(base,{waitUntil:'domcontentloaded'});
  await page.waitForFunction(()=>Boolean(window.familyRuntime)&&document.documentElement.dataset.lowData==='true');
  for(const id of ['bandwidth-toggle','local-diagnostics','local-diagnostics-result','network-status'])assert.equal(await page.locator('#'+id).count(),0);
  await page.evaluate(()=>{navigator.connection.saveData=false;navigator.connection.dispatchEvent(new Event('change'));});
  await page.waitForFunction(()=>document.documentElement.dataset.lowData==='false');
  await page.locator('#family-primary-entry').click();
  await page.locator('#logForm').waitFor({state:'visible'});
  assert.equal(adminLoads,0,'Guest must not load the admin editor');
  await context.setOffline(true);
  await page.evaluate(()=>window.dispatchEvent(new Event('offline')));
  await page.evaluate(()=>{location.hash='home';});
  await page.waitForFunction(()=>window.familyRuntime.online()===false);
  assert.equal(await page.locator('#network-status').count(),0);
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
  await context.close();
  console.log(type+' automatic low-data, clean home, public login, offline detection passed');
  // Exercise host-scoped features using local release bytes only.
  const preview = await browser.newContext({serviceWorkers:'block',ignoreHTTPSErrors:true});
  const home = await preview.newPage();
  home.setDefaultTimeout(10000);
  const origin = 'https://barham-ps.pages.dev';
  const newsId = '11111111-2222-4333-8444-555555555555';
  await home.route('**/*', async route => {
    const url = new URL(route.request().url());
    if (url.hostname.endsWith('.supabase.co') && url.pathname === '/rest/v1/family_news') {
      const headers={'Access-Control-Allow-Origin':origin,'Access-Control-Allow-Methods':'GET,OPTIONS',
        'Access-Control-Allow-Headers':route.request().headers()['access-control-request-headers'] || '*'};
      if (route.request().method()==='OPTIONS') return route.fulfill({status:204,headers});
      return route.fulfill({headers,json:[{id:newsId,title:'خبر تجريبي',body:'تجربة '.repeat(200),
        category:'news',image_paths:[],cover_paths:[],created_at:'2026-01-01T00:00:00Z'}]});
    }
    if (url.origin !== origin) return route.abort();
    const response = await preview.request.get(base + url.pathname.slice(1) + url.search, {maxRedirects:0});
    await route.fulfill({response});
  });
  await home.setViewportSize({width:390,height:844});
  await home.goto(origin + '/', {waitUntil:'domcontentloaded'});
  await home.locator('#find-service').click();
  const query = home.locator('#service-query');
  assert.ok(await query.evaluate(el => el === document.activeElement));
  const links = home.locator('#service-results a:visible');
  for (const [value, href] of [['الاسره','./families/'], ['شَجَرَة العائلة','./genealogy/'], ['نسيت كلمة السر','#reset']]) {
    await query.fill(value);
    assert.equal(await links.count(), 1, value);
    assert.equal(await links.first().getAttribute('href'), href);
  }
  await query.press('Enter');
  assert.ok(await links.first().evaluate(el => el === document.activeElement));
  await query.fill('غيرموجود');
  assert.ok(await home.locator('.service-empty').isVisible());
  await query.press('Escape');
  assert.ok(await home.locator('#featured-services').isVisible());
  await home.locator('.service-filters button').last().click();
  assert.equal(await links.count(),15);
  for (const width of [320,390,768,1366]) {
    await home.setViewportSize({width,height:844});
    assert.ok(await home.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1), 'overflow at '+width);
  }
  await home.locator('#service-results a[href="#news"]').click();
  await home.locator('#v-news').waitFor({state:'visible'});
  // Await the synthetic archive response before clicking the footer it moves.
  await home.locator('#public-news-list:not([aria-busy=true]) .news-feed-card').first().waitFor({state:'visible'});
  const shortcut = home.locator('#portal-services');
  await shortcut.evaluate(link => link.scrollIntoView({block:'center',behavior:'instant'}));
  await shortcut.click();
  await home.waitForURL('**/#home');
  await query.waitFor({state:'visible'});
  assert.equal(await query.inputValue(),'');
  await home.setViewportSize({width:360,height:800});
  await home.locator('[data-family-text-size="largest"]').click();
  await home.locator('[data-family-theme]').click();
  assert.equal(await home.locator('html').getAttribute('data-theme'),'light');
  for (const view of ['membership','login','register','home']) {
    await home.evaluate(route=>{location.hash=route},view);
    await home.locator('#v-'+view).waitFor({state:'visible'});
    assert.ok(await home.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),view+' large type overflow');
  }
  await home.evaluate(id=>{location.hash='news/'+id},newsId);
  await home.locator('.news-duration').waitFor({state:'visible'});
  const permalink = origin + '/#news/' + newsId;
  assert.equal(await home.locator('.news-permalink').inputValue(),permalink);
  await home.evaluate(()=>Object.defineProperty(navigator,'clipboard',{value:undefined,configurable:true}));
  await home.locator('.news-share-actions button').click();
  assert.ok(await home.locator('.news-permalink').isVisible());
  await preview.setOffline(true);
  await home.waitForFunction(()=>!document.getElementById('portal-offline').hidden);
  await preview.setOffline(false);
  await home.waitForFunction(()=>document.getElementById('portal-offline').hidden);
  await preview.close();
  console.log(type+' Arabic service search, public shortcuts and viewport checks passed');
 }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
