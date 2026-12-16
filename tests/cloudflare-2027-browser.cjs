"use strict";
// Isolated browser fixture: serve only built local assets, block every outside request.
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const types={'.html':'text/html; charset=utf-8','.js':'application/javascript','.css':'text/css','.json':'application/json','.webmanifest':'application/manifest+json','.svg':'image/svg+xml','.png':'image/png','.webp':'image/webp','.woff2':'font/woff2'};
(async()=>{
 const {applyDocumentPolicy}=await import('../worker/static-boundary.mjs');
 const {isPublicPath}=await import('../worker/public-paths.mjs');
 const browser=await chromium.launch({headless:true,args:['--no-sandbox'],...(process.env.CHROME_BIN?{executablePath:process.env.CHROME_BIN}:{})});
 try{
  for(const width of [320,390,768,1280]){
   for(const host of ['barham-ps.pages.dev','barham-ps.github.io']){
    const cf=host.endsWith('.pages.dev'),context=await browser.newContext({viewport:{width,height:900},serviceWorkers:'block'});
    await context.route('**/*',async route=>{
      const u=new URL(route.request().url());
      // A synthetic local provider fixture checks widget insertion under enforced CSP.
      // It never supplies a CAPTCHA token and never contacts the live service.
      if(u.hostname==='challenges.cloudflare.com'&&u.pathname==='/turnstile/v0/api.js'){
        return route.fulfill({status:200,contentType:'application/javascript',body:"window.turnstile={render(el){const span=document.createElement('span');span.textContent='Synthetic widget (no token)';span.className='test-widget';el.appendChild(span);return 1},reset(){}};"});
      }
      if(u.hostname!==host)return route.abort();
      let rel=u.pathname.slice(1);if(!rel||rel.endsWith('/'))rel+='index.html';
      const root=path.resolve(cf?'dist':'.'),file=path.resolve(root,rel);
      if(!file.startsWith(root+path.sep)||!isPublicPath('/'+rel))return route.fulfill({status:404,body:''});
      // Check and read the same open descriptor, without following symlinks.
      let fd,body;
      try{
        fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
        if(!fs.fstatSync(fd).isFile())return route.fulfill({status:404,body:''});
        body=fs.readFileSync(fd);
      }catch(error){
        if(['ENOENT','ELOOP','ENOTDIR'].includes(error.code))return route.fulfill({status:404,body:''});
        throw error;
      }finally{if(fd!==undefined)fs.closeSync(fd);}
      const response=new Response();
      if(cf&&file.endsWith('.html'))applyDocumentPolicy(response,u.pathname);
      return route.fulfill({status:200,headers:Object.fromEntries(response.headers),contentType:types[path.extname(file)]||'application/octet-stream',body});
    });
    const page=await context.newPage();
    const errors=[];page.on('pageerror',e=>errors.push(e.message));
    const policyViolations=[];
    await page.exposeFunction('recordPolicyViolation',directive=>policyViolations.push(directive));
    await page.addInitScript(()=>document.addEventListener('securitypolicyviolation',e=>{
      if(e.disposition==='enforce'&&(/^(style-src|script-src|trusted-types|require-trusted-types-for|form-action)/.test(e.effectiveDirective)))window.recordPolicyViolation(e.effectiveDirective);
    }));

    for(const route of ['/#home','/#login','/#register','/#history','/#membership','/#privacy','/families/','/families/admin/','/genealogy/','/martyrs/','/about/','/history/','/membership/','/en/','/trust/']){
      await page.goto('https://'+host+route,{waitUntil:'load'});
      const hostScoped=cf&&route!=='/trust/';
      if(hostScoped)await page.waitForFunction(()=>document.documentElement.dataset.barhamNext==='2027');
      else assert.equal(await page.locator('html').getAttribute('data-barham-next'),null);
      assert.equal(await page.locator('link[href*="cloudflare-2027.css"]').count(),hostScoped?1:0,host+route);
      if (route !== '/genealogy/') {
        assert.ok(await page.evaluate(() => Boolean(getComputedStyle(document.documentElement).getPropertyValue('--pane'))),
          host + route + ' shared design loaded');
      }
      if(route==='/#home'){
        assert.equal(await page.locator('.next-services').isVisible(),true);
        assert.equal(await page.locator('.next-bento a').count(),4);
      }
      if(route==='/#login'){
        await page.locator('#logForm').waitFor({state:'visible'});
        assert.equal(await page.locator('#logForm button[type=submit]').evaluate(e=>getComputedStyle(e).justifyContent),'center');
        await page.locator('#logForm .test-widget').waitFor({state:'visible'});
        const reset = page.locator('#logForm a[href="#reset"]');
        assert.ok(await reset.evaluate(link => {
          const rect = link.getBoundingClientRect();
          return rect.height >= 44 && rect.bottom <= document.getElementById('l-pw').getBoundingClientRect().top;
        }), 'Recovery link stays beside password label at ' + width);
        await reset.click();
        await page.locator('#recovery-email-form').waitFor({state:'visible'});
      }
      if(route==='/#register'){await page.locator('#regForm').waitFor({state:'visible'});await page.locator('#regForm .test-widget').waitFor({state:'visible'});assert.equal(await page.locator('#regForm button[type=submit]').evaluate(e=>getComputedStyle(e).justifyContent),'center');}
      if(route==='/#history'){
        await page.locator('#v-history .interior-guide').waitFor({state:'visible'});
        assert.equal(await page.locator('#v-history .interior-subnav a').count(),3);
      }
      if(route==='/#membership')await page.locator('#v-membership .interior-hero-row').waitFor({state:'visible'});
      if(route==='/#privacy')await page.locator('#v-privacy .privacy-policy').waitFor({state:'visible'});
      if(route==='/families/')await page.locator('.relief-section-nav').waitFor({state:'visible'});
      if(route==='/families/admin/'){
        assert.equal(await page.locator('#admin-content').isVisible(),false);
        assert.equal(await page.locator('.relief-admin-nav').isVisible(),false);
      }
      if(route==='/genealogy/')await page.locator('.tree-jump-nav').waitFor({state:'visible'});
      if(route==='/martyrs/')await page.locator('.mem-tools').waitFor({state:'visible'});
      if(['/about/','/history/','/membership/','/en/','/trust/'].includes(route)){
        await page.locator('.public-sidebar').waitFor({state:'visible'});
        assert.equal(await page.locator('.public-sidebar nav a[aria-current=page]').count(),1);
      }
      if (route === '/#home') {
        await page.evaluate(() => document.fonts.ready);
        const search = page.locator('#hdr .site-search');
        assert.equal(await search.getAttribute('href'), '#search');
        assert.equal(await search.getAttribute('aria-label'), 'البحث في البوابة');
        const actions = page.locator('#v-home .family-entry-actions a:visible, #hdr .site-search, #v-home .next-bento a:visible');
        assert.ok(await actions.evaluateAll(links => links.every(link => {
          const box = link.getBoundingClientRect();
          return box.width >= 44 && box.height >= 44 && box.left >= 0 && box.right <= innerWidth + 1;
        })), 'Home touch targets at '+width);
        assert.equal(await actions.count(), 7);
        if (width <= 700) {
          const menu = page.locator('#menuBtn');
          await menu.click();
          assert.equal(await menu.getAttribute('aria-expanded'), 'true');
          assert.ok(await page.locator('#nav a[href="#contact"]').isVisible());
          await page.keyboard.press('Escape');
          assert.equal(await menu.getAttribute('aria-expanded'), 'false');
          assert.ok(await menu.evaluate(button => document.activeElement === button));
        }
        const art = page.locator('.home-intro .village');
        assert.equal(await art.getAttribute('aria-hidden'), 'true');
        assert.ok(await art.evaluate(e => getComputedStyle(e).pointerEvents === 'none'));
        const scene = () => page.locator('.home-intro').evaluate(el => getComputedStyle(el, '::before').backgroundImage);
        const header = () => page.locator('#hdr').evaluate(el => getComputedStyle(el).backdropFilter);
        assert.ok((await scene()).includes(width <= 760 ? 'barham-hills-small.webp' : 'barham-hills.webp'));
        assert.match(await header(), /blur/);
        await page.evaluate(() => document.documentElement.dataset.lowData = 'true');
        assert.equal(await scene(), 'none');
        assert.equal(await page.locator('.family-welcome').evaluate(el => getComputedStyle(el).backgroundColor),
          'rgba(0, 0, 0, 0)', 'The inline landscape remains visible in data saver mode');
        assert.equal(await header(), 'none');
        await page.evaluate(() => document.documentElement.dataset.lowData = 'false');
        await page.locator('button[data-family-text-size="largest"]').click();
        assert.equal(await page.locator('.next-bento small').first().evaluate(el => getComputedStyle(el).fontSize), '20px');
        assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'Enlarged text at '+width);
        await page.locator('button[data-family-text-size="normal"]').click();
        await page.evaluate(() => window.scrollTo({top:0,behavior:'instant'}));
        assert.deepEqual(await page.locator('.next-bento a').evaluateAll(links => links.map(a => a.getAttribute('href'))),
          ['./families/', '#membership', './genealogy/', './trust/']);
        assert.ok(await page.locator('.next-bento a').evaluateAll(links => links.every(link =>
          link.querySelector('strong').textContent.trim() && link.querySelector('small').textContent.trim())));
      }
      const dimensions=await page.evaluate(()=>({w:innerWidth,scroll:document.documentElement.scrollWidth}));
      assert.ok(dimensions.scroll<=dimensions.w+1,host+' '+route+' viewport '+width+' overflow '+JSON.stringify(dimensions));
      if(route==='/#home'&&width===390&&process.env.SCREENSHOT_DIR)await page.screenshot({path:process.env.SCREENSHOT_DIR+'/'+(cf?'cf':'github')+'.png',fullPage:true});
    }
    assert.deepEqual(errors,[],host+' at '+width);
    assert.deepEqual(policyViolations,[],host+' enforced DOM and form CSP at '+width);
    await context.close();
    console.log('PASS',host,width);
   }
  }
 }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1});
