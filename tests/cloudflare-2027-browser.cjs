"use strict";
// Isolated browser fixture: serve only built local assets, block every outside request.
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const types={'.html':'text/html; charset=utf-8','.js':'application/javascript','.css':'text/css','.json':'application/json','.webmanifest':'application/manifest+json','.svg':'image/svg+xml','.png':'image/png','.webp':'image/webp','.woff2':'font/woff2'};
(async()=>{
 const browser=await chromium.launch({headless:true,args:['--no-sandbox'],...(process.env.CHROME_BIN?{executablePath:process.env.CHROME_BIN}:{})});
 try{
  for(const width of [320,390,1280]){
   for(const host of ['barham-ps.pages.dev','barham-ps.github.io']){
    const cf=host.endsWith('.pages.dev'),context=await browser.newContext({viewport:{width,height:900},serviceWorkers:'block'});
    await context.route('**/*',async route=>{
      const u=new URL(route.request().url());
      if(u.hostname!==host)return route.abort();
      let rel=u.pathname.slice(1);if(!rel||rel.endsWith('/'))rel+='index.html';
      const root=path.resolve(cf?'dist':'.'),file=path.resolve(root,rel);
      if(!file.startsWith(root+path.sep)||!fs.existsSync(file)||!fs.statSync(file).isFile())return route.fulfill({status:404,body:''});
      return route.fulfill({status:200,contentType:types[path.extname(file)]||'application/octet-stream',body:fs.readFileSync(file)});
    });
    const page=await context.newPage();
    const errors=[];page.on('pageerror',e=>errors.push(e.message));
    for(const route of ['/#home','/#login','/#register','/#history','/#membership','/#privacy','/families/','/families/admin/','/genealogy/','/martyrs/','/about/','/history/','/membership/','/en/','/trust/']){
      await page.goto('https://'+host+route,{waitUntil:'load'});
      const hostScoped=cf&&route!=='/trust/';
      if(hostScoped)await page.waitForFunction(()=>document.documentElement.dataset.barhamNext==='2027');
      else assert.equal(await page.locator('html').getAttribute('data-barham-next'),null);
      assert.equal(await page.locator('link[href*="cloudflare-2027.css"]').count(),hostScoped?1:0,host+route);
      if(route==='/#home'){
        assert.equal(await page.locator('.next-services').isVisible(),cf);
        if(cf)assert.equal(await page.locator('.next-bento a').count(),4);
      }
      if(route==='/#login')await page.locator('#logForm').waitFor({state:'visible'});
      if(route==='/#register')await page.locator('#regForm').waitFor({state:'visible'});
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
      const heritageHero={
        '/#login':['#v-login .authside','::after'],'/#register':['#v-register .authside','::after'],
        '/#history':['#v-history .phero','::after'],'/#membership':['#v-membership .phero','::after'],'/#privacy':['#v-privacy .phero','::after'],
        '/families/':['.family-relief .hero','::after'],'/families/admin/':['.relief-admin .royal-heading','::before'],
        '/genealogy/':['.tree-hero','::after'],'/martyrs/':['.hero-frame','::before'],
        '/about/':['.public-page-hero','::before'],'/history/':['.public-page-hero','::before'],
        '/membership/':['.public-page-hero','::before'],'/en/':['.public-page-hero','::before'],'/trust/':['.trust-hero','::before']
      }[route];
      if(heritageHero){
        const [selector,pseudo]=heritageHero;
        await page.locator(selector).waitFor({state:'visible'});
        const decor=await page.locator(selector).evaluate((el,pseudo)=>getComputedStyle(el,pseudo).backgroundImage,pseudo);
        assert.match(decor,/heritage-band\.svg/,host+' '+route+' should render the shared heritage border');
      }else if(route==='/#home'){
        const bg=await page.locator('#v-home .family-welcome').evaluate(el=>[getComputedStyle(el).backgroundImage,getComputedStyle(el,'::before').backgroundImage,getComputedStyle(el,'::after').backgroundImage].join(' '));
        assert.doesNotMatch(bg,/heritage-(band|ornament)/);
      }
      const dimensions=await page.evaluate(()=>({w:innerWidth,scroll:document.documentElement.scrollWidth}));
      assert.ok(dimensions.scroll<=dimensions.w+1,host+' '+route+' viewport '+width+' overflow '+JSON.stringify(dimensions));
      if(route==='/#home'&&width===390&&process.env.SCREENSHOT_DIR)await page.screenshot({path:process.env.SCREENSHOT_DIR+'/'+(cf?'cf':'github')+'.png',fullPage:true});
    }
    assert.deepEqual(errors,[],host+' at '+width);
    await context.close();
    console.log('PASS',host,width);
   }
  }
 }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1});
