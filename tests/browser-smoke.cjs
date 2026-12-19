"use strict";
const assert=require('node:assert/strict');
const {chromium}=require('playwright');
const base='http://127.0.0.1:8765/';
(async()=>{
 const browser=await chromium.launch({args:['--no-sandbox']});
 try{
  for(const width of [320,360,390,768,1280]){
   const page=await browser.newPage({viewport:{width,height:844},serviceWorkers:'block'});
   await page.route('**/*.supabase.co/**',r=>r.abort());
   const open=async path=>{await page.goto(base+path,{waitUntil:'domcontentloaded'});};
   const visible=async selector=>page.locator(selector).waitFor({state:'visible',timeout:15000});
   const noOverflow=async label=>assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),label+' horizontal overflow at '+width);
   for(const route of ['home','news','history','archive','tree','contact','privacy','login','register','membership','heritage','community','search']){
    await open('#'+route);await visible('#v-'+route);
    await noOverflow(route);
   }
   await open('#privacy');await visible('#privacy-rights-procedure');
   assert.equal(await page.locator('#v-privacy .privacy-policy article').count(),10);
   assert.equal(await page.locator('#v-privacy .privacy-principles>div').count(),3);
   await noOverflow('privacy policy');
   await open('#home');await visible('.compact-footer');
   assert.equal(await page.locator('#features,.visitor-entry,.home-search-entry,.family-transparency').count(),0);
   assert.deepEqual(await page.locator('.footer-links a').evaluateAll(els=>els.map(a=>a.getAttribute('href')).filter(h=>h.startsWith('#'))),['#search','#verify','#privacy','#contact']);
   assert.ok(await page.locator('.footer-links a').evaluateAll(els=>els.every(a=>a.getBoundingClientRect().height>=44)));
   await noOverflow('compact home');
   await visible('[data-family-theme]');
   await page.emulateMedia({colorScheme:'light'});
   await page.evaluate(()=>{localStorage.removeItem('barham-appearance-v1');});await page.reload();await visible('[data-family-theme]');
   assert.equal(await page.locator('html').getAttribute('data-theme'),'dark');
   const glass=()=>page.locator('#v-home .family-welcome').evaluate(e=>({bg:getComputedStyle(e).backgroundColor,opacity:getComputedStyle(e).opacity}));
   assert.equal((await glass()).opacity,'1');
   await page.locator('[data-family-theme]').click();assert.equal(await page.locator('html').getAttribute('data-theme'),'light');await noOverflow('light mode');
   assert.equal((await glass()).opacity,'1');
   // V98 — the CTA's metallic depth survives the light/dark switch while
   // reduced motion makes controls stationary and reduced transparency opaque.
   const cta=page.locator('#family-primary-entry');
   assert.match(await cta.evaluate(e=>getComputedStyle(e).backgroundImage),/linear-gradient/);
   assert.ok(await cta.evaluate(e=>e.getBoundingClientRect().height>=44));
   assert.notEqual(await cta.evaluate(e=>getComputedStyle(e).boxShadow),'none');
   await page.emulateMedia({reducedMotion:'reduce'});
   assert.equal(await cta.evaluate(e=>getComputedStyle(e).transitionDuration),'0s');
   await page.emulateMedia({reducedMotion:'no-preference'});
   // V100 — test the rendered Arabic title and actual Z-depth, not just CSS strings.
   const title=page.locator('#v-home .family-hero-copy h1');
   const seal=page.locator('#v-home .family-emblem-ring');
   await page.evaluate(()=>document.documentElement.dataset.lowData='false');
   await visible('#v-home .family-emblem-ring');
   const ink=()=>title.evaluate(el=>{const c=getComputedStyle(el);return {animation:c.animationName,font:c.fontFamily,gradient:c.backgroundImage,fill:c.webkitTextFillColor}});
   const animated=await ink();
   assert.match(animated.font,/Amiri/);
   assert.match(animated.gradient,/linear-gradient/);
   assert.match(animated.animation,/royal-ink-sweep/);
   assert.match(await seal.evaluate(el=>getComputedStyle(el,'::before').transform),/matrix3d/);
   await page.emulateMedia({reducedMotion:'reduce'});
   assert.equal((await ink()).animation,'none');
   assert.equal(await seal.evaluate(el=>getComputedStyle(el,'::before').transform),'none');
   if(width<=700){
     const bounds=await page.evaluate(()=>({seal:document.querySelector('.family-emblem-ring').getBoundingClientRect().bottom,title:document.querySelector('.family-hero-copy h1').getBoundingClientRect().top}));
     assert.ok(bounds.seal<=bounds.title+3,'mobile seal must not overlap the Arabic title at '+width);
   }
   await page.emulateMedia({reducedMotion:'no-preference'});
   await page.evaluate(()=>document.documentElement.dataset.lowData='true');
   assert.equal((await ink()).animation,'none');
   assert.notEqual((await ink()).fill,'rgba(0, 0, 0, 0)');
   await page.evaluate(()=>document.documentElement.dataset.lowData='false');
   // V75 regression: computed text colors on actual account markup (no login or data access).
   const rgb=(hex)=>hex.match(/../g).map(x=>parseInt(x,16));
   const lum=(v)=>v.map(x=>x/255).map(x=>x<=.04045?x/12.92:((x+.055)/1.055)**2.4).reduce((s,x,i)=>s+x*[.2126,.7152,.0722][i],0);
   const ratio=(a,b)=>(Math.max(lum(a),lum(b))+.05)/(Math.min(lum(a),lum(b))+.05);
   const checkPalette=async(theme)=>{
    await page.evaluate(t=>document.documentElement.setAttribute('data-theme',t),theme);
    const light=theme==='light', gold=light?'138, 100, 28':'232, 203, 121';
    const expected='rgb('+gold+')';
    for(const selector of ['#account-status','.dashboard-tile strong','.dashboard-icon']){
     const e=page.locator('#v-account '+selector.replace(/^#v-account /,'')).first();
     assert.ok(await e.count(),selector);
     assert.equal(await e.evaluate(el=>getComputedStyle(el).color),expected,theme+' '+selector);
    }
    for(const bg of (light?['FFFDF8','EDF2EC','F5EFDF','E9F1E9']:['123D31','105B43','164638'])){
     assert.ok(ratio(rgb(light?'8A641C':'E8CB79'),rgb(bg))>=4.5,theme+' '+bg);
    }
   };
   await checkPalette('dark');await checkPalette('light');
   await page.reload();await visible('[data-family-theme]');assert.equal(await page.locator('html').getAttribute('data-theme'),'light');
   if(width<=700){await visible('.mobile-dock');assert.equal(await page.locator('.mobile-dock a').count(),5);assert.equal(await page.locator('.mobile-dock a[aria-current=page]').getAttribute('href'),'#home');assert.equal(await page.locator('[data-dock-route=account]').getAttribute('href'),'#login');}
   await visible('.family-welcome');await visible('#family-primary-entry');await visible('#family-join-entry');
   assert.equal(await page.locator('#family-primary-entry').getAttribute('href'),'#login');
   assert.equal(await page.locator('#family-join-entry').getAttribute('href'),'#register');
   assert.equal(await page.locator('.footer-links a[href="#verify"]').count(),1);
   await page.locator('#family-join-entry').click();await visible('.family-join-steps');assert.equal(await page.locator('.family-join-steps li').count(),3);await noOverflow('registration steps');
   for (const id of ['r-pw','r-pw2']) await page.locator('#'+id).fill('temporary-form-marker');
   await open('#home');await visible('#v-home');
   for (const id of ['r-pw','r-pw2']) assert.equal(await page.locator('#'+id).inputValue(),'');
   await page.locator('#family-primary-entry').click();await visible('#logForm');await visible('.family-auth-help');await noOverflow('login foyer');
   await page.locator('#l-pw').fill('temporary-form-marker');
   await page.locator('#logForm a[href="#reset"]').click();await page.waitForURL('**/#reset');await visible('#v-reset');await visible('#recovery-email-form');await noOverflow('recovery email');
   assert.equal(await page.locator('#l-pw').inputValue(),'');
   assert.equal(await page.locator('#recovery-password-form').isVisible(),false);
   await page.locator('#recovery-email-form input[type=email]').fill('test@example.invalid');
   await page.locator('#recovery-email-form button', {hasText:'لدي رمز بالفعل'}).click();await visible('#recovery-code-form');
   assert.equal(await page.locator('#recovery-password-form').isVisible(),false);
   assert.equal(await page.locator('#recovery-code-form input').getAttribute('autocomplete'),'one-time-code');await noOverflow('recovery OTP');
   await visible('#v-reset [role=status]:has-text("لم نطلب إرسال رسالة جديدة")');
   const otpField=page.locator('#recovery-code-form input');
   await otpField.fill('123456');
   await page.context().setOffline(true);
   try {
     await page.locator('#recovery-code-form button[type=submit]').click();
     await visible('#v-reset [role=status]:has-text("انقطع الاتصال")');
   } finally { await page.context().setOffline(false); }
   await page.getByRole('button',{name:'العودة إلى طلب الرمز'}).click();
   await visible('#recovery-email-form');
   assert.equal(await otpField.inputValue(),'');
   if(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth+1)){
     console.log('Overflowing controls',await page.evaluate(()=>Array.from(document.querySelectorAll('body *')).filter(e=>{const r=e.getBoundingClientRect();return r.left < -1||r.right>innerWidth+1||e.scrollWidth>e.clientWidth+1}).slice(0,10).map(e=>[e.tagName,e.id,e.className?.toString().slice(0,40),e.offsetWidth,e.scrollWidth,e.getBoundingClientRect().left])));
   }
   await noOverflow('return to recovery email');
   await open('#heritage');await visible('#v-heritage');assert.equal(await page.locator('#v-heritage .grid > a').count(),3);
   await open('#search');await visible('#v-search');await page.locator('#v-search input[name="public-query"]').fill('تاريخ');await page.locator('#v-search button[type="submit"]').click();await page.locator('#v-search .public-search-results a[href="#history"]').waitFor({state:'visible'});await noOverflow('search results');
   for(const slug of ['about','history','membership','en','en/history','en/membership','trust']){
    await open(slug+'/');await visible('h1');await noOverflow(slug);
   }
   assert.equal(await page.locator('#hosting .trust-control').count(),4);
   assert.equal(await page.locator('#protections .trust-control').count(),12);
   assert.equal(await page.locator('.trust-metrics>div').count(),2);
   await page.locator('.trust-nav a[href="#standards"]').click();await visible('#standards');await noOverflow('trust standards');
   await open('martyrs/');await visible('[data-family-theme]');assert.equal(await page.locator('html').getAttribute('data-theme'),'light');await visible('#gaza');await visible('#memorial-search');
   await page.locator('#memorial-search').fill('اختبار');await noOverflow('memorial search');
   await page.locator('#memorial-search').clear();
   assert.equal(await page.locator('#westbank').isVisible(),false);
   await page.locator('[data-region="westbank"]').click();await visible('#westbank');
   assert.equal(await page.locator('#gaza').isVisible(),false);
   assert.equal(await page.locator('[data-region="westbank"]').getAttribute('aria-current'),'true');
   await page.goBack();await visible('#gaza');
   await open('martyrs/#westbank');await visible('#westbank');
   await noOverflow('memorial');
   assert.equal(await page.locator('#memorial-admin-actions').isVisible(),false);
   assert.equal(await page.locator('a[href="../#martyrs-admin"]').count(),0);
   const retired=await page.request.get(base+'martyrs/Barham_Martyrs_Register.html');assert.equal(retired.status(),200);
   assert.match(await retired.text(),/name="robots" content="noindex, follow"/);
   await open('#verify');await visible('#v-verify');
   await page.locator('#v-verify input').fill('invalid');
   await page.locator('#v-verify input').press('Enter');
   assert.match(await page.locator('#v-verify .verify-result').textContent(),/أدخل رقم العضوية/);
   await noOverflow('verification');
   await open('genealogy/');await visible('[data-family-theme]');assert.equal(await page.locator('html').getAttribute('data-theme'),'light');await visible('#visual-panel');
   assert.equal(await page.locator('#family-tree .branch').count(),1);
   assert.equal(await page.locator('#focus-title').textContent(),'عائلة برهم');
   assert.equal(await page.locator('.chart-children .visual-card').count(),0);
   await page.locator('#list-view').click();await visible('#list-panel');
   await page.locator('#query').fill('synthetic-person');await visible('#empty');
   assert.equal(await page.locator('#family-tree .match').count(),0);
   await page.locator('#query').fill('zzzzzz');await visible('#empty');
   await page.locator('#clear').click();assert.equal(await page.locator('#family-tree .match').count(),0);
   await page.locator('#expand').click();assert.ok(await page.locator('#family-tree details').evaluateAll(els=>els.every(e=>e.open)));
   await page.locator('#collapse').click();assert.equal(await page.locator('#family-tree details[open]').count(),1);
   await page.locator('#larger').click();assert.ok(await page.locator('#family-tree').evaluate(e=>e.classList.contains('large')));
   await noOverflow('genealogy');
   await page.close();console.log('Public routes and genealogy controls passed at width',width);
  }
 }finally{await browser.close();}
})().then(()=>{require('node:child_process').execFileSync(process.execPath,['tests/cloudflare-2027-browser.cjs'],{stdio:'inherit'});}).catch(e=>{console.error(e);process.exitCode=1});
