const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');

test('2027 presentation is activated exclusively on owned Cloudflare hosts',()=>{
  const source=fs.readFileSync('cloudflare-2027.js','utf8');
  for(const [hostname,expected] of [['barham-ps.pages.dev',true],['branch-1.barham-ps.pages.dev',true],['barham-ps-github-io.m0had-b0rh0m.workers.dev',true],['barham-ps.github.io',false],['barham-ps.pages.dev.fake.invalid',false],['other.pages.dev',false],['localhost',false]]){
    const dataset={},links=[];
    const document={querySelectorAll:()=>[],documentElement:{dataset,hasAttribute:()=>false},createElement:()=>({addEventListener:(event,fn)=>{assert.equal(event,'load');fn();}}),head:{append:link=>links.push(link)}};
    vm.runInNewContext(source,{location:{hostname},document});
    assert.equal(links.length,expected?1:0,hostname);
    assert.equal(dataset.barhamNext,expected?'2027':undefined,hostname);
    if(expected)assert.equal(links[0].href,'/cloudflare-2027.css?v=2');
  }
});

test('portal templates replace HTML-string injection sinks and keep the existing elements',()=>{
  const js=fs.readFileSync('portal.js','utf8'),html=fs.readFileSync('index.html','utf8');
  assert.doesNotMatch(js,/\.innerHTML\s*=|insertAdjacentHTML\(/);
  for(const id of ['account-shell','membership-document','member-summary','password-settings']){
    assert.ok(html.includes('<template id="tpl-'+id+'">'));
    assert.ok(js.includes("getElementById('tpl-"+id+"').content.cloneNode(true)"));
  }
  assert.match(html,/<template id="tpl-account-shell">[\s\S]*?id="completeForm"/);
});

test('new style stays scoped, and relief response is not cacheable',()=>{
  const css=fs.readFileSync('cloudflare-2027.css','utf8');
  assert.match(css,/html\[data-barham-next="2027"\]/);
  assert.match(css,/prefers-reduced-motion/);
  assert.match(fs.readFileSync('_headers','utf8'),/\/families\/\*\n  Cache-Control: no-store\n  X-Robots-Tag: noindex, nofollow, noarchive/);
});

test('Cloudflare design resources use verified SHA-384 integrity',()=>{
  const crypto=require('node:crypto');
  const sri=p=>'sha384-'+crypto.createHash('sha384').update(fs.readFileSync(p)).digest('base64');
  assert.ok(fs.readFileSync('cloudflare-2027.js','utf8').includes(sri('cloudflare-2027.css')));
  assert.ok(fs.readFileSync('scripts/build-pages.sh','utf8').includes(sri('cloudflare-2027.css')));
  for(const p of ['index.html','404.html','families/index.html','families/admin/index.html','families/admin/identity.html','genealogy/index.html','martyrs/index.html','news/index.html','verify/index.html']){
    assert.ok(fs.readFileSync(p,'utf8').includes(sri('cloudflare-2027.js')),p);
  }
});

test('shared interior architecture preserves public route content and the private relief gate',()=>{
  const read=p=>fs.readFileSync(p,'utf8');
  for(const path of ['about','history','membership','en','en/history','en/membership','trust']){
    const h=read(path+'/index.html');
    assert.match(h,/class="public-interior/);
    assert.match(h,/class="public-masthead"/);
    assert.match(h,/class="public-layout"/);
    assert.match(h,/class="public-sidebar"/);
    assert.match(h,/aria-current="page"/);
    assert.doesNotMatch(h,/<script\b/i);
  }
  const main=read('index.html');
  for(const route of ['stories','history','archive','tree','news','events','initiatives','membership','contact','privacy']){
    const part=main.slice(main.indexOf('id="v-'+route+'"'),main.indexOf('</section>',main.indexOf('id="v-'+route+'"')));
    assert.ok(part.includes('class="interior-hero-row"'),route);
    assert.ok(part.includes('class="interior-crumbs"'),route);
    assert.ok(part.includes('class="interior-subnav"'),route);
  }
  for(const path of ['families/admin/index.html','families/admin/identity.html']){
    const h=read(path);
    assert.ok(h.indexOf('id="admin-content" hidden')<h.indexOf('class="relief-admin-nav no-print"'));
    for(const id of ['overview','service-settings','report','outreach','activity','continuity']){
      assert.ok(h.includes('href="#'+id+'"')&&h.includes('id="'+id+'"'),id);
    }
  }
  assert.equal(read('families/admin/index.html'),read('families/admin/identity.html'));
  assert.match(read('families/index.html'),/class="relief-section-nav"/);
  assert.match(read('genealogy/index.html'),/class="tree-jump-nav"/);
  assert.match(read('martyrs/index.html'),/class="mem-tools"/);
  assert.match(read('portal.css'),/main>\.view:not\(#v-home,#v-certificate\)/);
});

test('heritage ornament assets remain passive, local and scoped away from home/certificate',()=>{
  const css=fs.readFileSync('heritage.css','utf8');
  assert.match(css,/not\(#v-home,#v-certificate\)/);
  assert.match(css,/@media screen/);
  assert.match(css,/forced-colors:active/);
  assert.match(css,/data-low-data=true/);
  for(const name of ['heritage-band.svg','heritage-ornament.svg']){
    const svg=fs.readFileSync(name,'utf8');
    assert.match(svg,/<svg /);
    assert.doesNotMatch(svg,/<(?:script|foreignObject|image|iframe)\b|\son\w+=|\bhref=/i);
    assert.ok(Buffer.byteLength(svg)<6000);
    assert.ok(fs.readFileSync('scripts/validate_public_build.py','utf8').includes(name));
  }
  const root=fs.readFileSync('index.html','utf8');
  assert.match(root,/href="\/heritage.css\?v=1" media="screen" integrity="sha384-/);
});
