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
    if(expected)assert.equal(links[0].href,'/cloudflare-2027.css?v=1');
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
