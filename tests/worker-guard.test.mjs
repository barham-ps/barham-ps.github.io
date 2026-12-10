import test from 'node:test';
import assert from 'node:assert/strict';
import guard from '../worker/guard.mjs';
import {readCspBody} from '../worker/csp-body.mjs';

function setup(allowed=true){
 const calls=[];
 const env={ASSETS:{fetch:async r=>{calls.push(['asset',r.url]);return new Response('public',{status:200});}},
 ABUSE_LIMIT:{limit:async ({key})=>{calls.push(['limit',key]);return {success:allowed};}}};
 return {calls,env,probe:(path,method='GET')=>guard.fetch(new Request('https://portal.invalid'+path,{method,headers:{'CF-Connecting-IP':'192.0.2.1'}}),env)};
}
test('guard blocks private paths, including encoded separators, without fetching assets',async()=>{
 const x=setup();
 for(const path of ['/.env','/.ENV.local','/.git/config','/database/security.sql','/scripts/backup.sh','/supabase/functions/a','/worker/guard.mjs','/%2egit%2fconfig']) {
  const r=await x.probe(path);assert.equal(r.status,404,path);assert.equal(r.headers.get('X-Family-Guard'),'path-blocked');
 }
 assert.ok(!x.calls.some(y=>y[0]==='asset'));
});
test('blocked requests receive explicit rate response without revealing anything',async()=>{
 const x=setup(false);const r=await x.probe('/.env');
 assert.equal(r.status,429);assert.equal(r.headers.get('Retry-After'),'60');
 assert.equal(await r.text(),'');
});
test('health check and unexpected methods do not reach static asset handler',async()=>{
 const x=setup();
 assert.equal((await x.probe('/security-firewall-check')).status,204);
 const post=await x.probe('/security-firewall-check','POST');assert.equal(post.status,405);
 assert.equal(post.headers.get('Allow'),'GET, HEAD');assert.equal(x.calls.length,0);
});
test('legitimate requests and security.txt are passed intact',async()=>{
 const x=setup();
 for(const path of ['/','/portal.js','/.well-known/security.txt','/membership/']) assert.equal((await x.probe(path)).status,200);
 assert.equal(x.calls.filter(y=>y[0]==='asset').length,4);
});
test('unavailable rate binding still blocks protected paths',async()=>{
 const x=setup();x.env.ABUSE_LIMIT.limit=async()=>{throw Error('unavailable');};
 assert.equal((await x.probe('/.env')).status,404);assert.equal(x.calls.length,0);
});
test('internal artifacts and nested encoding do not reach the asset binding', async()=>{
 const x=setup();
 for (const path of ['/tests/security.test.cjs','/compliance/README.md','/isms/README.md','/wrangler.jsonc','/_headers','/SECURITY.md','/nested/.env','/%25252egit%25252fconfig','/history/%252e%252e%252fcompliance%252fREADME.md']) {
  const r=await x.probe(path); assert.equal(r.status,404,path);
  assert.equal(r.headers.get('Cache-Control'),'no-store');
  assert.equal(await r.text(),'');
 }
 assert.ok(!x.calls.some(y=>y[0]==='asset'));
});
test('ambiguous or malformed paths fail closed without contacting the asset binding',async()=>{
 const x=setup();
 for(const path of ['/%ZZ','/%00','/%2525252525252eenv','/'+ 'a'.repeat(4096)]) {
  const r=await x.probe(path);assert.equal(r.status,400,path.slice(0,30));
  assert.equal(r.headers.get('Strict-Transport-Security'),'max-age=31536000; includeSubDomains; preload');
 }
 assert.equal(x.calls.length,0);
});
test('asset binding failures return a non-cacheable generic response',async()=>{
 const x=setup();x.env.ASSETS.fetch=async()=>{throw Error('internal details');};
 const r=await x.probe('/about/');
 assert.equal(r.status,503);assert.equal(await r.text(),'');
 assert.equal(r.headers.get('Cache-Control'),'no-store');
 assert.equal(r.headers.get('Retry-After'),'60');
});

test('CSP collector bounds and sanitizes untrusted reports',async()=>{
 const x=setup();
 const send=(body,headers={})=>guard.fetch(new Request('https://portal.invalid/__security/csp',{
   method:'POST',headers:{'Content-Type':'application/csp-report','CF-Connecting-IP':'192.0.2.1',...headers},body}),x.env);
 const report=JSON.stringify({'csp-report':{'effective-directive':'script-src','document-uri':'https://private.invalid/secret','script-sample':'private'}});
 assert.equal((await send(report)).status,204);
 assert.equal((await send(report,{'Origin':'https://other.invalid'})).status,403);
 assert.equal((await send(report,{'Content-Type':'text/plain'})).status,415);
 assert.equal((await send('x'.repeat(8193))).status,413);
 assert.equal((await send('{"csp-report":{"effective-directive":"unknown"}}')).status,400);
 assert.equal((await send('bad json')).status,400);
 assert.equal((await x.probe('/__security/csp')).headers.get('Allow'),'POST');
 assert.ok(!x.calls.some(y=>y[0]==='asset'));
});
test('CSP report collector fails closed if rate limiter is missing or exhausted',async()=>{
 const x=setup(false);
 const req=()=>new Request('https://portal.invalid/__security/csp',{method:'POST',headers:{'Content-Type':'application/csp-report'},body:'{}'});
 assert.equal((await guard.fetch(req(),x.env)).status,429);
 delete x.env.ABUSE_LIMIT;
 assert.equal((await guard.fetch(req(),x.env)).status,503);
});

test('modern CSP reporting batches are limited, allowlisted and privacy-safe',async(t)=>{
 const x=setup(),logs=[];
 t.mock.method(console,'info',(...args)=>logs.push(args));
 const send=body=>guard.fetch(new Request('https://portal.invalid/__security/csp',{
  method:'POST',headers:{'Content-Type':'application/reports+json'},body:JSON.stringify(body)}),x.env);
 const report={type:'csp-violation',url:'https://private.invalid/secret',body:{effectiveDirective:'script-src',disposition:'report',sample:'private'}};
 assert.equal((await send([report])).status,204);
 assert.deepEqual(logs,[['portal_csp_violation','script-src','report-only']]);
 assert.equal((await send([report,{type:'other',body:{}}])).status,400);
 assert.equal((await send(Array(11).fill(report))).status,400);
 assert.equal(logs.length,1);
});
test('HTML report endpoint is advertised only by the Worker, relief is non-cacheable',async()=>{
 const x=setup();
 x.env.ASSETS.fetch=async()=>new Response('public',{headers:{'Content-Type':'text/html','Content-Security-Policy':"default-src 'self'",'Cache-Control':'public, max-age=300'}});
 const r=await x.probe('/families/admin/');
 assert.equal(r.headers.get('Reporting-Endpoints'),'portal-csp="https://portal.invalid/__security/csp"');
 assert.match(r.headers.get('Content-Security-Policy'),/report-to portal-csp/);
 assert.equal(r.headers.get('Cache-Control'),'no-store');
 assert.equal(r.headers.get('X-Robots-Tag'),'noindex, nofollow, noarchive');
});

test('canonical checked path is the path forwarded to the asset binding',async()=>{
 const x=setup();
 assert.equal((await x.probe('/membership%2f')).status,200);
 assert.deepEqual(x.calls.filter(c=>c[0]==='asset'),[['asset','https://portal.invalid/membership/']]);
 assert.equal((await x.probe('/foo%5cbar')).status,400);
});
test('static redirects cannot escape origin or disclose private assets; cookies are stripped',async()=>{
 const x=setup();
 for(const loc of ['https://external.invalid/','/database/private.sql','/%2eenv']){
   x.env.ASSETS.fetch=async()=>new Response(null,{status:302,headers:{Location:loc}});
   assert.equal((await x.probe('/membership')).status,503);
 }
 x.env.ASSETS.fetch=async()=>new Response(null,{status:301,headers:{Location:'/membership/','Set-Cookie':'fixture=1','Cache-Control':'public'}});
 const r=await x.probe('/membership');assert.equal(r.status,301);assert.equal(r.headers.get('Set-Cookie'),null);assert.equal(r.headers.get('Cache-Control'),'no-store');
});
test('genealogy and HTML cache protection applies to canonical aliases and errors',async()=>{
 const x=setup();
 x.env.ASSETS.fetch=async()=>new Response('fixture',{headers:{'Content-Type':'text/html','Cache-Control':'public'}});
 for(const path of ['/','/genealogy','/genealogy/','/genealogy%2f']){
   const r=await x.probe(path);assert.equal(r.headers.get('Cache-Control'),'no-store');
   if(path!=='/')assert.match(r.headers.get('X-Robots-Tag'),/noindex/);
 }
});
test('cross-site browser metadata rejects untrusted report POST',async()=>{
 const x=setup();
 const r=await guard.fetch(new Request('https://portal.invalid/__security/csp',{method:'POST',headers:{'Content-Type':'application/csp-report','Sec-Fetch-Site':'cross-site'},body:'{}'}),x.env);
 assert.equal(r.status,403);assert.equal(x.calls.length,0);
});

test('GitHub Pages excludes development and non-release family paths',async()=>{
 const {readFile}=await import('node:fs/promises');
 const yml=await readFile('_config.yml','utf8');
 for(const path of ['docs','families/IDENTITY-REGISTRY.md','families/README.md','families/admin/demo.js','families/admin/identity-admin.js','families/admin/report-seal.svg','families/preview','families/registry-live.js','families/registry-preview.js']){
   assert.ok(yml.split('\n').includes('  - '+path),path);
 }
});

// Include the isolated family registration security regression in the deployment gate.
import './relief-captcha.test.mjs';

test('worker errors isolate browser features and sensitive static routes strip permissive CORS',async()=>{
 const x=setup();
 x.env.ASSETS.fetch=async()=>new Response('fixture',{headers:{'Access-Control-Allow-Origin':'*','Access-Control-Allow-Credentials':'true'}});
 for(const path of ['/families','/families/admin/','/genealogy/','/genealogy/gaza.json']){
  const r=await x.probe(path);
  assert.equal(r.status,200);
  assert.equal(r.headers.get('Access-Control-Allow-Origin'),null);
  assert.equal(r.headers.get('Access-Control-Allow-Credentials'),null);
  assert.equal(r.headers.get('Cache-Control'),'no-store');
 }
 assert.equal((await x.probe('/portal.js')).headers.get('Access-Control-Allow-Origin'),'*');
 for(const r of [await x.probe('/.env'),await x.probe('/','POST'),await x.probe('/security-firewall-check')]){
  assert.match(r.headers.get('Permissions-Policy'),/camera=\(\)/);
  assert.equal(r.headers.get('Cross-Origin-Opener-Policy'),'same-origin');
  assert.equal(r.headers.get('Cross-Origin-Resource-Policy'),'same-origin');
  assert.match(r.headers.get('X-Robots-Tag'),/noindex/);
 }
});

test('Worker static asset binding receives no visitor credentials and preserves conditional requests',async()=>{
 const x=setup();
 x.env.ASSETS.fetch=async r=>{
  for(const name of ['Cookie','Authorization','Proxy-Authorization'])assert.equal(r.headers.get(name),null);
  assert.equal(r.headers.get('If-None-Match'),'"fixture"');
  assert.equal(r.method,'HEAD');assert.equal(r.redirect,'manual');
  return new Response(null,{status:304});
 };
 const r=await guard.fetch(new Request('https://portal.invalid/portal.js?v=1',{method:'HEAD',headers:{Cookie:'fixture=1',Authorization:'Bearer fixture','Proxy-Authorization':'Basic fixture','If-None-Match':'"fixture"'}}),x.env);
 assert.equal(r.status,304);
});

test('native admin entry budget rejects exhaustion before assets and leaves ordinary assets alone',async()=>{
 const x=setup();let checked=0;
 x.env.SENSITIVE_NAV_LIMIT={limit:async({key})=>{assert.equal(key,'admin-entry:192.0.2.1');checked++;return {success:false}}};
 for(const route of ['/families/admin','/families/admin/','/families/admin/index.html','/families/admin/identity','/families/admin/identity.html']){
  const r=await x.probe(route);assert.equal(r.status,429);assert.equal(r.headers.get('Retry-After'),'60');
 }
 assert.equal(checked,5);assert.equal(x.calls.filter(x=>x[0]==='asset').length,0);
 assert.equal((await x.probe('/families/admin/admin-live.js')).status,200);
});

test('Worker exact allowlist rejects unpublished paths even if storage would return content',async()=>{
 const x=setup();
 for(const path of ['/unexpected.png','/private-export.xlsx','/families/preview/','/unknown-dir/index.html','/portal.js/unknown','/security-firewall-check/']){
  const r=await x.probe(path);assert.equal(r.status,404,path);assert.equal(await r.text(),'');
 }
 assert.equal(x.calls.length,0);
 x.env.ASSETS.fetch=async()=>new Response(null,{status:302,headers:{Location:'/unexpected.png'}});
 assert.equal((await x.probe('/membership')).status,503);
});
test('Worker and Pages have exactly the same generated public route set',async()=>{
 const {execFileSync}=await import('node:child_process');
 const {isPublicPath}=await import('../worker/public-paths.mjs');
 const paths=JSON.parse(execFileSync('python3',['-c','import sys,json;sys.path.insert(0,"scripts");from validate_public_build import public_paths;print(json.dumps(public_paths()))'],{encoding:'utf8'}));
 const x=setup();
 for(const path of paths){assert.equal(isPublicPath(path),true,path);assert.equal((await x.probe(path)).status,200,path);}
 assert.equal(x.calls.filter(c=>c[0]==='asset').length,paths.length);
});

test('CSP body limits reject slow streams, bad UTF-8, compressed bodies and invalid length',async()=>{
 const {readCspBody}=await import('../worker/csp-body.mjs');
 const make=(body,headers={})=>new Request('https://portal.invalid/__security/csp',{method:'POST',body,headers,duplex:'half'});
 const slow=new ReadableStream({start(controller){controller.enqueue(new Uint8Array([123]));}});
 assert.equal((await readCspBody(make(slow),{timeoutMs:20})).status,400);
 assert.equal((await readCspBody(make(new Uint8Array([255])))).status,400);
 assert.equal((await readCspBody(make('{}',{'Content-Encoding':'gzip'}))).status,415);
 assert.equal((await readCspBody(make('{}',{'Content-Length':'3'}))).status,400);
 assert.equal((await readCspBody(make('{}'))).status,0);
 const x=setup();
 const r=await guard.fetch(make('{}',{'Content-Type':'application/csp-report','Content-Encoding':'gzip'}),x.env);
 assert.equal(r.status,415);
});
test('decoded traversal and duplicate separators cannot become permitted static or operational routes',async()=>{
 const x=setup();
 for(const path of ['/history/%252e%252e%252fportal.js','//portal.js','/membership//','/%73ecurity-firewall-check']){
   const r=await x.probe(path);assert.equal(r.status,404,path);
 }
 for(const path of ['/%5f_security/csp','/__security%2fcsp']){
   const r=await x.probe(path,'POST');assert.equal(r.status,404,path);
 }
 assert.ok(!x.calls.some(y=>y[0]==='asset'));
});


test('public HTML and navigation routes discard inherited CORS headers',async()=>{
 const x=setup();
 const names=['Access-Control-Allow-Origin','Access-Control-Allow-Credentials','Access-Control-Allow-Headers','Access-Control-Allow-Methods','Access-Control-Expose-Headers','Access-Control-Max-Age','Access-Control-Allow-Private-Network'];
 x.env.ASSETS.fetch=async()=>new Response('fixture',{headers:{'Content-Type':'text/html',...Object.fromEntries(names.map(name=>[name,'*']))}});
 for(const path of ['/','/trust/','/about/','/history/','/membership/','/en/']){
  const r=await x.probe(path);
  assert.equal(r.status,200);
  for(const name of names)assert.equal(r.headers.get(name),null,path+': '+name);
 }
});


test('CSP body reader validates internal budgets and rejects completion after deadline',async(t)=>{
 const unread={headers:new Headers(),get body(){throw Error('invalid budget must not read body');}};
 for(const options of [{max:0},{max:Infinity},{timeoutMs:0},{timeoutMs:NaN},{timeoutMs:30001}])assert.equal((await readCspBody(unread,options)).status,400);
 let now=1000, reads=0,cancels=0;
 t.mock.method(Date,'now',()=>now);
 const reader={read:async()=>{if(++reads===1)return {done:false,value:new TextEncoder().encode('{}')};now+=20;return {done:true};},cancel:async()=>{cancels++;}};
 const input={headers:new Headers(),body:{getReader:()=>reader}};
 assert.equal((await readCspBody(input,{timeoutMs:10})).status,400);
 assert.equal(cancels,1);
});
