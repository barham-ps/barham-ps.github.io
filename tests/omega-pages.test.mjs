import test from 'node:test';
import assert from 'node:assert/strict';
import {createPagesGuard,inspectOmegaRequest} from '../worker/pages-omega.mjs';
const paths=['/','/index.html','/portal.js','/families','/families/','/genealogy','/.well-known/security.txt'];
const allowed=new Set(paths);
const config={paths,headers:[['/*',{'Content-Security-Policy':"default-src 'self'",'X-Frame-Options':'DENY'}],['/families/*',{'Cache-Control':'no-store'}],['/families',{'Cache-Control':'no-store'}]]};
const req=(path,method='GET')=>new Request('https://test.invalid'+path,{method});
test('Pages edge refuses private assets and nonpublic aliases before fetch',async()=>{
 let seen=0;const env={ASSETS:{fetch:async()=>{seen++;return new Response('approved')}}};const g=createPagesGuard(config);
 for(const p of ['/_worker.js','/_headers','/database/a.pdf','/.git/config','/ADMIN.md','/%252eenv','/supabase/unknown','/random.jpg','/foo%2f..%2fportal.js']){
  const r=await g.fetch(req(p),env);assert.ok([400,404].includes(r.status),p);assert.equal(await r.text(),'');
 }
 assert.equal((await g.fetch(req('/','POST'),env)).status,405);assert.equal(seen,0);
 assert.equal((await g.fetch(req('/security-firewall-check'),env)).status,204);
 for(const path of paths)assert.equal((await g.fetch(req(path),env)).status,200,path);
 assert.equal(seen,paths.length);
});
test('header policies preserved with cache controls, no asset body rewritten',async()=>{
 const g=createPagesGuard(config), env={ASSETS:{fetch:async()=>new Response('exact bytes',{headers:{'Cache-Control':'public','X-Powered-By':'test'}})}};
 const r=await g.fetch(req('/families'),env);assert.equal(await r.text(),'exact bytes');assert.equal(r.headers.get('X-Frame-Options'),'DENY');assert.equal(r.headers.get('Cache-Control'),'no-store');assert.equal(r.headers.get('X-Powered-By'),null);
 const a=await g.fetch(req('/genealogy'),env);assert.equal(a.headers.get('X-Robots-Tag'),'noindex, noarchive');
 const f=await g.fetch(req('/'),{ASSETS:{fetch:async()=>{throw Error('private');}}});assert.equal(f.status,503);assert.equal(await f.text(),'');
});
test('offline adversarial matrix: no ambiguous/private/unknown path reaches asset fetch',()=>{
 const tokens=['database','tests','worker','.git','.env','_worker.js','_headers','x.sql','x.backup','unknown'];
 const encoders=[s=>s,s=>encodeURIComponent(s),s=>s.split('').map(c=>'%'+c.charCodeAt(0).toString(16)).join(''),s=>s.replaceAll('.','%252e')];
 let count=0;
 for(const token of tokens)for(const encode of encoders)for(const prefix of ['/','//','/a/','/%2f','/%252f'])for(const suffix of ['','/file','?k=synthetic','/%00','/%252fdata']){
  const d=inspectOmegaRequest(req(prefix+encode(token)+suffix),allowed);assert.ok(d.status>=400,`${prefix}${token}${suffix}`);count++;
 }
 assert.equal(count,1000);
});
test('public routes support HEAD, queries and block large/malformed inputs',()=>{
 for(const path of paths) assert.equal(inspectOmegaRequest(req(path+'?v=2027','HEAD'),allowed).status,0);
 for(const p of ['/%ZZ','/%00','/%2525252525252eenv','/?x='+ 'a'.repeat(8192)])assert.equal(inspectOmegaRequest(req(p),allowed).status,400);
});

test('HTML and redirect responses must not be cached even if assets request caching',async()=>{
 const g=createPagesGuard(config);
 const env={ASSETS:{fetch:async()=>new Response('fixture',{headers:{'Content-Type':'text/html','Cache-Control':'public'}})}};
 assert.equal((await g.fetch(req('/'),env)).headers.get('Cache-Control'),'no-store');
 env.ASSETS.fetch=async()=>new Response(null,{status:301,headers:{Location:'/families/','Cache-Control':'public'}});
 assert.equal((await g.fetch(req('/families'),env)).headers.get('Cache-Control'),'no-store');
});

test('privacy-sensitive routes detach cross-origin access without altering public navigation',async()=>{
 const g=createPagesGuard({...config,headers:[...config.headers,['/families/*',{'Access-Control-Allow-Origin':null}]]});
 const env={ASSETS:{fetch:async()=>new Response('static fixture',{headers:{'Access-Control-Allow-Origin':'*','Access-Control-Allow-Credentials':'true'}})}};
 for(const path of ['/families','/families/','/genealogy']){
  const r=await g.fetch(req(path),env);
  assert.equal(r.status,200);assert.equal(await r.text(),'static fixture');
  assert.equal(r.headers.get('Access-Control-Allow-Origin'),null);
  assert.equal(r.headers.get('Access-Control-Allow-Credentials'),null);
 }
 assert.equal((await g.fetch(req('/portal.js'),env)).headers.get('Access-Control-Allow-Origin'),'*');
});
test('all synthetic guard responses have isolation, privacy and browser security headers',async()=>{
 const g=createPagesGuard(config);
 const env={ASSETS:{fetch:async()=>{throw Error('fixture');}}};
 for(const [path,method,status] of [['/missing','GET',404],['/','POST',405],['/security-firewall-check','HEAD',204],['/','GET',503]]){
  const r=await g.fetch(req(path,method),env);
  assert.equal(r.status,status);
  assert.match(r.headers.get('Permissions-Policy'),/camera=\(\)/);
  assert.equal(r.headers.get('Cross-Origin-Opener-Policy'),'same-origin');
  assert.equal(r.headers.get('Cross-Origin-Resource-Policy'),'same-origin');
  assert.match(r.headers.get('X-Robots-Tag'),/noindex/);
  assert.equal(r.headers.get('X-Content-Type-Options'),'nosniff');
  assert.equal(r.headers.get('Cache-Control'),'no-store');
 }
});

test('Pages CSP receiver forwards only sanitized enums to a fixed rate-limited Worker',async()=>{
 const calls=[],guard=createPagesGuard(config,{fetcher:async(url,opts)=>{calls.push([url,opts]);return new Response(null,{status:204,headers:{'X-Family-Guard':'report-received'}});}});
 const env={ASSETS:{fetch:async()=>{throw Error('collector must not serve assets');}}};
 const report={type:'csp-violation',body:{effectiveDirective:'script-src',disposition:'report',documentURL:'https://private.invalid/?token=private',sample:'private'}};
 const post=(body=JSON.stringify([report]),headers={},path='/__security/csp')=>new Request('https://test.invalid'+path,{method:'POST',headers:{'Content-Type':'application/reports+json',...headers},body});
 const r=await guard.fetch(post(),env);assert.equal(r.status,204);assert.equal(r.headers.get('X-Family-Guard'),'omega-csp-received');assert.equal(calls.length,1);
 assert.equal(calls[0][0],'https://barham-ps-github-io.m0had-b0rh0m.workers.dev/__security/csp');assert.equal(calls[0][1].redirect,'manual');
 assert.deepEqual(JSON.parse(calls[0][1].body),[{type:'csp-violation',body:{effectiveDirective:'script-src',disposition:'report'}}]);
 for(const [request,status] of [[req('/__security/csp'),405],[post('{}'),400],[post('x'.repeat(9000)),413],[post(JSON.stringify([report]),{'Origin':'https://outside.invalid'}),403],[post(JSON.stringify([report]),{'Content-Type':'text/plain'}),415],[post(JSON.stringify([report]),{},'/__security/csp?x=1'),400]])assert.equal((await guard.fetch(request,env)).status,status);
 assert.equal(calls.length,1);
});
test('Pages CSP receiver rate budget and upstream failure fail closed; HTML advertises endpoint',async()=>{
 let calls=0,t=60000;
 const guard=createPagesGuard({...config,headers:[['/*',{'Content-Security-Policy':"default-src 'self'; report-uri /__security/csp"}]]},{now:()=>t,fetcher:async()=>{calls++;return new Response(null,{status:503})}});
 const env={ASSETS:{fetch:async()=>new Response('fixture',{headers:{'Content-Type':'text/html'}})}};
 const post=()=>new Request('https://test.invalid/__security/csp',{method:'POST',headers:{'Content-Type':'application/csp-report'},body:JSON.stringify({'csp-report':{'effective-directive':'script-src'}})});
 for(let i=0;i<20;i++)assert.equal((await guard.fetch(post(),env)).status,503);
 assert.equal((await guard.fetch(post(),env)).status,429);assert.equal(calls,20);
 t+=60000;assert.equal((await guard.fetch(post(),env)).status,503);
 const html=await guard.fetch(req('/'),env);
 assert.equal(html.headers.get('Reporting-Endpoints'),'portal-csp="https://test.invalid/__security/csp"');
 assert.match(html.headers.get('Content-Security-Policy'),/report-to portal-csp/);
});

test('static asset binding receives no visitor credentials and preserves conditional requests',async()=>{
 const guard=createPagesGuard(config);
 const env={ASSETS:{fetch:async r=>{
  for(const name of ['Cookie','Authorization','Proxy-Authorization'])assert.equal(r.headers.get(name),null);
  assert.equal(r.headers.get('If-None-Match'),'"fixture"');
  assert.equal(r.method,'HEAD');assert.equal(r.redirect,'manual');
  return new Response(null,{status:304});
 }}};
 const r=await guard.fetch(new Request('https://test.invalid/portal.js?v=1',{method:'HEAD',headers:{Cookie:'fixture=1',Authorization:'Bearer fixture','Proxy-Authorization':'Basic fixture','If-None-Match':'"fixture"'}}),env);
 assert.equal(r.status,304);
});

test('encoded aliases of operational health routes and decoded traversal are denied',async()=>{
 const g=createPagesGuard(config);
 const env={ASSETS:{fetch:async()=>{throw Error('should not reach assets');}}};
 for(const p of ['/%73ecurity-firewall-check','/history/%252e%252e%252fportal.js','//portal.js']){
  assert.ok((await g.fetch(req(p),env)).status>=400,p);
 }
});
