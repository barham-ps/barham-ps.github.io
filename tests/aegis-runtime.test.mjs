import test from 'node:test';
import assert from 'node:assert/strict';
import {createPagesGuard,inspectOmegaRequest} from '../worker/pages-omega.mjs';
import {createSiemBreaker} from '../worker/siem-breaker.mjs';
import {execFileSync} from 'node:child_process';

test('exhaustive finite release policy: all generated paths and 8 method classes',()=>{
 const cfg=JSON.parse(execFileSync('python3',['-c','import sys,json;sys.path.insert(0,"scripts");import runpy;print(json.dumps(runpy.run_path("scripts/build-pages-edge.py")["config"]()))'],{encoding:'utf8'}));
 const allowed=new Set(cfg.paths);
 for(const p of cfg.paths)for(const method of ['GET','HEAD','POST','PATCH','OPTIONS','DELETE','PUT','TRACE']){
   // Fetch API refuses TRACE; use an independent minimal request object for pure policy analysis.
   const r=inspectOmegaRequest({url:'https://portal.invalid'+p,method,body:null,headers:new Headers()},allowed);
   assert.equal(r.status,['GET','HEAD'].includes(method)?0:405,p+' '+method);
 }
 assert.ok(cfg.paths.length>69);
});
test('runtime response policy: only approved same-origin redirects, no static cookies, no error cache',async()=>{
 const g=createPagesGuard({paths:['/','/families/','/families'],headers:[]});
 const req=new Request('https://portal.invalid/families');
 for(const loc of ['https://outside.invalid/','//outside.invalid/','/database/private.sql','/unknown']){
   const r=await g.fetch(req,{ASSETS:{fetch:async()=>new Response(null,{status:302,headers:{Location:loc}})}});
   assert.equal(r.status,503);
 }
 const r=await g.fetch(req,{ASSETS:{fetch:async()=>new Response(null,{status:301,headers:{Location:'/families/','Set-Cookie':'synthetic=1'}})}});
 assert.equal(r.status,301);assert.equal(r.headers.get('Location'),'/families/');assert.equal(r.headers.get('Set-Cookie'),null);
 const err=await g.fetch(req,{ASSETS:{fetch:async()=>new Response('missing',{status:404,headers:{'Cache-Control':'public'}})}});
 assert.equal(err.headers.get('Cache-Control'),'no-store');
});
test('circuit breaker trips on collector errors, allows one recovery probe and resets',async()=>{
 let t=100, calls=0;
 const b=createSiemBreaker({now:()=>t});
 const fail=async()=>{calls++;return 'unavailable'};
 for(let i=0;i<3;i++)assert.equal(await b.run(fail),'unavailable');
 assert.equal(await b.run(fail),'circuit-open');assert.equal(calls,3);
 t+=60001;
 let finish;const probe=b.run(()=>new Promise(r=>{finish=r}));
 assert.equal(await b.run(fail),'circuit-open');finish('delivered');
 assert.equal(await probe,'delivered');
 assert.equal(await b.run(fail),'unavailable');assert.equal(calls,4);
});
