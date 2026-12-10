import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomUUID} from 'node:crypto';
import {collector} from '../supabase/functions/security-siem/core.mjs';
const token='a'.repeat(64),expectedDigest=createHash('sha256').update(token).digest('hex'),now=Date.now();
const event={schema:1,source:'barham-edge',kind:'blocked_method',severity:'low',id:randomUUID(),time:new Date(now).toISOString()};
const req=(body=event,auth=token,method='POST',type='application/json')=>new Request('https://test.invalid',{method,headers:{authorization:'Bearer '+auth,'content-type':type},...(method==='POST'?{body:JSON.stringify(body)}:{})});
test('verified fixed schema forwards only id, kind and time',async()=>{const c=collector({expectedDigest,now:()=>now,ingest:async e=>{assert.deepEqual(e,{p_id:event.id,p_kind:event.kind,p_event_at:event.time});return true;}});assert.equal((await c(req())).status,204);});
test('wrong token/missing config/GET rejected before ingest',async()=>{const c=collector({expectedDigest,ingest:()=>assert.fail()});assert.equal((await c(req(event,'b'.repeat(64)))).status,401);assert.equal((await c(req(event,token,'GET'))).status,405);assert.equal((await collector({expectedDigest:'',ingest:()=>assert.fail()})(req())).status,503);});
test('rejects private payload additions, malformed UUID, forged severity, stale/future, unsupported types',async()=>{const c=collector({expectedDigest,now:()=>now,ingest:()=>assert.fail()});for(const e of [{...event,ip:'192.0.2.1'},{...event,id:'not-id'},{...event,severity:'high'},{...event,kind:'toString'},{...event,time:new Date(now-700000).toISOString()},{...event,time:new Date(now+70000).toISOString()},{...event,time:'not-time'},{...event,more:'x'.repeat(1024)}])assert.equal((await c(req(e))).status,400);assert.equal((await c(req(event,token,'POST','text/plain'))).status,415);});
test('bounded DB rejection and failure are not counted as accepted',async()=>{assert.equal((await collector({expectedDigest,ingest:async()=>false})(req())).status,429);assert.equal((await collector({expectedDigest,ingest:async()=>{throw Error('private');}})(req())).status,503);});
test('health probe has unique schema and severity',async()=>{const c=collector({expectedDigest,ingest:async e=>e.p_kind==='health_probe'});assert.equal((await c(req({...event,kind:'health_probe'}))).status,204);});
test('SOC evidence never treats absent, future or stale events as live',async()=>{
 const {readFileSync}=await import('node:fs'),vm=await import('node:vm');
 const js=readFileSync(new URL('../portal.js',import.meta.url),'utf8');
 const f=vm.runInNewContext('('+js.slice(js.indexOf('function siemEvidence('),js.indexOf('function renderSecurityDashboard(')).trim()+')');
 assert.equal(f(null,now)[0],'warn');
 assert.equal(f({latest_at:new Date(now-37*3600000).toISOString()},now)[0],'warn');
 assert.equal(f({latest_at:new Date(now+61000).toISOString()},now)[0],'warn');
 assert.equal(f({latest_at:new Date(now-1000).toISOString()},now)[0],'pass');
});


test('SIEM rejects malformed framing, compression and oversized headers before ingestion',async()=>{
 const c=collector({expectedDigest,now:()=>now,ingest:()=>assert.fail()});
 for(const headers of [{'content-length':'invalid'},{'content-length':'1'},{'content-length':'1025'},{'content-encoding':'gzip'},{'content-length':'0','transfer-encoding':'chunked'},{'x-padding':'a'.repeat(16385)}]){
  const r=new Request('https://test.invalid',{method:'POST',headers:{authorization:'Bearer '+token,'content-type':'application/json',...headers},body:JSON.stringify(event)});
  assert.equal((await c(r)).status,400);
 }
});
test('authenticated stalled and over-budget SIEM streams fail closed without database access',async()=>{
 const c=collector({expectedDigest,now:()=>now,bodyTimeoutMs:30,ingest:()=>assert.fail()});
 let cancelled=false;
 const stalled=new ReadableStream({pull(){return new Promise(()=>{});},cancel(){cancelled=true;}});
 const streamReq=body=>new Request('https://test.invalid',{method:'POST',headers:{authorization:'Bearer '+token,'content-type':'application/json'},body,duplex:'half'});
 assert.equal((await c(streamReq(stalled))).status,400);
 assert.equal(cancelled,true);
 assert.equal((await c(streamReq(new ReadableStream({start(controller){controller.enqueue(new Uint8Array(1025));controller.close();}})))).status,400);
});
test('SIEM requires canonical calendar timestamp rather than normalized invalid dates',async()=>{
 const c=collector({expectedDigest,now:()=>Date.parse('2026-03-01T00:00:00.000Z'),ingest:()=>assert.fail()});
 assert.equal((await c(req({...event,time:'2026-02-29T00:00:00.000Z'}))).status,400);
});


import {boundedJson,validRequestEnvelope} from '../supabase/functions/_shared/bounded-http.mjs';
test('shared service boundary rejects oversized replies, malformed UTF-8, and invalid JSON',async()=>{
 for(const response of [new Response('x'.repeat(65)),new Response('{}',{headers:{'Content-Length':'invalid'}}),new Response(new Uint8Array([255])),new Response('{')]){
  await assert.rejects(boundedJson(response,{max:64}));
 }
 assert.deepEqual(await boundedJson(Response.json({ok:true})),{ok:true});
});
test('shared request boundary rejects compressed or ambiguous framing and length mismatches',async()=>{
 for(const headers of [{'Content-Encoding':'gzip'},{'Content-Length':'2','Transfer-Encoding':'chunked'},{'Content-Length':'1'}]){
  const req=new Request('https://fixture.invalid',{method:'POST',headers,body:'{}'});
  await assert.rejects(boundedJson(req,{request:true}));
 }
 const req=new Request('https://fixture.invalid',{method:'POST',headers:{'X-Oversized':'x'.repeat(16385)},body:'{}'});
 assert.equal(validRequestEnvelope(req),false);
});
test('shared service boundary enforces chunk and time budgets without waiting for cancellation',async()=>{
 const stream=new ReadableStream({start(c){for(let i=0;i<5;i++)c.enqueue(new Uint8Array([32]));c.close();}});
 await assert.rejects(boundedJson(new Response(stream),{maxChunks:3}));
 let cancelled=false;
 const stalled=new ReadableStream({pull(){return new Promise(()=>{});},cancel(){cancelled=true;}});
 await assert.rejects(boundedJson(new Response(stalled),{timeoutMs:20}));
 assert.equal(cancelled,true);
});
test('all four service implementations use the shared bounded provider response reader',async()=>{
 const {readFileSync}=await import('node:fs');
 for(const name of ['mail-outbox','relief-gmail','scan-request-attachment','security-siem']){
  const src=readFileSync(new URL('../supabase/functions/'+name+'/index.ts',import.meta.url),'utf8');
  assert.match(src,/import \{[^}]*boundedJson[^}]*\} from '\.\.\/_shared\/bounded-http\.mjs'/);
  assert.doesNotMatch(src,/await\s+(?:response|r|result|user|info|list|g)\.json\(/);
 }
});


test('collector denies coerced event kinds without forwarding non-string data',async()=>{
 let calls=0;
 const c=collector({expectedDigest,now:()=>now,ingest:async()=>{calls++;return true;}});
 for(const kind of [['blocked_method'],['health_probe'],{kind:'blocked_method'},null,42]){
  assert.equal((await c(req({...event,kind}))).status,400);
 }
 assert.equal(calls,0);
 assert.equal((await c(req())).status,204);
 assert.equal(calls,1);
});
