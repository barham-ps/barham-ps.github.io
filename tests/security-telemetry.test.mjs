import test from 'node:test';
import assert from 'node:assert/strict';
import guard from '../worker/guard.mjs';
import {recordSecurityEvent,deliverSecurityEvent,deliverSecurityHeartbeat} from '../worker/security-telemetry.mjs';
const env=()=>({SECURITY_SIEM_URL:'https://collector.example.org/events',SECURITY_SIEM_TOKEN:'x'.repeat(40),SECURITY_EVENT_LIMIT:{limit:async()=>({success:true})}});
test('collector sends fixed sanitized JSON over HTTPS, never follows redirects',async()=>{
 const e=env(),data={schema:1,kind:'canary'};
 const result=await deliverSecurityEvent(e,data,async(url,opts)=>{
  assert.equal(url,e.SECURITY_SIEM_URL); assert.equal(opts.redirect,'manual'); assert.equal(opts.headers.Authorization,'Bearer '+e.SECURITY_SIEM_TOKEN); assert.deepEqual(JSON.parse(opts.body),data); return new Response(null,{status:204});
 }); assert.equal(result,'delivered');
 for(const url of ['http://collector.example.org','https://user:pw@collector.example.org','https://127.0.0.1/a','https://collector.example.org/a?secret=x']) assert.equal(await deliverSecurityEvent({...e,SECURITY_SIEM_URL:url},data,()=>assert.fail()),'unconfigured');
 assert.equal(await deliverSecurityEvent(e,data,async()=>new Response(null,{status:302})),'rejected');
 assert.equal(await deliverSecurityEvent({...e,SECURITY_EVENT_LIMIT:{limit:async()=>({success:false})}},data,()=>assert.fail()),'throttled');
});
test('edge events are bounded and contain no attacker-controlled metadata',async(t)=>{
 const logs=[],pending=[];t.mock.method(console,'info',(...x)=>logs.push(x));
 const e={SECURITY_EVENT_LIMIT:{limit:async()=>({success:true})},ASSETS:{fetch:async()=>new Response('ok')}};
 const ctx={waitUntil:p=>pending.push(p)};
 const r=await guard.fetch(new Request('https://portal.invalid/database/private.sql?SECRET=personal',{headers:{'User-Agent':'private-agent','CF-Connecting-IP':'192.0.2.1'}}),e,ctx);
 assert.equal(r.status,404);await Promise.all(pending);
 const events=logs.filter(x=>x[0]==='portal_security_event');assert.equal(events.length,1);
 const obj=JSON.parse(events[0][1]); assert.equal(obj.kind,'blocked_path'); assert.deepEqual(Object.keys(obj).sort(),['id','kind','schema','severity','source','time']);
 assert.doesNotMatch(JSON.stringify(logs),/SECRET|personal|private-agent|192\.0\.2\.1|private\.sql/);
 recordSecurityEvent(e,ctx,'arbitrary attacker value');assert.equal(pending.length,1);
 recordSecurityEvent(e,undefined,'canary');assert.equal(pending.length,1);
 e.SECURITY_EVENT_LIMIT.limit=async()=>({success:false});recordSecurityEvent(e,ctx,'canary');await Promise.all(pending);assert.equal(logs.length,1);
});
test('large query budget is denied before fetching assets and safe requests still work',async()=>{
 let n=0;const e={ASSETS:{fetch:async()=>{n++;return new Response('ok')}}};
 assert.equal((await guard.fetch(new Request('https://portal.invalid/?q='+'a'.repeat(8192)),e)).status,400);assert.equal(n,0);
 assert.equal((await guard.fetch(new Request('https://portal.invalid/?v=2027'),e)).status,200);assert.equal(n,1);
});

test('daily heartbeat uses a fixed non-incident schema',async()=>{
 const e=env();const result=await deliverSecurityHeartbeat(e,async(url,opts)=>{const p=JSON.parse(opts.body);assert.equal(p.kind,'health_probe');assert.equal(p.severity,'low');assert.equal(p.source,'barham-edge');assert.deepEqual(Object.keys(p).sort(),['id','kind','schema','severity','source','time']);return new Response(null,{status:204});});assert.equal(result,'delivered');
});


test('scheduled SIEM heartbeat fails task on missing or rejected collector',async(t)=>{
 const e=env(),seen=[];
 t.mock.method(globalThis,'fetch',async(url,opts)=>{seen.push(JSON.parse(opts.body));return new Response(null,{status:204});});
 await guard.scheduled({cron:'*/15 * * * *'},e,{});
 assert.equal(seen.length,1);assert.equal(seen[0].kind,'health_probe');
 await assert.rejects(guard.scheduled({cron:'*/15 * * * *'},{},{}),/siem_heartbeat_not_delivered/);
});

test('heartbeat has an independent bounded egress budget even when incident queue is saturated',async()=>{
 const e=env(),keys=[];
 e.SECURITY_EVENT_LIMIT.limit=async({key})=>{keys.push(key);return {success:key==='siem-heartbeat-egress'}};
 const send=async()=>new Response(null,{status:204});
 assert.equal(await deliverSecurityEvent(e,{kind:'canary'},send),'throttled');
 assert.equal(await deliverSecurityHeartbeat(e,send),'delivered');
 assert.deepEqual(keys,['siem-egress','siem-heartbeat-egress']);
 e.SECURITY_EVENT_LIMIT.limit=async()=>({success:false});
 assert.equal(await deliverSecurityHeartbeat(e,()=>assert.fail()),'throttled');
});

test('SOAR heartbeat escalation is bounded, fixed and never masks failed monitoring',async(t)=>{
 const keys=[],sent=[];
 const e={...env(),TELEGRAM_BOT_TOKEN:'123:synthetic',TELEGRAM_CHAT_ID:'123',ATOMIC_ALERT_LIMIT:{limit:async({key})=>{keys.push(key);return {success:true}}}};
 let status=503,alertStatus=200,alertAllowed=true;
 e.ATOMIC_ALERT_LIMIT.limit=async({key})=>{keys.push(key);return {success:alertAllowed}};
 t.mock.method(globalThis,'fetch',async(url,opts)=>{
  sent.push({url,body:JSON.parse(opts.body),redirect:opts.redirect});
  if(url===e.SECURITY_SIEM_URL) return new Response(null,{status});
  assert.match(url,/^https:\/\/api\.telegram\.org\//);
  return new Response(JSON.stringify({ok:alertStatus===200}),{status:alertStatus});
 });
 for(const heartbeat of [204,503,302]) for(const notification of [200,403]) for(const allowed of [true,false]){
  status=heartbeat;alertStatus=notification;alertAllowed=allowed;sent.length=0;keys.length=0;
  if(heartbeat===204){await guard.scheduled({cron:'*/15 * * * *'},e,{});assert.equal(sent.length,1);assert.deepEqual(keys,[]);}
  else{
   await assert.rejects(guard.scheduled({cron:'*/15 * * * *'},e,{}),/siem_heartbeat_not_delivered/);
   assert.deepEqual(keys,['soar-heartbeat-budget']);
   assert.equal(sent.length,allowed?2:1);
   if(allowed){assert.equal(sent[1].redirect,'manual');assert.match(sent[1].body.text,/^SOAR SECURITY ALERT/);assert.doesNotMatch(sent[1].body.text,/synthetic|collector\.example|Bearer/);}
  }
 }
});


test('SIEM accepts only the collector protocol acknowledgement, never generic HTTP success',async()=>{
 const e=env();
 for(const status of [200,201,202,206,302,429,503]){
  assert.equal(await deliverSecurityEvent(e,{kind:'health_probe'},async()=>new Response(null,{status})),'rejected');
 }
 assert.equal(await deliverSecurityEvent(e,{kind:'health_probe'},async()=>new Response(null,{status:204})),'delivered');
});
