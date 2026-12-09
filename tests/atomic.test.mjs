import test from "node:test";
import assert from "node:assert/strict";
import {classifyAtomic,deliverAtomicAlert} from "../worker/atomic-edge.mjs";
import guard from "../worker/guard.mjs";
import {verifyAtomic} from "../scripts/atomic-verify.mjs";
import fs from "node:fs";
import vm from "node:vm";

test("ATOMIC decoys match exact path boundaries and scanner tokens",()=>{
 assert.equal(classifyAtomic("/config.json","Mozilla").category,"/config.json");
 assert.equal(classifyAtomic("/wp-admin/x","Mozilla").category,"/wp-admin");
 assert.equal(classifyAtomic("/.env.local","Mozilla").category,"/.env");
 assert.equal(classifyAtomic("/config.jsonx","Mozilla"),null);
 assert.equal(classifyAtomic("/","Mozilla (Android)"),null);
 assert.equal(classifyAtomic("/","nikto/2.5").reason,"SCANNER_UA_DETECTED");
});
test("Telegram is disabled unless secrets and rate binding are ready; payload is fixed",async()=>{
 const event={reason:"HONEYPOT_PATH_TRIGGERED",category:"/__security/canary",time:"2026-12-04T00:00:00Z",trace:"example"};
 let sent=0;
 const fetcher=async(url,options)=>{sent++;assert.equal(new URL(url).hostname,"api.telegram.org");assert.equal(options.redirect,"manual");const data=JSON.parse(options.body);assert.equal(data.chat_id,"12345678");assert.match(data.text,/HONEYPOT_PATH_TRIGGERED/);assert.doesNotMatch(data.text,/example-ip|example-agent|private-query/);return Response.json({ok:true});};
 assert.equal(await deliverAtomicAlert({},event,fetcher),"unconfigured");
 const env={TELEGRAM_BOT_TOKEN:"12345678:test-token",TELEGRAM_CHAT_ID:"12345678",ATOMIC_ALERT_LIMIT:{limit:async()=>({success:false})}};
 assert.equal(await deliverAtomicAlert(env,event,fetcher),"throttled");
 assert.equal(sent,0);
 env.ATOMIC_ALERT_LIMIT.limit=async()=>({success:true});
 assert.equal(await deliverAtomicAlert(env,{...event,ip:"example-ip",ua:"example-agent",query:"private-query"},fetcher),"delivered");
 assert.equal(sent,1);
});
test("Telegram diagnostics distinguish configuration, rejected recipient and delivery without leaking secrets",async(t)=>{
 const trace="sanitized-trace";
 const event={reason:"HONEYPOT_PATH_TRIGGERED",category:"/__security/canary",time:"2026-12-04T00:00:00Z",trace};
 const env={TELEGRAM_BOT_TOKEN:"12345678:private-test-token",TELEGRAM_CHAT_ID:"12345678",ATOMIC_ALERT_LIMIT:{limit:async()=>({success:true})}};
 const warn=t.mock.method(console,"warn",()=>{});
 const info=t.mock.method(console,"info",()=>{});
 const attempt=async(overrides,response,code,status="failed",httpStatus=0)=>{
   const fetcher=async()=>{if(response instanceof Error)throw response;return response;};
   assert.equal(await deliverAtomicAlert({...env,...overrides},event,fetcher),status);
   const calls=(status==="failed"?warn:info).mock.calls;
   assert.deepEqual(calls.at(-1).arguments,["atomic_notification_status",status,code,httpStatus,trace]);
 };
 await attempt({TELEGRAM_CHAT_ID:"@example_bot"},null,"chat_id_format");
 await attempt({TELEGRAM_BOT_TOKEN:"not-a-token"},null,"token_format");
 await attempt({},Response.json({ok:false,description:"Bad Request: chat not found",secret:"do-not-log"},{status:400}),"chat_not_found","failed",400);
 await attempt({},Response.json({ok:false,description:"Unauthorized"},{status:401}),"token_rejected","failed",401);
 await attempt({},Response.json({ok:false,description:"Forbidden: bot was blocked by the user"},{status:403}),"bot_blocked","failed",403);
 await attempt({},Response.json({ok:false,description:"Forbidden: bot can't initiate conversation with a user"},{status:403}),"start_required","failed",403);
 await attempt({},new Error("private-test-token"),"transport_error");
 await attempt({},new Response("not JSON",{status:200}),"invalid_response","failed",200);
 await attempt({},Response.redirect("https://other.invalid/",302),"telegram_redirect_rejected","failed",302);
 await attempt({TELEGRAM_BOT_TOKEN:"  "+env.TELEGRAM_BOT_TOKEN+"  ",TELEGRAM_CHAT_ID:"  "+env.TELEGRAM_CHAT_ID+" "},Response.json({ok:true}),"telegram_accepted","delivered",200);
 assert.doesNotMatch(JSON.stringify([...warn.mock.calls,...info.mock.calls].map(c=>c.arguments)),/private-test-token|do-not-log|12345678|Unauthorized/);
});
test("edge prevents decoy from reaching assets and retains existing method policy",async()=>{
 const base="https://portal.invalid";let assets=0;
 const env={ASSETS:{fetch:async()=>{assets++;return new Response("public");}},ABUSE_LIMIT:{limit:async()=>({success:true})}};
 const tasks=[];const ctx={waitUntil:p=>tasks.push(p)};
 const blocked=await guard.fetch(new Request(base+"/__security/canary"),env,ctx);
 assert.equal(blocked.status,403);assert.equal(blocked.headers.get("x-atomic-shield"),"ENGAGED");assert.ok(blocked.headers.get("x-atomic-trace"));assert.equal(assets,0);
 assert.equal((await guard.fetch(new Request(base+"/",{headers:{"User-Agent":"nikto/2.5"}}),env,ctx)).status,403);
 assert.equal((await guard.fetch(new Request(base+"/",{method:"PUT"}),env,ctx)).status,405);
 const ok=await guard.fetch(new Request(base+"/"),env,ctx);assert.equal(ok.headers.get("x-atomic-shield"),"ACTIVE");assert.equal(assets,1);
 await Promise.all(tasks);
});
test("self audit refuses arbitrary destinations and requires real edge markers",async()=>{
 const seen=[];const fetcher=async(url,opts)=>{seen.push([url,opts.method]);const p=new URL(url).pathname;if(p==="/")return new Response(null,{status:200,headers:{"strict-transport-security":"yes","content-security-policy":"yes","x-content-type-options":"yes","x-frame-options":"yes","referrer-policy":"yes","permissions-policy":"yes","x-atomic-shield":"ACTIVE"}});if(p==="/__security/canary")return new Response(null,{status:403,headers:{"x-atomic-shield":"ENGAGED"}});return new Response(null,{status:405});};
 await assert.rejects(()=>verifyAtomic("https://other.invalid",fetcher));
 assert.equal((await verifyAtomic(undefined,fetcher)).pass,true);assert.equal(seen.length,3);
});
test("form guard blocks filled traps and rapid synthetic dispatch, not genuine users",()=>{
 const handlers={};let now=0;const trap={value:"",setAttribute(){}};
 const form={id:"regForm",appendChild(x){assert.equal(x,trap);}};
 const doc={documentElement:{},createElement:()=>trap,getElementById:id=>id==="regForm"?form:null,addEventListener:(type,cb)=>handlers[type]=cb};
 const win={location:{href:"https://portal.invalid/",origin:"https://portal.invalid"}};win.self=win.top=win;
 vm.runInNewContext(fs.readFileSync("atomic-guard.js","utf8"),{window:win,document:doc,performance:{now:()=>now},URL,console:{warn(){}},MutationObserver:class{observe(){}}});
 const submit=trusted=>{const state={blocked:false,stopped:false};handlers.submit({target:form,isTrusted:trusted,preventDefault(){state.blocked=true;},stopImmediatePropagation(){state.stopped=true;}});return state;};
 assert.deepEqual(submit(false),{blocked:true,stopped:true});assert.equal(submit(true).blocked,false);
 now=3000;trap.value="filled";assert.equal(submit(true).blocked,true);assert.equal(trap.value,"");assert.equal(submit(false).blocked,false);
 assert.equal(trap.hidden,true);assert.equal(trap.tabIndex,-1);
});

test("daily scheduled report checks every public page, local guard and headers; incident alert is unchanged",async(t)=>{
 const headers={
  "content-type":"text/html; charset=utf-8",
  "content-security-policy":"default-src 'self'; object-src 'none'; frame-ancestors 'none'",
  "strict-transport-security":"max-age=31536000",
  "x-frame-options":"DENY","x-content-type-options":"nosniff",
  "referrer-policy":"no-referrer","permissions-policy":"camera=(), microphone=(), geolocation=()",
  "cross-origin-opener-policy":"same-origin","cross-origin-resource-policy":"same-origin",
  "content-security-policy-report-only":"require-trusted-types-for 'script'; report-uri /__security/csp",
  "cache-control":"no-store"
 };
 const messages=[],probes=[],keys=[],logs=[];
 t.mock.method(console,"info",(...args)=>logs.push(args));
 t.mock.method(globalThis,"fetch",async(url,options)=>{
  const u=new URL(url);
  assert.equal(options.redirect,"manual");
  if(u.hostname==="api.telegram.org"){
   assert.equal(options.method,"POST");
   assert.equal(u.pathname,"/bot12345678:private-test-token/sendMessage");
   messages.push(JSON.parse(options.body));
   return Response.json({ok:true});
  }
  assert.ok(["https://barham-ps.github.io","https://barham-ps.pages.dev"].includes(u.origin));
  assert.equal(options.method,"HEAD");
  probes.push(u.origin+u.pathname);
  if(u.origin==="https://barham-ps.pages.dev")return new Response(null,{status:200,headers});
  const type=u.pathname.endsWith(".css")?"text/css":u.pathname.endsWith(".js")?"application/javascript":"text/html";
  return new Response(null,{status:200,headers:{"content-type":type}});
 });
 const env={ASSETS:{fetch:async request=>{assert.equal(new URL(request.url).pathname,"/");return new Response(null,{status:200,headers});}},
  ABUSE_LIMIT:{limit:async({key})=>{keys.push(key);return {success:true};}},
  ATOMIC_ALERT_LIMIT:{limit:async({key})=>{keys.push(key);return {success:true};}},
  TELEGRAM_BOT_TOKEN:"12345678:private-test-token",TELEGRAM_CHAT_ID:"12345678"};
 const scheduledTime=Date.parse("2026-12-04T16:00:00Z");
 await guard.scheduled({cron:"different",scheduledTime},env,{});
 assert.equal(messages.length,0);
 await guard.scheduled({cron:"0 16 * * *",scheduledTime},env,{});
 assert.equal(probes.length,17);
 assert.equal(new Set(probes).size,17);
 assert.equal(messages.length,1);
 assert.match(messages[0].text,/التقرير الأمني اليومي/);
 assert.match(messages[0].text,/اجتازت جميع البنود المفحوصة/);
 assert.equal((messages[0].text.match(/— ✅ نجاح/g)||[]).length,35);
 assert.match(messages[0].text,/الإجمالي: 35/);
 assert.match(messages[0].text,/نسخة Cloudflare Pages \/ الترويسات الأمنية — ✅ نجاح/);
 assert.doesNotMatch(messages[0].text,/private-test-token|12345678/);
 assert.ok(messages[0].text.length<4096);
 assert.ok(keys.includes("daily-report-budget"));
 assert.ok(!keys.includes("atomic-event-budget"));
 assert.ok(!logs.some(x=>x[0]==="atomic_event"));
 assert.ok(logs.some(x=>x[0]==="daily_notification_status"&&x[1]==="delivered"));
 const pending=[];
 const r=await guard.fetch(new Request("https://portal.invalid/__security/canary"),env,{waitUntil:p=>pending.push(p)});
 await Promise.all(pending);
 assert.equal(r.status,403);
 assert.equal(messages.length,2);
 assert.match(messages[1].text,/^ATOMIC-EDGE ALERT\nHONEYPOT_PATH_TRIGGERED\n\/__security\/canary\nUTC: .+\nTrace: [a-f0-9-]+$/);
 assert.ok(keys.includes("atomic-event-budget"));
 assert.ok(logs.some(x=>x[0]==="atomic_event"));
 assert.ok(logs.some(x=>x[0]==="atomic_notification_status"&&x[1]==="delivered"));
});

test("daily report shows failures rather than hiding them; failed Telegram delivery fails the scheduled task",async(t)=>{
 const messages=[];
 t.mock.method(console,"info",()=>{});
 t.mock.method(console,"warn",()=>{});
 let rejectTelegram=false;
 t.mock.method(globalThis,"fetch",async(url,options)=>{
  if(new URL(url).hostname==="api.telegram.org"){
   messages.push(JSON.parse(options.body).text);
   return Response.json({ok:!rejectTelegram},{status:rejectTelegram?401:200});
  }
  return new Response(null,{status:503});
 });
 const env={ASSETS:{fetch:async()=>new Response(null,{status:503})},
  ABUSE_LIMIT:{limit:async()=>({success:true})},ATOMIC_ALERT_LIMIT:{limit:async()=>({success:true})},
  TELEGRAM_BOT_TOKEN:"12345678:private-test-token",TELEGRAM_CHAT_ID:"12345678"};
 const controller={cron:"0 16 * * *",scheduledTime:Date.parse("2026-12-04T16:00:00Z")};
 await guard.scheduled(controller,env,{});
 assert.match(messages[0],/الموقع العام \/ الرئيسية — ❌ فشل/);
 assert.match(messages[0],/سياسة المحتوى CSP — ❌ فشل/);
 assert.match(messages[0],/النتيجة: ❌ فشل/);
 assert.match(messages[0],/صدّ محاولة تجريبية \(داخلي\) — ✅ نجاح/);
 rejectTelegram=true;
 await assert.rejects(()=>guard.scheduled(controller,env,{}),/daily_report_delivery_failed/);
});

test('denial traces remain available but atomic log and alert work are bounded',async(t)=>{
 const logs=t.mock.method(console,'info',()=>{});
 const tasks=[],keys=[];let admissions=0;
 const env={ASSETS:{fetch:async()=>{throw Error('denied request reached assets');}},
 ABUSE_LIMIT:{limit:async()=>({success:true})},
 ATOMIC_ALERT_LIMIT:{limit:async({key})=>{keys.push(key);return {success:key==='atomic-log-budget' ? ++admissions===1 : true};}}};
 for(let i=0;i<12;i++){
  const r=await guard.fetch(new Request('https://portal.invalid/__security/canary'),env,{waitUntil:p=>tasks.push(p)});
  assert.equal(r.status,403);assert.ok(r.headers.get('X-Atomic-Trace'));
 }
 await Promise.all(tasks);
 assert.equal(logs.mock.calls.filter(c=>c.arguments[0]==='atomic_event').length,1);
 assert.equal(keys.filter(k=>k==='atomic-log-budget').length,12);
 assert.equal(logs.mock.calls.filter(c=>c.arguments[0]==='atomic_notification_status').length,1);
});


test("Telegram responses are size-bounded and malformed acknowledgements fail closed",async(t)=>{
 t.mock.method(console,"warn",()=>{});
 const env={TELEGRAM_BOT_TOKEN:"123:synthetic",TELEGRAM_CHAT_ID:"123",ATOMIC_ALERT_LIMIT:{limit:async()=>({success:true})}};
 const event={reason:"HONEYPOT_PATH_TRIGGERED",category:"/__security/canary",time:"2026-12-09T00:00:00Z",trace:"synthetic"};
 for(const response of [new Response(JSON.stringify({ok:true,padding:"x".repeat(65536)})),new Response('{"ok":true}',{headers:{"Content-Length":"invalid"}}),new Response(new Uint8Array([255,254]))]){
  assert.equal(await deliverAtomicAlert(env,event,async()=>response),"failed");
 }
});
