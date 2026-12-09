// ATOMIC edge event classification and bounded, privacy-preserving Telegram notifications.
// User-Agent is only a heuristic; existing authorization remains authoritative.
const DECOYS = ["/.env","/wp-admin","/wp-login.php","/admin.php","/config.json",
  "/.git/config","/phpmyadmin","/api/debug","/__security/canary"];
const SCANNER = /(?:^|[^a-z0-9])(?:sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|wpscan|acunetix)(?:$|[^a-z0-9])/i;
export function classifyAtomic(path, ua) {
  const normalized=path.toLowerCase();
  const decoy=DECOYS.find(p=>normalized===p||normalized.startsWith(p+"/")||(p==="/.env"&&normalized.startsWith(p+".")));
  if(decoy) return {reason:"HONEYPOT_PATH_TRIGGERED",category:decoy};
  if(SCANNER.test(String(ua||"").slice(0,512)))return {reason:"SCANNER_UA_DETECTED",category:"scanner"};
  return null;
}

// Log only a fixed outcome/code, numeric HTTP status and generated trace. Never log
// Telegram descriptions, response bodies, fetch URLs, secrets or exception text.
function alertOutcome(event, status, code, httpStatus=0){
  const log=status==="failed"?console.warn:console.info;
  log(event.channel==="daily"?"daily_notification_status":event.channel==="soar"?"soar_notification_status":"atomic_notification_status",status,code,httpStatus,event.trace);
  return status;
}

function telegramErrorCode(status, result){
  // Allowlist known Telegram descriptions without ever emitting the actual response.
  const desc=typeof result?.description==="string"?result.description.toLowerCase():"";
  if(status===401||status===404)return "token_rejected";
  if(desc.includes("chat not found"))return "chat_not_found";
  if(desc.includes("can't initiate conversation")||desc.includes("cannot initiate conversation"))return "start_required";
  if(desc.includes("bot was blocked"))return "bot_blocked";
  if(status===403)return "recipient_forbidden";
  if(status===429)return "telegram_rate_limited";
  if(status===400)return "telegram_bad_request";
  if(status>=500)return "telegram_unavailable";
  return "telegram_rejected";
}

// A provider response is untrusted too; cap bytes, chunks and processing time.
async function boundedTelegramJson(response){
 const max=65536,length=response.headers.get("content-length");
 if(!response.body||(length!==null&&(!/^\d+$/.test(length)||Number(length)>max)))return null;
 const reader=response.body.getReader(),decoder=new TextDecoder("utf-8",{fatal:true});
 let bytes=0,chunks=0,raw="",timer,complete=false;
 const expires=Date.now()+3000;
 const deadline=new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error("response deadline")),3000);});
 try{
  for(;;){
   const {value,done}=await Promise.race([reader.read(),deadline]);
   if(Date.now()>=expires)return null;
   if(done){complete=true;break;}
   if(++chunks>4096||!(value instanceof Uint8Array)||(bytes+=value.byteLength)>max)return null;
   raw+=decoder.decode(value,{stream:true});
  }
  return JSON.parse(raw+decoder.decode());
 }catch{return null;}
 finally{clearTimeout(timer);if(!complete)void reader.cancel().catch(()=>{});}
}
async function deliverTelegram(env,event,text,rateKey,fetcher) {
  // Fail closed for notifications if limit/secrets are unavailable; never weaken request denial.
  const token=String(env.TELEGRAM_BOT_TOKEN||"").trim();
  const chatId=String(env.TELEGRAM_CHAT_ID||"").trim();
  if(!token||!chatId||!env.ATOMIC_ALERT_LIMIT)return alertOutcome(event,"unconfigured","missing_binding");
  // Private chat IDs and group IDs are numeric. Never use a phone number, @username,
  // BotFather message or full URL as a credential/recipient.
  if(!/^\d+:[A-Za-z0-9_-]+$/.test(token))return alertOutcome(event,"failed","token_format");
  if(!/^-?\d+$/.test(chatId))return alertOutcome(event,"failed","chat_id_format");
  try{
    if(!(await env.ATOMIC_ALERT_LIMIT.limit({key:rateKey})).success)return alertOutcome(event,"throttled","local_rate_limit");
  }catch{return alertOutcome(event,"failed","rate_limit_error");}
  const controller=new AbortController();
  const timeout=setTimeout(()=>controller.abort(),5000);
  try{
    const url="https://api.telegram.org/bot"+token+"/sendMessage";
    // Manual mode works on this Worker compatibility date and never follows redirects.
    const response=await fetcher(url,{method:"POST",redirect:"manual",signal:controller.signal,
      headers:{"Content-Type":"application/json"},body:JSON.stringify({chat_id:chatId,text,disable_web_page_preview:true})});
    if(response.status>=300&&response.status<400)return alertOutcome(event,"failed","telegram_redirect_rejected",response.status);
    const result=await boundedTelegramJson(response);
    if(!response.ok||result?.ok===false)return alertOutcome(event,"failed",telegramErrorCode(response.status,result),response.status);
    if(result?.ok!==true)return alertOutcome(event,"failed","invalid_response",response.status);
    return alertOutcome(event,"delivered","telegram_accepted",response.status);
  }catch{return alertOutcome(event,"failed",controller.signal.aborted?"transport_timeout":"transport_error");}
  finally{clearTimeout(timeout);}
}

// Keep the previously deployed immediate incident message and its separate rate budget.
export function deliverAtomicAlert(env,event,fetcher=fetch){
  const text=["ATOMIC-EDGE ALERT",event.reason,event.category,
    "UTC: "+event.time,"Trace: "+event.trace].join("\n");
  return deliverTelegram(env,{trace:event.trace},text,"atomic-event-budget",fetcher);
}

// Used exclusively by the scheduled health task. Never consumes the incident budget.
export function deliverDailyReport(env,text,trace,fetcher=fetch){
  return deliverTelegram(env,{trace,channel:"daily"},text,"daily-report-budget",fetcher);
}

// Scheduled, fixed-message escalation; independent notification budget; no user actions.
export function deliverSoarAlert(env,fetcher=fetch){
  const trace=crypto.randomUUID();
  const text=["SOAR SECURITY ALERT","Security collector heartbeat not delivered",
    "Automatic action: escalation only; review collector availability.", "Trace: "+trace].join("\n");
  return deliverTelegram(env,{trace,channel:"soar"},text,"soar-heartbeat-budget",fetcher);
}

export function queueAtomicAlert(env,ctx,classification){
  const trace=crypto.randomUUID();
  // Denial and response trace do not depend on the optional notification service.
  // Bound log/diagnostic amplification before logging or invoking Telegram.
  if(ctx?.waitUntil && env.ATOMIC_ALERT_LIMIT){
    ctx.waitUntil((async()=>{
      try{
        if(!(await env.ATOMIC_ALERT_LIMIT.limit({key:"atomic-log-budget"})).success)return;
        console.info("atomic_event",classification.reason,classification.category,trace);
        await deliverAtomicAlert(env,{...classification,trace,time:new Date().toISOString()});
      }catch{ /* Optional notification failure cannot grant access. */ }
    })());
  }
  return trace;
}
