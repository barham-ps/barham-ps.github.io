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

export async function deliverAtomicAlert(env, event, fetcher=fetch) {
  // Fail closed for notifications if limit/secrets are unavailable; never weaken request denial.
  if(!env.TELEGRAM_BOT_TOKEN||!env.TELEGRAM_CHAT_ID||!env.ATOMIC_ALERT_LIMIT)return "unconfigured";
  try{
    if(!(await env.ATOMIC_ALERT_LIMIT.limit({key:"atomic-event-budget"})).success)return "throttled";
    // Send fixed event categories, UTC time and random trace only. No raw IP, UA, query,
    // credentials, user IDs or arbitrary attacker-controlled path fragments leave the edge.
    const text=["ATOMIC-EDGE ALERT",event.reason,event.category,
      "UTC: "+event.time,"Trace: "+event.trace].join("\n");
    const url="https://api.telegram.org/bot"+env.TELEGRAM_BOT_TOKEN+"/sendMessage";
    const response=await fetcher(url,{method:"POST",redirect:"error",signal:AbortSignal.timeout(5000),
      headers:{"Content-Type":"application/json"},body:JSON.stringify({chat_id:env.TELEGRAM_CHAT_ID,text,disable_web_page_preview:true})});
    if(!response.ok){console.warn("atomic_notification_failed");return "failed";}
    const result=await response.json();
    if(result?.ok!==true){console.warn("atomic_notification_failed");return "failed";}
    return "delivered";
  }catch{console.warn("atomic_notification_failed");return "failed";}
}

export function queueAtomicAlert(env,ctx,classification){
  const trace=crypto.randomUUID();
  console.info("atomic_event",classification.reason,classification.category,trace);
  if(ctx?.waitUntil)ctx.waitUntil(deliverAtomicAlert(env,{...classification,trace,time:new Date().toISOString()}));
  return trace;
}
