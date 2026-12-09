// Fixed-schema security telemetry. Never includes request URLs, IP addresses,
// user agents, tokens, identity data or report samples. Optional private SIEM.
import {omegaSignal} from "./omega-signal.mjs";
import {createSiemBreaker} from "./siem-breaker.mjs";
const siemBreaker=createSiemBreaker();
const EVENTS = new Set(['malformed_request','blocked_method','blocked_path','canary','scanner','rate_limited','csp_violation','asset_unavailable']);
const SEVERITY = Object.freeze({malformed_request:'low',blocked_method:'low',blocked_path:'medium',canary:'high',scanner:'medium',rate_limited:'medium',csp_violation:'medium',asset_unavailable:'high'});
function endpoint(env) {
  try {
    const url = new URL(env.SECURITY_SIEM_URL || '');
    // Only an operator-configured HTTPS collector; never a request-supplied URL.
    if (url.protocol !== 'https:' || url.username || url.password || url.hash || url.search || url.port) return null;
    if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(url.hostname) || url.hostname.endsWith('.local')) return null;
    if (typeof env.SECURITY_SIEM_TOKEN !== 'string' || !/^[!-~]{32,512}$/.test(env.SECURITY_SIEM_TOKEN)) return null;
    return url.href;
  } catch { return null; }
}
export async function deliverSecurityEvent(env, event, fetcher=fetch) {
  const url=endpoint(env);
  if (!url || !env.SECURITY_EVENT_LIMIT) return 'unconfigured';
  // Global per-location event budget, independent from denial/Telegram budgets.
  try { if (!(await env.SECURITY_EVENT_LIMIT.limit({key:event.kind==='health_probe'?'siem-heartbeat-egress':'siem-egress'})).success) return 'throttled'; }
  catch { return 'limiter-failed'; }
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),3000);
  try {
    const response=await fetcher(url,{method:'POST',redirect:'manual',signal:controller.signal,
      headers:{'Content-Type':'application/json','Authorization':'Bearer '+env.SECURITY_SIEM_TOKEN},
      body:JSON.stringify(event)});
    // The collector acknowledges durable ingestion with exactly HTTP 204.
    // Other success codes are not evidence of a recorded event.
    if(response.body) void response.body.cancel().catch(()=>{});
    return response.status===204?'delivered':'rejected';
  } catch { return 'unavailable'; } finally { clearTimeout(timer); }
}
export function recordSecurityEvent(env,ctx,kind) {
  // Scheduled internal probes deliberately have no context and emit no incidents.
  if (!ctx?.waitUntil || !EVENTS.has(kind)) return;
  const event={schema:1,source:'barham-edge',kind,severity:SEVERITY[kind],id:crypto.randomUUID(),time:new Date().toISOString()};
  const work=(async()=>{
    // Limit log amplification as well as remote emissions. No customer request is blocked by a telemetry outage.
    try {
      if (!env.SECURITY_EVENT_LIMIT || !(await env.SECURITY_EVENT_LIMIT.limit({key:'local-event'})).success) return;
      console.info('portal_security_event',JSON.stringify(event));
      // A fixed, privacy-preserving signal; never use aggregate risk to ban users.
      try { const signal=await omegaSignal(env,kind); if(signal){console.info('omega_risk_level',signal.risk);if(signal.anomaly)console.info('omega_anomaly_detected','elevated-aggregate');} } catch {}
      const result=await siemBreaker.run(()=>deliverSecurityEvent(env,event));
      if(result!=='unconfigured') console.info('portal_security_delivery',result,event.id);
    } catch { /* fail independently of application access */ }
  })();
  ctx.waitUntil(work);
}

// Scheduled proof of connectivity, not a threat event. Not callable via an HTTP route.
export async function deliverSecurityHeartbeat(env,fetcher=fetch){
 const e={schema:1,source:'barham-edge',kind:'health_probe',severity:'low',id:crypto.randomUUID(),time:new Date().toISOString()};
 const result=await deliverSecurityEvent(env,e,fetcher);
 if(result!=='unconfigured')console.info('portal_security_heartbeat',result,e.id);
 return result;
}

