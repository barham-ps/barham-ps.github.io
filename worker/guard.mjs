// Defense in depth for all edge requests; retain static asset handler and existing controls.
import {readCspBody} from "./csp-body.mjs";
import {validReadEnvelope,authorizeStatic} from "./waf-policy.mjs";
import {staticAssetRequest,staticRedirect,cleanStaticResponse,applyPublicFontCache,applyDocumentPolicy} from "./static-boundary.mjs";
import {isPublicPath} from "./public-paths.mjs";
import {classifyAtomic,queueAtomicAlert,deliverSoarAlert} from "./atomic-edge.mjs";
import {omegaSignal} from "./omega-signal.mjs";
export {OmegaSignal} from "./omega-signal.mjs";
import {recordSecurityEvent,deliverSecurityHeartbeat} from "./security-telemetry.mjs";
import {runScheduledDailyReport,DAILY_CRON} from "./daily-health.mjs";
const SECRET_PATH = /^\/(?:\.git(?:\/|$)|\.github(?:\/|$)|\.env(?:[./]|$)|database(?:\/|$)|scripts(?:\/|$)|tests(?:\/|$)|supabase(?:\/|$)|worker(?:\/|$)|backups(?:\/|$)|compliance(?:\/|$)|isms(?:\/|$)|dist(?:\/|$)|node_modules(?:\/|$)|vendor(?:\/|$)|wp-admin(?:\/|$)|wp-login\.php(?:\/|$))/i;
const DEVELOPMENT_FILE = /(?:^|\/)(?:_config\.yml|_headers|wrangler\.jsonc|vercel\.json|package(?:-lock)?\.json)(?:\/|$)|\.(?:sql|sh|py|cjs|mjs|ts|md|toml|ya?ml|bak|backup|old|dump)(?:\/|$)/i;
const PUBLIC_DISCLOSURE = "/.well-known/security.txt";

function blocked(status, label, atomicTrace) {
  const headers = new Headers({
    "Cache-Control":"no-store",
    "X-Content-Type-Options":"nosniff",
    "X-Frame-Options":"DENY",
    "Content-Security-Policy":"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "Referrer-Policy":"no-referrer",
    "Strict-Transport-Security":"max-age=31536000; includeSubDomains; preload",
    "Permissions-Policy":"camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), display-capture=(), accelerometer=(), gyroscope=(), magnetometer=(), publickey-credentials-get=(), publickey-credentials-create=()",
    "Cross-Origin-Opener-Policy":"same-origin",
    "Cross-Origin-Resource-Policy":"same-origin",
    "X-Robots-Tag":"noindex, nofollow, noarchive",
    "X-Family-Guard":label,
    "X-Atomic-Shield":atomicTrace?"ENGAGED":"ACTIVE"
  });
  if(atomicTrace)headers.set("X-Atomic-Trace",atomicTrace);
  if (status === 405) headers.set("Allow",label==="report-method"?"POST":"GET, HEAD");
  if (status === 429 || status === 503) headers.set("Retry-After","60");
  return new Response(null,{status,headers});
}

function pathOf(url) {
  let p = new URL(url).pathname;
  if (p.length > 4096) throw new Error("path budget");
  // Decode to a bounded fixed point. Never pass ambiguous nested encoding through.
  for (let i=0; i<5; i++) {
    if (!p.includes("%")) break;
    p = decodeURIComponent(p);
  }
  if (p.includes("%") || /[\x00-\x1f\x7f?#\\]/.test(p)) throw new Error("ambiguous path");
  // Do not normalize decoded dot segments or redundant separators into a
  // permitted route. The exact release allowlist is the final authority.
  return p;
}

function sensitive(path) {
  if (path === PUBLIC_DISCLOSURE) return false;
  return SECRET_PATH.test(path) || DEVELOPMENT_FILE.test(path) ||
    path.split("/").some(part => part.startsWith("."));
}


// The browser report is untrusted and can contain personal URLs or script samples.
// Accept only a small bounded body; emit a fixed event + allowlisted directive, never the body.
const REPORT_PATH = "/__security/csp";
const REPORT_DIRECTIVES = new Set(["default-src","script-src","script-src-elem","script-src-attr",
  "style-src","style-src-elem","style-src-attr","img-src","connect-src","font-src","frame-src",
  "frame-ancestors","object-src","base-uri","form-action","worker-src","manifest-src",
  "trusted-types","require-trusted-types-for"]);
async function receiveCspReport(request, env, ctx) {
  if (request.method !== "POST") return blocked(405,"report-method");
  const type=(request.headers.get("Content-Type")||"").split(";")[0].trim().toLowerCase();
  if (!["application/csp-report","application/reports+json"].includes(type)) return blocked(415,"report-type");
  const origin=request.headers.get("Origin");
  if (request.headers.get("Sec-Fetch-Site")==="cross-site" || (origin && origin!==new URL(request.url).origin)) return blocked(403,"report-origin");
  try {
    if (!env.ABUSE_LIMIT) return blocked(503,"report-unavailable");
    const source=request.headers.get("CF-Connecting-IP") || "missing-edge-source";
    if (!(await env.ABUSE_LIMIT.limit({key:"csp:"+source})).success) return blocked(429,"report-limited");
    // A globally consistent budget protects the optional reporting service, not users.
    let pqVerified=false;
    if(env.OMEGA_SIGNAL) {
      try { if(!(await omegaSignal(env,"csp_budget")).allowed)return blocked(429,"report-limited"); pqVerified=true; }
      catch { return blocked(503,"report-unavailable"); }
    }
    const body=await readCspBody(request);
    if(body.status){
      const response=blocked(body.status,body.status===413?"report-size":body.status===415?"report-type":"report-invalid");
      if(pqVerified)response.headers.set("X-Portal-Internal-PQC","ML-KEM-1024");
      return response;
    }
    const parsed=body.value;
    const reports=type==="application/csp-report"
      ? [{type:"csp-violation",body:{"effectiveDirective":parsed?.["csp-report"]?.["effective-directive"],disposition:parsed?.["csp-report"]?.disposition}}]
      : parsed;
    if (!Array.isArray(reports) || !reports.length || reports.length>10) return blocked(400,"report-invalid");
    // Validate the entire batch before emitting any fixed-size, privacy-safe event.
    if (reports.some(r=>r?.type!=="csp-violation" || !REPORT_DIRECTIVES.has(r?.body?.effectiveDirective))) return blocked(400,"report-invalid");
    recordSecurityEvent(env,ctx,"csp_violation");
    for (const {body} of reports) console.info("portal_csp_violation",body.effectiveDirective,body.disposition==="report"?"report-only":"enforced");
    return blocked(204,"report-received");
  } catch { return blocked(400,"report-invalid"); }
}

// The notifier can be replaced only by our scheduled in-process probe. External HTTP
// requests always use the original event notifier, regardless of headers or query params.
async function handleRequest(request,env,ctx,notify=queueAtomicAlert){
    let path;
    try {
      const url=new URL(request.url);
      if(url.search.length>8192)throw new Error("query budget");
      path=pathOf(request.url);
    } catch { recordSecurityEvent(env,ctx,"malformed_request"); return blocked(400,"rejected"); }
    if (path === REPORT_PATH) {
      if(new URL(request.url).pathname!==REPORT_PATH)return blocked(404,"path-blocked");
      if(new URL(request.url).search)return blocked(400,"report-invalid");
      return receiveCspReport(request,env,ctx);
    }
    if (!["GET","HEAD"].includes(request.method)) { recordSecurityEvent(env,ctx,"blocked_method"); return blocked(405,"method-blocked"); }
    if(!validReadEnvelope(request)){recordSecurityEvent(env,ctx,"malformed_request");return blocked(400,"rejected");}
    if (path === "/security-firewall-check") return new URL(request.url).pathname===path?blocked(204,"active"):blocked(404,"path-blocked");
    const atomic=classifyAtomic(path,request.headers.get("User-Agent"));
    if (sensitive(path)||atomic) {
      // Per-location rate limiter. A missing or failed limiter never opens a protected path.
      try {
        const source=request.headers.get("CF-Connecting-IP") || "missing-edge-source";
        if (env.ABUSE_LIMIT && !(await env.ABUSE_LIMIT.limit({key:source})).success) { recordSecurityEvent(env,ctx,"rate_limited"); return blocked(429,"limited"); }
      } catch {}
      if(atomic){
        recordSecurityEvent(env,ctx,atomic.reason==="HONEYPOT_PATH_TRIGGERED"?"canary":"scanner");
        const trace=notify(env,ctx,atomic);
        // Retain uniform 404 for sensitive decoys; explicit 403 for synthetic canary/new decoys.
        return blocked(sensitive(path)?404:403,sensitive(path)?"path-blocked":"atomic-blocked",trace);
      }
      recordSecurityEvent(env,ctx,"blocked_path");
      return blocked(404,"path-blocked");
    }
    // Fail before touching static storage for every path outside the reviewed release.
    if(!authorizeStatic(["GET","HEAD"].includes(request.method),validReadEnvelope(request),isPublicPath(path),sensitive(path),Boolean(atomic))){
      recordSecurityEvent(env,ctx,"blocked_path");
      return blocked(404,"path-blocked");
    }
    // This protects only the static admin entry; Supabase auth/RPC are separate origins.
    if(/^\/families\/admin(?:\/?|\/index\.html|\/identity(?:\.html)?)$/.test(path) && env.SENSITIVE_NAV_LIMIT){
      try{
        const source=request.headers.get("CF-Connecting-IP") || "missing-edge-source";
        if(!(await env.SENSITIVE_NAV_LIMIT.limit({key:"admin-entry:"+source})).success){
          recordSecurityEvent(env,ctx,"rate_limited");return blocked(429,"limited");
        }
      }catch{return blocked(503,"unavailable");}
    }
    // A high-ceiling native rate budget limits automated public scraping on this
    // Worker, independently of the lower sensitive-entry and event budgets.
    if(env.PUBLIC_READ_LIMIT){
      try{
        const source=request.headers.get("CF-Connecting-IP") || "missing-edge-source";
        if(!(await env.PUBLIC_READ_LIMIT.limit({key:"public:"+source})).success){
          recordSecurityEvent(env,ctx,"rate_limited");return blocked(429,"limited");
        }
      }catch{return blocked(503,"unavailable");}
    }
    try {
      const original=await env.ASSETS.fetch(staticAssetRequest(request,path));
      let location=null;
      if([301,302,303,307,308].includes(original.status)){
        location=staticRedirect(original,request,p=>isPublicPath(p)&&!sensitive(p));
        if(!location){
          if(original.body)void original.body.cancel().catch(()=>{});
          recordSecurityEvent(env,ctx,"asset_unavailable");
          return blocked(503,"unavailable");
        }
      }else if(original.status>=300&&original.status<400&&original.status!==304){
        if(original.body)void original.body.cancel().catch(()=>{});
        return blocked(503,"unavailable");
      }
      const response=cleanStaticResponse(new Response(original.body,original),path);
      if(location)response.headers.set("Location",location);
      else response.headers.delete("Location");
      response.headers.set("X-Atomic-Shield","ACTIVE");
      // Report only through the Worker: static Pages has no collector binding.
      applyDocumentPolicy(response,path);
      // Keep report-uri as a legacy fallback and preserve all CSP directives.
      if ((response.headers.get("Content-Type")||"").includes("text/html")) {
        response.headers.set("Cache-Control","no-store");
        response.headers.set("Reporting-Endpoints",'portal-csp="'+new URL(REPORT_PATH,request.url).href+'"');
        for (const name of ["Content-Security-Policy","Content-Security-Policy-Report-Only"]) {
          const policy=response.headers.get(name);
          if (policy && !/(?:^|;)\s*report-to\s/i.test(policy)) response.headers.set(name,policy+"; report-to portal-csp");
        }
      }
      if (/^\/(?:families|genealogy)(?:\/|$)/.test(path)) {
        response.headers.delete("Access-Control-Allow-Origin");
        response.headers.delete("Access-Control-Allow-Credentials");
      }
      if (path==="/families" || path.startsWith("/families/")) {
        response.headers.set("Cache-Control","no-store");
        response.headers.set("X-Robots-Tag","noindex, nofollow, noarchive");
      }
      if (path==="/genealogy" || path.startsWith("/genealogy/")) {
        response.headers.set("Cache-Control","no-store");
        response.headers.set("X-Robots-Tag","noindex, noarchive");
      }
      applyPublicFontCache(response,path,request);
      return response;
    }
    catch { recordSecurityEvent(env,ctx,"asset_unavailable"); return blocked(503,"unavailable"); }
}
export default {
  fetch(request,env,ctx){return handleRequest(request,env,ctx);},
  async scheduled(controller,env,ctx){
    if(controller.cron==="*/15 * * * *"){
      const result=await deliverSecurityHeartbeat(env);
      if(result!=="delivered"){
        await deliverSoarAlert(env);
        throw Error("siem_heartbeat_not_delivered");
      }
      return;
    }
    if(controller.cron!==DAILY_CRON)return;
    // No public endpoint, no attacker-supplied probe URL, no synthetic incident warning.
    const probe=(request)=>handleRequest(request,env,undefined,()=>crypto.randomUUID());
    try { await runScheduledDailyReport(env,probe,controller.scheduledTime); }
    finally { await deliverSecurityHeartbeat(env); }
  }
};

