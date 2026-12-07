// Same-origin CSP collector. Only fixed enum values leave Pages; raw reports may
// contain private document URLs, queries, source samples or credentials.
const CSP_PATH='/__security/csp';
const CSP_COLLECTOR='https://barham-ps-github-io.m0had-b0rh0m.workers.dev/__security/csp';
const CSP_DIRECTIVES=new Set(['default-src','script-src','script-src-elem','script-src-attr',
 'style-src','style-src-elem','style-src-attr','img-src','connect-src','font-src','frame-src',
 'frame-ancestors','object-src','base-uri','form-action','worker-src','manifest-src',
 'trusted-types','require-trusted-types-for']);
async function sanitizedCsp(request){
 const type=(request.headers.get('Content-Type')||'').split(';')[0].trim().toLowerCase();
 if(!['application/csp-report','application/reports+json'].includes(type))return {status:415};
 if(request.headers.get('Sec-Fetch-Site')==='cross-site' ||
    (request.headers.get('Origin') && request.headers.get('Origin')!==new URL(request.url).origin))return {status:403};
 if(!request.body)return {status:400};
 const max=8192;if(Number(request.headers.get('Content-Length'))>max)return {status:413};
 try{
  const reader=request.body.getReader(), decoder=new TextDecoder('utf-8',{fatal:true});
  let raw='',size=0;
  for(;;){const {value,done}=await reader.read();if(done)break;size+=value.byteLength;
   if(size>max){await reader.cancel();return {status:413};}raw+=decoder.decode(value,{stream:true});}
  const parsed=JSON.parse(raw+decoder.decode());
  const reports=type==='application/csp-report'?
   [{type:'csp-violation',body:{effectiveDirective:parsed?.['csp-report']?.['effective-directive'],disposition:parsed?.['csp-report']?.disposition}}]:parsed;
  if(!Array.isArray(reports)||!reports.length||reports.length>10||
     reports.some(r=>r?.type!=='csp-violation'||!CSP_DIRECTIVES.has(r?.body?.effectiveDirective)))return {status:400};
  return {status:0,reports:reports.map(r=>({type:'csp-violation',body:{effectiveDirective:r.body.effectiveDirective,disposition:r.body.disposition==='report'?'report':'enforce'}}))};
 }catch{return {status:400};}
}
// Cloudflare Pages advanced-mode entry: generated deployment module, not a public asset.
// Pure decision function also drives the offline cyber range. Never forwards private paths.
export function inspectOmegaRequest(request, allowed) {
  let path;
  try {
    const u=new URL(request.url);
    if(u.pathname.length>4096 || u.search.length>8192) return {status:400,kind:'oversize'};
    path=u.pathname;
    for(let n=0;n<5&&path.includes('%');n++) path=decodeURIComponent(path);
    if(/[%\x00-\x1f\x7f?#\\]/.test(path)) return {status:400,kind:'ambiguous'};
    // Reject decoded traversal rather than normalizing to a different resource.
    if(path.split('/').some(p=>p==='.'||p==='..')) return {status:400,kind:'traversal'};
  } catch { return {status:400,kind:'malformed'}; }
  if(!['GET','HEAD'].includes(request.method)) return {status:405,kind:'method'};
  if(path==='/security-firewall-check') return {status:204,kind:'health'};
  const lower=path.toLowerCase();
  if(lower!=='/.well-known/security.txt' && (path.split('/').some(p=>p.startsWith('.')) || /(?:^|\/)(?:database|scripts|tests|supabase|worker|backups|compliance|isms|node_modules|dist)(?:\/|$)/i.test(path) || /(?:^|\/)(?:_worker\.js|_headers|_routes\.json|_config\.yml|wrangler\.jsonc|vercel\.json)(?:\/|$)|\.(?:sql|sh|py|cjs|mjs|ts|md|toml|ya?ml|bak|backup|old|dump)(?:\/|$)/i.test(path))) return {status:404,kind:'private'};
  // An exact release allowlist covers even new file types and unknown aliases.
  if(!allowed.has(path)) return {status:404,kind:'unknown'};
  return {status:0,kind:'public',path};
}
function denial(result) {
  const h=new Headers({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",'Referrer-Policy':'no-referrer','Strict-Transport-Security':'max-age=31536000; includeSubDomains; preload','Permissions-Policy':'camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), display-capture=(), accelerometer=(), gyroscope=(), magnetometer=(), publickey-credentials-get=(), publickey-credentials-create=()','Cross-Origin-Opener-Policy':'same-origin','Cross-Origin-Resource-Policy':'same-origin','X-Robots-Tag':'noindex, nofollow, noarchive','X-Family-Guard':result.kind==='health'?'active':result.kind==='report-received'?'omega-csp-received':'omega-denied'});
  if(result.status===405)h.set('Allow',result.kind==='report-method'?'POST':'GET, HEAD');
  if(result.status===429)h.set('Retry-After','60');
  if(result.status===503)h.set('Retry-After','60');
  return new Response(null,{status:result.status,headers:h});
}
export function createPagesGuard(config,{fetcher=fetch,now=Date.now}={}) {
  const allowed=new Set(config.paths);
  // Small per-isolate budget + the existing Worker native rate limit and global
  // durable-object budget. This is not a global Pages WAF or DDoS guarantee.
  let minute=-1, admissions=0, inflight=0;
  async function receive(request){
   if(request.method!=='POST')return denial({status:405,kind:'report-method'});
   if(new URL(request.url).search)return denial({status:400,kind:'report-query'});
   const window=Math.floor(now()/60000);
   if(window>minute){minute=window;admissions=0;}
   if(admissions>=20||inflight>=2)return denial({status:429,kind:'report-limit'});
   admissions++;inflight++;
   try{
    const parsed=await sanitizedCsp(request);
    if(parsed.status)return denial({status:parsed.status,kind:'report-invalid'});
    // Fixed destination, sanitized enum-only JSON; no visitor headers/URL/IP/token.
    const response=await fetcher(CSP_COLLECTOR,{method:'POST',redirect:'manual',
     signal:AbortSignal.timeout(5000),headers:{'Content-Type':'application/reports+json'},
     body:JSON.stringify(parsed.reports)});
    if(response.body)await response.body.cancel().catch(()=>{});
    if(response.status===204 && response.headers.get('X-Family-Guard')==='report-received')
     return denial({status:204,kind:'report-received'});
    return denial({status:response.status===429?429:503,kind:'unavailable'});
   }catch{return denial({status:503,kind:'unavailable'});}
   finally{inflight--;}
  }
  return {async fetch(request,env) {
    // Exact route only: never let arbitrary path or origin reach the collector.
    if(new URL(request.url).pathname===CSP_PATH)return receive(request);
    const result=inspectOmegaRequest(request,allowed);
    if(result.status)return denial(result);
    try {
      // Forward only the exact decoded canonical path; preserve benign query and method.
      const target=new URL(request.url);target.pathname=result.path;
      // Public static assets must never receive visitor credentials.
      const assetHeaders=new Headers(request.headers);
      for(const name of ['Cookie','Authorization','Proxy-Authorization'])assetHeaders.delete(name);
      const asset=await env.ASSETS.fetch(new Request(target,{method:request.method,headers:assetHeaders,redirect:"manual"}));
      // Static assets must never delegate requests to unapproved origins or paths.
      if(asset.status>=300&&asset.status<400&&asset.status!==304){
        const location=asset.headers.get('Location');
        if(!location)return denial({status:503,kind:'unavailable'});
        const dest=new URL(location,target);
        if(dest.origin!==target.origin||dest.username||dest.password||!allowed.has(dest.pathname)){
          if(asset.body)await asset.body.cancel().catch(()=>{});
          return denial({status:503,kind:'unavailable'});
        }
      }
      const response=new Response(asset.body,asset);
      // Pages Functions do not reliably inherit _headers; generated rules mirror them.
      for(const [pattern,headers] of config.headers) {
        if(pattern.endsWith('*') ? result.path.startsWith(pattern.slice(0,-1)) : result.path===pattern) {
          for(const [key,value] of Object.entries(headers)) {
            if(value===null)response.headers.delete(key);
            else response.headers.set(key,value);
          }
        }
      }
      // Protect both canonical and non-trailing-slash private route aliases.
      if(result.path==='/genealogy'||result.path.startsWith('/genealogy/')){response.headers.set('Cache-Control','no-store');response.headers.set('X-Robots-Tag','noindex, noarchive');}
      // Do not expose these static responses to unrelated origins via browser CORS.
      // This is not authentication; anonymous clients may still navigate public pages.
      if(/^\/(?:families|genealogy)(?:\/|$)/.test(result.path)){
        response.headers.delete('Access-Control-Allow-Origin');
        response.headers.delete('Access-Control-Allow-Credentials');
      }
      response.headers.set('X-Family-Guard','omega-pages');
      response.headers.delete('X-Powered-By');
      response.headers.delete('Set-Cookie');
      if(response.status>=300 || (response.headers.get('Content-Type')||'').includes('text/html'))response.headers.set('Cache-Control','no-store');
      if((response.headers.get('Content-Type')||'').includes('text/html')){
        response.headers.set('Reporting-Endpoints','portal-csp="'+new URL(CSP_PATH,request.url).href+'"');
        for(const name of ['Content-Security-Policy','Content-Security-Policy-Report-Only']){
          const policy=response.headers.get(name);
          if(policy&&!/(?:^|;)\s*report-to\s/i.test(policy))response.headers.set(name,policy+'; report-to portal-csp');
        }
      }
      return response;
    } catch { return denial({status:503,kind:'unavailable'}); }
  }};
}
