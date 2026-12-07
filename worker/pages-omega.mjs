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
  const h=new Headers({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",'Referrer-Policy':'no-referrer','Strict-Transport-Security':'max-age=31536000; includeSubDomains; preload','Permissions-Policy':'camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), display-capture=(), accelerometer=(), gyroscope=(), magnetometer=(), publickey-credentials-get=(), publickey-credentials-create=()','Cross-Origin-Opener-Policy':'same-origin','Cross-Origin-Resource-Policy':'same-origin','X-Robots-Tag':'noindex, nofollow, noarchive','X-Family-Guard':result.kind==='health'?'active':'omega-denied'});
  if(result.status===405)h.set('Allow','GET, HEAD');
  if(result.status===503)h.set('Retry-After','60');
  return new Response(null,{status:result.status,headers:h});
}
export function createPagesGuard(config) {
  const allowed=new Set(config.paths);
  return {async fetch(request,env) {
    const result=inspectOmegaRequest(request,allowed);
    if(result.status)return denial(result);
    try {
      // Forward only the exact decoded canonical path; preserve benign query and method.
      const target=new URL(request.url);target.pathname=result.path;
      const asset=await env.ASSETS.fetch(new Request(target,request));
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
      return response;
    } catch { return denial({status:503,kind:'unavailable'}); }
  }};
}
