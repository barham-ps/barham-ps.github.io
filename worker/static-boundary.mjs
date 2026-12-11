// Shared static storage boundary: allow metadata required for HTTP reads only.
// Never pass visitor identity, forwarding, origin, referrer, or override headers.
const READ_HEADERS=['Accept','Accept-Encoding','If-None-Match','If-Modified-Since','If-Match','If-Unmodified-Since','If-Range','Range'];
export function staticAssetRequest(request,path){
 const target=new URL(request.url);
 target.pathname=path;
 target.search='';
 target.hash='';
 const headers=new Headers();
 for(const name of READ_HEADERS){
  const value=request.headers.get(name);
  if(value===null||value.length>1024||/[\x00-\x1f\x7f]/.test(value))continue;
  // Static reads need at most one byte range. Reject multi-range amplification.
  if(name==='Range'&&!/^bytes=(?:[0-9]{1,15}-[0-9]{0,15}|-[0-9]{1,15})$/i.test(value))continue;
  headers.set(name,value);
 }
 return new Request(target,{method:request.method,headers,redirect:'manual'});
}
// Same-origin redirects may only name a reviewed path. Reattach the visitor's
// query for browser navigation without allowing storage to see or replace it.
export function staticRedirect(response,request,isAllowed){
 const location=response.headers.get('Location');
 if(!location)return null;
 try{
  const target=new URL(request.url),dest=new URL(location,target);
  if(dest.origin!==target.origin||dest.username||dest.password||dest.search||dest.hash||!isAllowed(dest.pathname))return null;
  dest.search=target.search;
  return dest.pathname+dest.search;
 }catch{return null;}
}
export function cleanStaticResponse(response,path=''){
 // Remove dynamic/session or intermediary directives from static storage.
 for(const key of ['Set-Cookie','Set-Cookie2','Server','X-Powered-By','X-AspNet-Version','Refresh','Alt-Svc','X-Accel-Redirect','X-Sendfile','Clear-Site-Data','Proxy-Authenticate','WWW-Authenticate',
  // These headers can initiate browser requests, install persistent reporting,
  // rewrite service-worker scope, or override the reviewed cache policy.
  'Link','Report-To','Reporting-Endpoints','NEL','Content-Location','Service-Worker-Allowed',
  'Accept-CH','Critical-CH','Origin-Trial','Attribution-Reporting-Register-Source',
  'Attribution-Reporting-Register-Trigger','Expires','Surrogate-Control','CDN-Cache-Control','Cloudflare-CDN-Cache-Control'])response.headers.delete(key);
 // Public documents and navigation redirects do not need cross-origin reads.
 // Leave reviewed public resource CORS unchanged; private paths are additionally
 // stripped by each caller even when their content-type is not HTML.
 const documentPath=path.endsWith('/')||path.endsWith('.html')||Boolean(path&&!path.split('/').pop().includes('.'));
 if(documentPath||(response.headers.get('Content-Type')||'').split(';')[0].trim().toLowerCase()==='text/html' ||
    [301,302,303,307,308].includes(response.status)) {
  for(const key of ['Access-Control-Allow-Origin','Access-Control-Allow-Credentials','Access-Control-Allow-Headers',
   'Access-Control-Allow-Methods','Access-Control-Expose-Headers','Access-Control-Max-Age','Access-Control-Allow-Private-Network'])response.headers.delete(key);
 }
 response.headers.set('Cache-Control','no-store');
 return response;
}

// Only reviewed, public bundled fonts may be cached locally by the browser.
// Never cache HTML, scripts, account data, errors, redirects or partial responses.
const REUSABLE_FONTS=new Set(["/fonts/amiri-400-arabic.woff2","/fonts/amiri-400-latin.woff2","/fonts/amiri-700-arabic.woff2","/fonts/amiri-700-latin.woff2","/fonts/plex-arabic-400-arabic.woff2","/fonts/plex-arabic-400-latin.woff2","/fonts/plex-arabic-600-arabic.woff2","/fonts/plex-arabic-600-latin.woff2","/fonts/plex-arabic-700-arabic.woff2","/fonts/plex-arabic-700-latin.woff2"]);
export function applyPublicFontCache(response,path,request){
 if(response.status!==200||!REUSABLE_FONTS.has(path)||request.headers.has('Authorization')||request.headers.has('Range'))return;
 const type=(response.headers.get('Content-Type')||'').split(';')[0].trim().toLowerCase();
 if(type!=='font/woff2')return;
 response.headers.set('Cache-Control','private, max-age=3600, must-revalidate');
}

// Only the home page needs the full portal policy. These other documents
// have fixed script dependencies and use DOM APIs without HTML string sinks.
// Match document aliases exactly. A directory prefix would also match its assets.
const DOCUMENT_PROFILES = new Map();
for (const route of ['/news', '/verify', '/genealogy', '/martyrs', '/families', '/families/admin']) {
  for (const suffix of ['', '/', '/index.html']) DOCUMENT_PROFILES.set(route + suffix, route);
}
for (const route of ['/404', '/martyrs/Barham_Martyrs_Register', '/families/admin/identity']) {
  const profile = route === '/families/admin/identity' ? '/families/admin' : route;
  DOCUMENT_PROFILES.set(route, profile);
  DOCUMENT_PROFILES.set(route + '.html', profile);
}

export function applyDocumentPolicy(response, path) {
  const profile = DOCUMENT_PROFILES.get(path);
  if (!profile) return;
  const api = 'https://vfxxghfmkmgdqrczeowx.supabase.co';
  const widget = 'https://challenges.cloudflare.com';
  const registration = profile === '/families';
  const admin = profile === '/families/admin';
  const memorial = profile === '/martyrs';
  const retired = profile === '/martyrs/Barham_Martyrs_Register';
  const policy = [
    "default-src 'none'", "base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'",
    "object-src 'none'", "worker-src 'none'", "script-src-attr 'none'", "style-src-attr 'none'",
    "style-src 'self'", "font-src 'self'",
    retired ? "script-src 'none'" : "script-src 'self'" + (registration ? ' ' + widget : ''),
    "img-src 'self'" + (admin ? ' data:' : memorial ? ' ' + api : ''),
    registration ? 'frame-src ' + widget : "frame-src 'none'",
    registration ? 'connect-src ' + api + ' ' + widget :
      (admin || memorial) ? 'connect-src ' + api : "connect-src 'none'",
    'upgrade-insecure-requests', 'report-uri /__security/csp'
  ];
  // Turnstile manages its own scripts. Keep Trusted Types report-only there.
  if (!registration) policy.push("trusted-types 'none'", "require-trusted-types-for 'script'");
  response.headers.set('Content-Security-Policy', policy.join('; '));
}
