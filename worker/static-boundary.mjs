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
