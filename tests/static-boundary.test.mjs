import test from 'node:test';
import assert from 'node:assert/strict';
import guard from '../worker/guard.mjs';
import {createPagesGuard} from '../worker/pages-omega.mjs';
import {readCspBody} from '../worker/csp-body.mjs';
const pages=createPagesGuard({paths:['/','/membership','/membership/','/portal.js','/fonts/amiri-700-arabic.woff2'],headers:[]});
const implementations=[['Worker',guard],['Pages',pages]];
for(const [name,impl] of implementations){
 test(name+' only sends bounded read metadata to storage, not URL queries or identity',async()=>{
  const request=new Request('https://example.invalid/portal.js?token=synthetic',{headers:{
   'Authorization':'Bearer synthetic','Cookie':'test=synthetic','X-Forwarded-For':'192.0.2.1','CF-Connecting-IP':'192.0.2.1','X-Real-IP':'192.0.2.1','X-Original-URL':'/secret','X-Rewrite-URL':'/secret','X-HTTP-Method-Override':'DELETE','Origin':'https://other.invalid','Referer':'https://other.invalid/secret','User-Agent':'synthetic','If-None-Match':'"test"','Range':'bytes=0-12','Accept':'*/*','X-Extra':'synthetic'
  }});
  const result=await impl.fetch(request,{ASSETS:{fetch:async r=>{
   assert.equal(r.url,'https://example.invalid/portal.js');
   assert.equal(r.redirect,'manual');
   assert.deepEqual([...r.headers.keys()].sort(),['accept','if-none-match','range']);
   assert.equal(r.headers.get('Range'),'bytes=0-12');
   return new Response('fixture');
  }}});
  assert.equal(result.status,200);
  assert.equal(result.headers.get('Cache-Control'),'no-store');
 });
 test(name+' removes multi-range and oversized conditional header input',async()=>{
  const result=await impl.fetch(new Request('https://example.invalid/portal.js',{headers:{Range:'bytes=0-10,20-30','If-None-Match':'x'.repeat(1025)}}),{ASSETS:{fetch:async r=>{
   assert.equal(r.headers.get('Range'),null);assert.equal(r.headers.get('If-None-Match'),null);
   return new Response('fixture');
  }}});
  assert.equal(result.status,200);
 });
 test(name+' rejects storage redirects outside reviewed paths and storage-generated queries',async()=>{
  for(const loc of ['https://other.invalid/','/membership/?token=synthetic','/membership/#fragment','/%2fmembership/','/unknown','//other.invalid/']){
   const r=await impl.fetch(new Request('https://example.invalid/membership'),{ASSETS:{fetch:async()=>new Response(null,{status:302,headers:{Location:loc}})}});
   assert.equal(r.status,503,loc);assert.equal(r.headers.get('Location'),null);
  }
  const r=await impl.fetch(new Request('https://example.invalid/membership?view=1'),{ASSETS:{fetch:async req=>{
   assert.equal(new URL(req.url).search,'');
   return new Response(null,{status:301,headers:{Location:'/membership/'}});
  }}});
  assert.equal(r.status,301);assert.equal(r.headers.get('Location'),'/membership/?view=1');
 });
 test(name+' strips response session and forwarding directives',async()=>{
  const values={'Set-Cookie':'synthetic=1','Set-Cookie2':'synthetic=1','Server':'synthetic','X-Powered-By':'synthetic','X-AspNet-Version':'synthetic','Refresh':'0;url=https://other.invalid/','Alt-Svc':'h3="other.invalid:443"','X-Accel-Redirect':'/secret','X-Sendfile':'/secret','Clear-Site-Data':'"cookies"','Proxy-Authenticate':'Basic','WWW-Authenticate':'Basic','Location':'https://other.invalid/','Cache-Control':'public'};
  const r=await impl.fetch(new Request('https://example.invalid/portal.js'),{ASSETS:{fetch:async()=>new Response('fixture',{headers:values})}});
  assert.equal(r.status,200);
  for(const name of Object.keys(values).filter(n=>n!=='Cache-Control'))assert.equal(r.headers.get(name),null,name);
  assert.equal(r.headers.get('Cache-Control'),'no-store');
 });
}
test('CSP streaming cannot starve asynchronous deadline with empty chunks',async()=>{
 let chunks=0,canceled=false;
 const body=new ReadableStream({pull(c){chunks++;c.enqueue(new Uint8Array(0));},cancel(){canceled=true;}});
 const result=await readCspBody(new Request('https://example.invalid/',{method:'POST',body,duplex:'half'}),{max:32,timeoutMs:1000});
 assert.equal(result.status,400);assert.ok(chunks<=66);assert.equal(canceled,true);
});

for(const [name,impl] of implementations){
 test(name+' strips unreviewed reporting, link, persistence and cache headers on static responses',async()=>{
  const values={'Link':'<https://outside.invalid/>; rel=preconnect','Report-To':'{"group":"external","max_age":86400,"endpoints":[{"url":"https://outside.invalid/"}]}','Reporting-Endpoints':'default="https://outside.invalid/"','NEL':'{"report_to":"external","max_age":86400}','Content-Location':'https://outside.invalid/','Service-Worker-Allowed':'/','Accept-CH':'Sec-CH-UA-Model','Critical-CH':'Sec-CH-UA-Model','Origin-Trial':'synthetic','Attribution-Reporting-Register-Source':'{}','Attribution-Reporting-Register-Trigger':'{}','Expires':'Wed, 21 Oct 2030 07:28:00 GMT','Surrogate-Control':'max-age=86400','CDN-Cache-Control':'public, max-age=86400','Cloudflare-CDN-Cache-Control':'public, max-age=86400'};
  for(const [path,type,status] of [['/portal.js','application/javascript',200],['/','text/html',200],['/portal.js','application/javascript',304]]){
   const r=await impl.fetch(new Request('https://example.invalid'+path),{ASSETS:{fetch:async()=>new Response(status===304?null:'fixture',{status,headers:{...values,'Content-Type':type,'ETag':'"fixture"','Content-Security-Policy':"default-src 'none'; report-uri /__security/csp"}})}});
   assert.equal(r.status,status);
   for(const key of Object.keys(values)){
    if(key==='Reporting-Endpoints'&&type==='text/html')assert.equal(r.headers.get(key),'portal-csp="https://example.invalid/__security/csp"');
    else assert.equal(r.headers.get(key),null,key);
   }
   assert.equal(r.headers.get('ETag'),'"fixture"');
   assert.equal(r.headers.get('Content-Type'),type);
   assert.equal(r.headers.get('Cache-Control'),'no-store');
   assert.match(r.headers.get('Content-Security-Policy'),/default-src 'none'/);
  }
 });
}
test('CSP body rejects oversized header envelopes and conflicting message framing',async()=>{
 for(const headers of [{'X-Big':'x'.repeat(16385)},Object.fromEntries(Array.from({length:97},(_,n)=>['X-Test-'+n,'x'])),{'X-A':'x'.repeat(12000),'X-B':'x'.repeat(12000),'X-C':'x'.repeat(12000)},{'Content-Length':'2','Transfer-Encoding':'chunked'}]){
  const r=await readCspBody(new Request('https://example.invalid/',{method:'POST',headers,body:'{}'}));assert.equal(r.status,400);
 }
 assert.deepEqual(await readCspBody(new Request('https://example.invalid/',{method:'POST',headers:{'Content-Length':'2'},body:'{}'})),{status:0,value:{}});
});

for(const [name,impl] of implementations){
 test(name+' strips document and redirect CORS but retains public asset CORS',async()=>{
  for(const [path,type,status] of [['/','text/html; charset=utf-8',200],['/membership','text/plain',301],['/','',304],['/portal.js','application/javascript',200]]){
   const headers={'Content-Type':type,'Access-Control-Allow-Origin':'*','Access-Control-Allow-Credentials':'true','Access-Control-Expose-Headers':'ETag','Access-Control-Allow-Private-Network':'true'};
   if(status===301)headers.Location='/membership/';
   const r=await impl.fetch(new Request('https://example.invalid'+path),{ASSETS:{fetch:async()=>new Response(status===301||status===304?null:'fixture',{status,headers})}});
   assert.equal(r.status,status);
   for(const key of Object.keys(headers).filter(x=>x.startsWith('Access-Control-')))assert.equal(r.headers.get(key),path==='/portal.js'?headers[key]:null,key);
  }
 });
}

for(const [name,impl] of implementations){
 test(name+' caches only exact public WOFF2 fonts locally, never private or partial responses',async()=>{
  for(const [path,type,status,headers,expected] of [
   ['/fonts/amiri-700-arabic.woff2','font/woff2',200,{},'private, max-age=3600, must-revalidate'],
   ['/fonts/amiri-700-arabic.woff2','text/html',200,{},'no-store'],
   ['/fonts/amiri-700-arabic.woff2','font/woff2',200,{Authorization:'Bearer fixture'},'no-store'],
   ['/fonts/amiri-700-arabic.woff2','font/woff2',206,{Range:'bytes=0-9'},'no-store'],
   ['/portal.js','font/woff2',200,{},'no-store'],
   ['/','text/html',200,{},'no-store']]){
    const r=await impl.fetch(new Request('https://example.invalid'+path,{headers}),{ASSETS:{fetch:async()=>new Response('fixture',{status,headers:{'Content-Type':type}})}});
    assert.equal(r.status,status);assert.equal(r.headers.get('Cache-Control'),expected,path);
   }
 });
}

test('document aliases have route-specific enforced policies on both edge runtimes',async()=>{
 const groups=['/families/admin','/genealogy','/news','/verify','/martyrs','/families'];
 const paths=groups.flatMap(dir=>[dir,dir+'/',dir+'/index.html']).concat(
  '/families/admin/identity','/families/admin/identity.html','/404','/404.html',
  '/martyrs/Barham_Martyrs_Register','/martyrs/Barham_Martyrs_Register.html');
 const api='https://vfxxghfmkmgdqrczeowx.supabase.co';
 const widget='https://challenges.cloudflare.com';
 const pageGuard=createPagesGuard({paths,headers:[['/*',{'Content-Security-Policy':"default-src 'self'"}]]});
 for(const impl of [guard,pageGuard]){
  for(const path of paths){
   const isForm=['/families','/families/','/families/index.html'].includes(path);
   const needsApi=path.startsWith('/families')||['/martyrs','/martyrs/','/martyrs/index.html'].includes(path);
   const r=await impl.fetch(new Request('https://example.invalid'+path),{ASSETS:{fetch:async()=>new Response('fixture',{headers:{'Content-Type':'text/html'}})}});
   assert.equal(r.status,200,path);
   const csp=r.headers.get('Content-Security-Policy');
   const directives=Object.fromEntries(csp.split(';').map(p=>{const [k,...v]=p.trim().split(' ');return [k,v.join(' ')];}));
   for(const key of ['default-src','frame-ancestors','form-action','base-uri','object-src','worker-src','script-src-attr','style-src-attr'])assert.equal(directives[key],"'none'",path);
   assert.equal(directives['frame-src'],isForm?widget:"'none'");
   assert.equal(directives['connect-src'],isForm?api+' '+widget:needsApi?api:"'none'");
   assert.equal(directives['script-src'],isForm?"'self' "+widget:path.includes('Barham_Martyrs_Register')?"'none'":"'self'");
   assert.equal(directives['require-trusted-types-for'],isForm?undefined:"'script'");
   assert.equal(directives['trusted-types'],isForm?undefined:"'none'");
   assert.equal(directives['report-to'],'portal-csp');
   assert.equal(r.headers.get('Cache-Control'),'no-store');
   assert.doesNotMatch(csp,/hcaptcha|unsafe-|\*/);
  }
 }
});
