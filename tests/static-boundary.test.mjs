import test from 'node:test';
import assert from 'node:assert/strict';
import guard from '../worker/guard.mjs';
import {createPagesGuard} from '../worker/pages-omega.mjs';
import {readCspBody} from '../worker/csp-body.mjs';
const pages=createPagesGuard({paths:['/','/membership','/membership/','/portal.js'],headers:[]});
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
