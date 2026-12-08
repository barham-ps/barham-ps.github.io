import test from 'node:test';
import assert from 'node:assert/strict';
import guard from '../worker/guard.mjs';
import {createPagesGuard} from '../worker/pages-omega.mjs';
import {validReadEnvelope,authorizeStatic} from '../worker/waf-policy.mjs';

const pages=createPagesGuard({paths:['/','/portal.js'],headers:[]});
for(const [name,impl] of [['Worker',guard],['Pages',pages]]){
 test(name+' rejects ambiguous framing and large header envelope before storage',async()=>{
  const env={ASSETS:{fetch:async()=>{throw Error('must not fetch');}}};
  for(const headers of [{'Content-Length':'1'},{'Content-Length':'0, 0'},{'Transfer-Encoding':'chunked'},{'X-Big':'x'.repeat(17000)},Object.fromEntries(Array.from({length:97},(_,n)=>['X-Test-'+n,'x']))]){
   const r=await impl.fetch(new Request('https://fixture.invalid/portal.js',{headers}),env);
   assert.equal(r.status,400);
  }
 });
 test(name+' blocks known scanner agents on public static routes',async()=>{
  const env={ASSETS:{fetch:async()=>{throw Error('must not fetch');}}};
  const r=await impl.fetch(new Request('https://fixture.invalid/portal.js',{headers:{'User-Agent':'nikto'}}),env);
  assert.equal(r.status,403);
 });
 test(name+' accepts ordinary public reads without leaking credentials',async()=>{
  const env={ASSETS:{fetch:async r=>{assert.equal(r.headers.get('Authorization'),null);return new Response('ok');}}};
  const r=await impl.fetch(new Request('https://fixture.invalid/portal.js',{headers:{'Authorization':'Bearer synthetic','Content-Length':'0'}}),env);
  assert.equal(r.status,200);
 });
}
test('native Worker public request budget rejects excess before asset access',async()=>{
 let assets=0,limits=0;
 const env={ASSETS:{fetch:async()=>{assets++;return new Response('ok');}},PUBLIC_READ_LIMIT:{limit:async({key})=>{assert.equal(key,'public:192.0.2.1');return {success:++limits===1};}}};
 const req=()=>new Request('https://fixture.invalid/portal.js',{headers:{'CF-Connecting-IP':'192.0.2.1'}});
 assert.equal((await guard.fetch(req(),env)).status,200);
 assert.equal((await guard.fetch(req(),env)).status,429);
 assert.equal(assets,1);
});
test('all decision states agree with deny-by-default policy',()=>{
 for(let n=0;n<32;n++){
  const [a,b,c,d,e]=Array.from({length:5},(_,i)=>Boolean(n&(1<<i)));
  assert.equal(authorizeStatic(a,b,c,d,e),a&&b&&c&&!d&&!e);
 }
 assert.equal(authorizeStatic('true',true,true,false,false),false);
 assert.equal(validReadEnvelope(new Request('https://fixture.invalid/',{method:'POST',body:'x'})),false);
});
