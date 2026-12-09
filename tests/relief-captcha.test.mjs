import test from 'node:test';
import assert from 'node:assert/strict';
import {createHandler,passwordExposure} from '../supabase/functions/relief-register/handler.mjs';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
const origin='https://barham-ps.pages.dev';
const config={secret:'fixture-only',serviceKey:'fixture-only',baseURL:'https://vfxxghfmkmgdqrczeowx.supabase.co'};
const fixture={p_id:'000000001',p_name:'Synthetic Family Test Fixture',p_phone:'0590000000',p_area:'synthetic test region',p_size:1,p_password:'synthetic-password-fixture',p_consent:true,p_needs:0,captcha_token:'test-proof'};
const req=(body=fixture,over={})=>new Request('https://test.invalid/register',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json',...over},body:typeof body==='string'?body:JSON.stringify(body)});
const handler=(proof={success:true,hostname:'barham-ps.pages.dev',action:'relief_register'},dbResponse={ok:true})=>{
 const calls=[];
 const fetcher=async(url,opts)=>{calls.push([url,opts]);if(url.startsWith('https://api.pwnedpasswords.com/'))return new Response('00000000000000000000000000000000000:0\r\n');return Response.json(calls.length===1?proof:dbResponse);};
 return {calls,handle:createHandler({...config,fetcher})};
};
test('unconfigured proof service fails closed, zero external calls',async()=>{
 let calls=0;const h=createHandler({...config,secret:'',fetcher:async()=>{calls++;throw Error('must not run')}});
 assert.equal((await h(req())).status,503);assert.equal(calls,0);
});
test('rejects unapproved origin, malformed/unknown/oversized/weak inputs before provider calls',async()=>{
 const x=handler();
 for(const [r,status] of [[req(fixture,{Origin:'https://outside.invalid'}),403],[req({...fixture,p_password:'short12345'}),400],[req({...fixture,extra:1}),400],[req('x'.repeat(17000)),400],[req('{}'),400],[req(fixture,{'Content-Type':'text/plain'}),415]])assert.equal((await x.handle(r)).status,status);
 assert.equal(x.calls.length,0);
});
test('rejects failed verification, hostname mismatch, wrong action before touching DB',async()=>{
 for(const proof of [{success:false},{success:true,hostname:'other.invalid',action:'relief_register'},{success:true,hostname:'barham-ps.pages.dev',action:'other'}]){
  const x=handler(proof);assert.equal((await x.handle(req())).status,403);assert.equal(x.calls.length,1);
 }
});
test('verified proof relays only approved fields and hashed token to fixed database RPC',async()=>{
 const x=handler();const r=await x.handle(req());
 assert.equal(r.status,200);assert.deepEqual(await r.json(),{ok:true});assert.equal(r.headers.get('cache-control'),'no-store');
 const [u1,o1]=x.calls[0], [breachUrl,breachOpts]=x.calls[1], [u2,o2]=x.calls[2];
 assert.equal(breachUrl,'https://api.pwnedpasswords.com/range/'+createHash('sha1').update(fixture.p_password).digest('hex').slice(0,5).toUpperCase());
 assert.equal(breachOpts.headers['Add-Padding'],'true');assert.equal(breachOpts.body,undefined);
 assert.equal(u1,'https://challenges.cloudflare.com/turnstile/v0/siteverify');
 assert.deepEqual(Object.keys(JSON.parse(o1.body)).sort(),['response','secret']);
 assert.equal(u2,'https://vfxxghfmkmgdqrczeowx.supabase.co/rest/v1/rpc/family_identity_register_verified');
 const payload=JSON.parse(o2.body);assert.equal(payload.p_captcha_digest,createHash('sha256').update(fixture.captcha_token).digest('hex'));assert.equal('captcha_token' in payload,false);
 assert.equal(o1.redirect,'error');assert.equal(o2.redirect,'error');
});
test('provider/DB failures fail closed and never reflect secret or user data',async()=>{
 const x=handler({success:true,hostname:'barham-ps.pages.dev',action:'relief_register'},{ok:false,secret:'never reflect'});
 const r=await x.handle(req());assert.equal(r.status,422);assert.deepEqual(await r.json(),{ok:false});
 const h=createHandler({...config,fetcher:async()=>{throw Error('sensitive details')}});
 const e=await h(req());assert.equal(e.status,503);assert.deepEqual(await e.json(),{ok:false});
});
test('CAPTCHA enabled mode has no client fallback, local revocation uses POST keepalive, SRI verified',()=>{
 const js=readFileSync('families/registry-identity.js','utf8'),html=readFileSync('families/index.html','utf8');
 assert.match(js,/if\(!captchaRequired\)throw Error\('Secure registration unavailable'\)/);assert.doesNotMatch(js,/rpc\('family_identity_register_v2'/);
 assert.match(js,/functions\/v1\/relief-register/);
 assert.match(js,/family_identity_logout/);assert.match(js,/keepalive:true/);assert.match(js,/if\(r\?\.ok\)revokeSession\(r.token\)/);
 const sri=createHash('sha384').update(js).digest('base64');
 assert.ok(html.includes('integrity="sha384-'+sri+'"'));
 assert.match(js,/goodNewPassword=s=>goodPassword\(s\)&&Array.from\(s\).length>=15/);
 assert.match(html,/register-password[^>]+minlength="15"/);assert.match(html,/verify-password[^>]+minlength="10"/);
});

test('live diagnostic never accesses DB, accepts only two-key proof and enforces action/hostname',async()=>{
 const x=handler();const r=await x.handle(req({probe:true,captcha_token:'test-proof'}));
 assert.equal(r.status,200);assert.deepEqual(await r.json(),{ok:true,probe:true});assert.equal(x.calls.length,1);
 const y=handler();assert.equal((await y.handle(req({probe:true,captcha_token:'test-proof',p_id:'not-allowed'}))).status,400);assert.equal(y.calls.length,0);
 for(const proof of [{success:false},{success:true,hostname:'other.invalid',action:'relief_register'},{success:true,hostname:'barham-ps.pages.dev',action:'other'}]){
  const z=handler(proof);assert.equal((await z.handle(req({probe:true,captcha_token:'test-proof'}))).status,403);assert.equal(z.calls.length,1);
 }
});

test('server-side leaked password rejection happens after CAPTCHA and before database',async()=>{
 const calls=[],hash=createHash('sha1').update(fixture.p_password).digest('hex').toUpperCase();
 const h=createHandler({...config,fetcher:async(url,opts)=>{
  calls.push([url,opts]);
  if(calls.length===1)return Response.json({success:true,hostname:'barham-ps.pages.dev',action:'relief_register'});
  if(calls.length===2)return new Response(hash.slice(5)+':12\r\n');
  throw Error('database must not be called');
 }});
 const r=await h(req());assert.equal(r.status,422);assert.deepEqual(await r.json(),{ok:false,reason:'password_exposed'});
 assert.equal(calls.length,2);
 assert.ok(!JSON.stringify(calls[1]).includes(fixture.p_password));assert.ok(!JSON.stringify(calls[1]).includes(hash.slice(5)));
});
test('breach range response is bounded, validates format, ignores padded zero-count rows',async()=>{
 const hash=createHash('sha1').update(fixture.p_password).digest('hex').toUpperCase();
 assert.equal(await passwordExposure(fixture.p_password,async()=>new Response(hash.slice(5)+':0\n')),false);
 for(const response of [()=>new Response('invalid'),()=>new Response('x'.repeat(262145)),()=>new Response('',{status:503})]){
  await assert.rejects(passwordExposure(fixture.p_password,async()=>response()));
  let calls=0;const h=createHandler({...config,fetcher:async()=>{calls++;return calls===1?Response.json({success:true,hostname:'barham-ps.pages.dev',action:'relief_register'}):response();}});
  assert.equal((await h(req())).status,503);assert.equal(calls,2);
 }
});

// Recovery attack regression: no real accounts, tokens or passwords are used.
const recovery={recovery:true,p_id:fixture.p_id,p_token:'a'.repeat(48),p_password:fixture.p_password};
const recoveryHandler=({preflight=true,leak=false,fail=false,reset={ok:true}}={})=>{
 const calls=[],hash=createHash('sha1').update(recovery.p_password).digest('hex').toUpperCase();
 return {calls,handle:createHandler({...config,fetcher:async(url,opts)=>{
  calls.push([url,opts]);
  if(url.endsWith('/family_identity_recovery_preflight'))return Response.json(preflight);
  if(url.startsWith('https://api.pwnedpasswords.com/'))return fail?new Response('',{status:503}):new Response(hash.slice(5)+':'+(leak?'8':'0'));
  if(url.endsWith('/family_identity_reset_password'))return Response.json(reset);
  throw Error('unexpected call');
 }})};
};
test('recovery rejects extra fields, invalid token and weak passwords without backend calls',async()=>{
 const x=recoveryHandler();
 for(const body of [{...recovery,p_token:'bad'}, {...recovery,p_password:'short'}, {...recovery,p_id:'000000000'}, {...recovery,extra:1}]){
  assert.equal((await x.handle(req(body))).status,400);
 }
 assert.equal(x.calls.length,0);
});
test('recovery invalid token never reaches HIBP, reset or CAPTCHA',async()=>{
 for(const preflight of [false,{ok:true},null]){
  const x=recoveryHandler({preflight});
  const r=await x.handle(req(recovery));assert.equal(r.status,403);assert.deepEqual(await r.json(),{ok:false});
  assert.equal(x.calls.length,1);assert.equal(new URL(x.calls[0][0]).pathname,'/rest/v1/rpc/family_identity_recovery_preflight');
  assert.deepEqual(JSON.parse(x.calls[0][1].body),{p_id:recovery.p_id,p_token:recovery.p_token});
 }
});
test('recovery leak rejection and provider failure do not consume reset token',async()=>{
 for(const [opts,status,body] of [[{leak:true},422,{ok:false,reason:'password_exposed'}],[{fail:true},503,{ok:false}]]){
  const x=recoveryHandler(opts),r=await x.handle(req(recovery));
  assert.equal(r.status,status);assert.deepEqual(await r.json(),body);assert.equal(x.calls.length,2);
  const h=x.calls[1];assert.match(h[0],/^https:\/\/api\.pwnedpasswords\.com\/range\/[A-F0-9]{5}$/);
  assert.equal(h[1].body,undefined);assert.equal(h[1].headers['Add-Padding'],'true');
  assert.ok(!JSON.stringify(h).includes(recovery.p_token));assert.ok(!JSON.stringify(h).includes(recovery.p_password));
 }
});
test('recovery only resets through service role after token and exposure checks; atomic rejection preserved',async()=>{
 for(const out of [{ok:true},{ok:false}]){
  const x=recoveryHandler({reset:out}),r=await x.handle(req(recovery));
  assert.equal(r.status,out.ok?200:422);assert.deepEqual(await r.json(),out);assert.equal(x.calls.length,3);
  const [url,opts]=x.calls[2];assert.equal(new URL(url).pathname,'/rest/v1/rpc/family_identity_reset_password');assert.equal(opts.redirect,'error');
  assert.equal(opts.headers.Authorization,'Bearer '+config.serviceKey);
  assert.deepEqual(JSON.parse(opts.body),{p_id:recovery.p_id,p_token:recovery.p_token,p_password:recovery.p_password});
 }
});
test('recovery browser never invokes legacy RPC and database migrations mount least privilege gate',()=>{
 const js=readFileSync('families/registry-identity.js','utf8');
 assert.match(js,/function recoverFamily\(fields\)/);
 assert.match(js,/JSON\.stringify\(\{recovery:true,\.\.\.fields\}\)/);
 assert.doesNotMatch(js,/rpc\('family_identity_reset_password'/);
 const gate=readFileSync('database/v118_relief_recovery_gateway.sql','utf8'),acl=readFileSync('database/v118_relief_recovery_acl.sql','utf8');
 assert.match(gate,/ENABLE ROW LEVEL SECURITY/);
 assert.match(gate,/n>8/);assert.match(gate,/recovery-rate/);assert.match(gate,/extensions\.digest\(p_token,'sha256'\)/);
 assert.match(gate,/expires_at>clock_timestamp\(\)/);
 assert.match(acl,/REVOKE EXECUTE ON FUNCTION public\.family_identity_reset_password\(text,text,text\) FROM PUBLIC,anon,authenticated/);
});


test('registration rejects compressed or ambiguously framed input before external calls',async()=>{
 const x=handler();
 for(const headers of [{'Content-Encoding':'gzip'},{'Content-Length':'invalid'},{'Content-Length':'17000'},{'Content-Length':'10','Transfer-Encoding':'chunked'}]){
  assert.equal((await x.handle(req(fixture,headers))).status,400);
 }
 assert.equal(x.calls.length,0);
});
test('registration rejects oversized or invalid provider JSON without subsequent calls',async()=>{
 for(const bad of ['x'.repeat(65537),'{invalid']){
  let calls=0;
  const h=createHandler({...config,fetcher:async()=>{calls++;return new Response(bad);}});
  assert.equal((await h(req())).status,503);assert.equal(calls,1);
 }
});
test('breach screening rejects malformed response length and invalid UTF-8',async()=>{
 await assert.rejects(passwordExposure(fixture.p_password,async()=>new Response('fixture',{headers:{'Content-Length':'invalid'}})));
 await assert.rejects(passwordExposure(fixture.p_password,async()=>new Response(new Uint8Array([255,254]))));
});
