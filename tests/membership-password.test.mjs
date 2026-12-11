import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {createPasswordGateway} from '../supabase/functions/membership-password/core.mjs';
const uid='00000000-0000-4000-8000-000000000001',password='synthetic-password-not-real',key='synthetic-public-key',jwt='synthetic.test.signature';
const hash=createHash('sha1').update(password).digest('hex').toUpperCase();
const req=(data={expected_user_id:uid,password},headers={})=>new Request('https://fixture.invalid',{method:'POST',headers:{origin:'https://barham-ps.pages.dev',authorization:'Bearer '+jwt,'Content-Type':'application/json',...headers},body:JSON.stringify(data)});
function mock({exposed=false,unavailable=false,wrongUser=false,writeReject=false}={}){
 const calls=[];
 const fn=async(url,options)=>{
  calls.push({url,options});
  if(url.endsWith('/auth/v1/user')&&!options.method)return Response.json({id:wrongUser?'other':uid,email_confirmed_at:'2026-12-01T00:00:00Z'});
  if(url.includes('api.pwnedpasswords.com')){assert.equal(url,'https://api.pwnedpasswords.com/range/'+hash.slice(0,5));assert.equal(options.headers['Add-Padding'],'true');assert.equal(options.headers.Authorization,undefined);if(unavailable)return new Response('bad',{status:503});return new Response(hash.slice(5)+':'+(exposed?'8':'0'));}
  assert.equal(url,'https://vfxxghfmkmgdqrczeowx.supabase.co/auth/v1/user');assert.equal(options.method,'PUT');assert.equal(options.headers.Authorization,'Bearer '+jwt);assert.equal(options.headers.apikey,key);assert.deepEqual(JSON.parse(options.body),{password});return writeReject?new Response(null,{status:422}):Response.json({id:uid});
 };
 return {calls,handler:createPasswordGateway({publicKey:key,fetcher:fn})};
}
test('membership password mutation is screened server-side and forwards only the owner token',async()=>{
 const {calls,handler}=mock();
 const response=await handler(req());assert.equal(response.status,200);assert.equal(calls.length,3);assert.deepEqual(await response.json(),{ok:true,code:'changed'});
});
test('leaked passwords or unavailable corpus never reach the mutation endpoint',async()=>{
 for(const [options,status] of [[{exposed:true},422],[{unavailable:true},503]]){const {handler,calls}=mock(options);assert.equal((await handler(req())).status,status);assert.equal(calls.length,2);}
});
test('unauthorized, wrong-origin, arbitrary fields and weak passwords fail closed',async()=>{
 const {handler,calls}=mock();for(const [request,status] of [[req(undefined,{origin:'https://other.invalid'}),403],[req(undefined,{authorization:'bad'}),401],[req({expected_user_id:uid,password,role:'admin'}),400],[req({expected_user_id:uid,password:'x'.repeat(73)}),400],[req({expected_user_id:uid,password:'short'}),400]])assert.equal((await handler(request)).status,status);
 assert.equal(calls.length,0);
 const wrong=mock({wrongUser:true});assert.equal((await wrong.handler(req())).status,403);assert.equal(wrong.calls.length,1);
 const denied=mock({writeReject:true});assert.equal((await denied.handler(req())).status,422);
});
