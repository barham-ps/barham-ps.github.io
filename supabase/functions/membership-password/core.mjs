// Password recovery gateway: no administrator/service-role credential.
// Keep native Auth session checks and password-change rules authoritative.
import {boundedJson,validRequestEnvelope} from '../_shared/bounded-http.mjs';
import {passwordExposure} from '../relief-register/handler.mjs';
const ORIGINS=new Set(['https://barham-ps.github.io','https://barham-ps.pages.dev','https://barham-ps-github-io.m0had-b0rh0m.workers.dev']);
const BASE='https://vfxxghfmkmgdqrczeowx.supabase.co';
const uuid=v=>typeof v==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v);
export function createPasswordGateway({publicKey,fetcher=fetch}){
 return async req=>{
  const origin=req.headers.get('origin')||'',allowed=ORIGINS.has(origin);
  const headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Content-Type':'application/json; charset=utf-8','Vary':'Origin'};
  if(allowed)Object.assign(headers,{'Access-Control-Allow-Origin':origin,'Access-Control-Allow-Methods':'POST, OPTIONS','Access-Control-Allow-Headers':'authorization, apikey, content-type, x-client-info','Access-Control-Max-Age':'300'});
  const reply=(status,code)=>new Response(status===204?null:JSON.stringify({ok:status===200,code}),{status,headers});
  if(!allowed)return reply(403,'origin');
  if(req.method==='OPTIONS')return reply(204);
  if(req.method!=='POST')return reply(405,'method');
  if(!publicKey)return reply(503,'unavailable');
  const token=req.headers.get('authorization')||'';
  if(token.length>8192||!/^Bearer [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token))return reply(401,'unauthorized');
  if(!validRequestEnvelope(req)||(req.headers.get('content-type')||'').split(';')[0].trim().toLowerCase()!=='application/json')return reply(400,'invalid');
  let data;
  try{data=await boundedJson(req,{max:4096,timeoutMs:5000,request:true});}catch{return reply(400,'invalid');}
  if(!data||typeof data!=='object'||Array.isArray(data)||Object.keys(data).sort().join(',')!=='expected_user_id,password'||!uuid(data.expected_user_id)||typeof data.password!=='string'||Array.from(data.password).length<15||new TextEncoder().encode(data.password).length>72||!data.password.trim())return reply(400,'weak_password');
  try{
   const authHeaders={apikey:publicKey,Authorization:token,'Content-Type':'application/json'};
   const current=await fetcher(BASE+'/auth/v1/user',{headers:authHeaders,redirect:'error',signal:AbortSignal.timeout(8000)});
   if(!current.ok){if(current.body)void current.body.cancel().catch(()=>{});return reply(current.status===401||current.status===403?401:503,'unauthorized');}
   const user=await boundedJson(current,{max:131072,timeoutMs:8000});
   if(user?.id!==data.expected_user_id||!user.email_confirmed_at||user.is_anonymous===true)return reply(403,'unauthorized');
   // Only the authenticated user's password; never use admin.updateUserById.
   if(await passwordExposure(data.password,fetcher))return reply(422,'password_exposed');
   const changed=await fetcher(BASE+'/auth/v1/user',{method:'PUT',headers:authHeaders,body:JSON.stringify({password:data.password}),redirect:'error',signal:AbortSignal.timeout(10000)});
   if(!changed.ok){if(changed.body)void changed.body.cancel().catch(()=>{});return reply(changed.status===401||changed.status===403?401:422,'change_rejected');}
   const result=await boundedJson(changed,{max:131072,timeoutMs:8000});
   if(result?.id!==user.id)return reply(503,'unavailable');
   return reply(200,'changed');
  }catch{return reply(503,'unavailable');}
 };
}
