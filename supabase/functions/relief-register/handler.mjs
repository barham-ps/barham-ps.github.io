// Server-only proof validation. Never log request bodies, tokens, identity data or provider response.
const ORIGINS=new Set(['https://barham-ps.github.io','https://barham-ps.pages.dev','https://barham-ps-github-io.m0had-b0rh0m.workers.dev']);
const MAX=16384, KEYS=['p_id','p_name','p_phone','p_area','p_size','p_password','p_consent','p_needs','captcha_token'];
const valid=(x)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===KEYS.length&&KEYS.every(k=>Object.hasOwn(x,k))&&
 typeof x.p_id==='string'&&/^[0-9]{9}$/.test(x.p_id)&&x.p_id!=='000000000'&&typeof x.p_name==='string'&&x.p_name.length>=7&&x.p_name.length<=120&&
 typeof x.p_phone==='string'&&/^05[69][0-9]{7}$/.test(x.p_phone)&&typeof x.p_area==='string'&&x.p_area.trim().length>=2&&x.p_area.length<=100&&
 Number.isInteger(x.p_size)&&x.p_size>=1&&x.p_size<=50&&typeof x.p_password==='string'&&Array.from(x.p_password).length>=15&&new TextEncoder().encode(x.p_password).length<=72&&x.p_password.trim()!==''&&
 x.p_consent===true&&Number.isInteger(x.p_needs)&&x.p_needs>=0&&x.p_needs<=127&&typeof x.captcha_token==='string'&&x.captcha_token.length>=1&&x.captcha_token.length<=2048;
const RECOVERY_KEYS=['recovery','p_id','p_token','p_password'];
const validRecovery=x=>x&&typeof x==='object'&&!Array.isArray(x)&&
 Object.keys(x).length===RECOVERY_KEYS.length&&RECOVERY_KEYS.every(k=>Object.hasOwn(x,k))&&
 x.recovery===true&&typeof x.p_id==='string'&&/^[0-9]{9}$/.test(x.p_id)&&x.p_id!=='000000000'&&
 typeof x.p_token==='string'&&/^[0-9a-f]{48}$/.test(x.p_token)&&typeof x.p_password==='string'&&
 Array.from(x.p_password).length>=15&&new TextEncoder().encode(x.p_password).length<=72&&x.p_password.trim()!=='';
async function readBounded(req){
 if(Number(req.headers.get('content-length'))>MAX||!req.body)throw Error('size');
 const reader=req.body.getReader(),decoder=new TextDecoder('utf-8',{fatal:true});let size=0,s='';
 for(;;){const {value,done}=await reader.read();if(done)break;size+=value.byteLength;if(size>MAX){await reader.cancel();throw Error('size');}s+=decoder.decode(value,{stream:true});}
 return JSON.parse(s+decoder.decode());
}
// Server-side k-anonymity screening. SHA-1 is only for look-up against the
// public breach corpus, not password storage. Never send a suffix, password or PII.
export async function passwordExposure(password,fetcher=fetch){
 const hex=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-1',new TextEncoder().encode(password))),v=>v.toString(16).padStart(2,'0')).join('').toUpperCase();
 const response=await fetcher('https://api.pwnedpasswords.com/range/'+hex.slice(0,5),{
  method:'GET',redirect:'error',signal:AbortSignal.timeout(5000),headers:{'Add-Padding':'true','User-Agent':'AlBarham-Security-Check'}});
 if(!response.ok||!response.body||Number(response.headers.get('Content-Length'))>262144)throw Error('screening unavailable');
 const reader=response.body.getReader(),decoder=new TextDecoder('utf-8',{fatal:true});let raw='',size=0;
 for(;;){const {value,done}=await reader.read();if(done)break;size+=value.byteLength;
  if(size>262144){await reader.cancel();throw Error('screening response size');}raw+=decoder.decode(value,{stream:true});}
 const lines=(raw+decoder.decode()).trim().split(/\r?\n/);
 if(!lines.length||lines.some(x=>!/^([A-F0-9]{35}):[0-9]{1,12}$/i.test(x)))throw Error('invalid screening response');
 return lines.some(line=>line.slice(0,35).toUpperCase()===hex.slice(5)&&Number(line.slice(36))>0);
}
export function createHandler({secret,serviceKey,baseURL,fetcher=fetch}){
 return async req=>{
  const origin=req.headers.get('Origin')||'',allowed=ORIGINS.has(origin);
  const headers={'Cache-Control':'no-store','Content-Type':'application/json','X-Content-Type-Options':'nosniff','Vary':'Origin'};
  if(allowed)Object.assign(headers,{'Access-Control-Allow-Origin':origin,'Access-Control-Allow-Methods':'POST, OPTIONS','Access-Control-Allow-Headers':'content-type, apikey, authorization, x-client-info','Access-Control-Max-Age':'300'});
  const reply=(status,body)=>new Response(JSON.stringify(body),{status,headers});
  if(!allowed)return reply(403,{ok:false});
  if(req.method==='OPTIONS')return new Response(null,{status:204,headers});
  if(req.method!=='POST')return reply(405,{ok:false});
  if(!secret||!serviceKey||!baseURL)return reply(503,{ok:false});
  if((req.headers.get('content-type')||'').split(';')[0].toLowerCase()!=='application/json')return reply(415,{ok:false});
  let data;
  try{data=await readBounded(req);}catch{return reply(400,{ok:false});}
  if(data?.recovery===true){
   if(!validRecovery(data))return reply(400,{ok:false});
   const {p_id,p_token,p_password}=data;
   try{
    const dbCall=async(name,fields)=>{
     const dest=new URL('/rest/v1/rpc/'+name,baseURL);
     if(dest.protocol!=='https:'||dest.hostname!=='vfxxghfmkmgdqrczeowx.supabase.co'||dest.port||dest.username||dest.password)throw Error('invalid backend');
     const r=await fetcher(dest.href,{method:'POST',redirect:'error',signal:AbortSignal.timeout(12000),
      headers:{'Content-Type':'application/json',apikey:serviceKey,Authorization:'Bearer '+serviceKey},body:JSON.stringify(fields)});
     if(!r.ok)throw Error('backend unavailable');
     return await r.json();
    };
    // High-entropy one-time recovery token must pass the private bounded check
    // before an external HIBP request. Never send identity or token to HIBP.
    if(await dbCall('family_identity_recovery_preflight',{p_id,p_token})!==true)return reply(403,{ok:false});
    if(await passwordExposure(p_password,fetcher))return reply(422,{ok:false,reason:'password_exposed'});
    // Atomic existing RPC still validates/consumes token and invalidates sessions.
    const out=await dbCall('family_identity_reset_password',{p_id,p_token,p_password});
    return reply(out?.ok===true?200:422,{ok:out?.ok===true});
   }catch{return reply(503,{ok:false});}
  }
  const probe=data&&typeof data==='object'&&!Array.isArray(data)&&Object.keys(data).length===2&&data.probe===true&&typeof data.captcha_token==='string'&&data.captcha_token.length>=1&&data.captcha_token.length<=2048;
  if(!probe&&!valid(data))return reply(400,{ok:false});
  const {captcha_token,...fields}=data;
  try{
   const verified=await fetcher('https://challenges.cloudflare.com/turnstile/v0/siteverify',{method:'POST',redirect:'error',signal:AbortSignal.timeout(7000),
    headers:{'Content-Type':'application/json'},body:JSON.stringify({secret,response:captcha_token})});
   if(!verified.ok)return reply(503,{ok:false});
   const proof=await verified.json();
   if(proof.success!==true||proof.hostname!==new URL(origin).hostname||proof.action!=='relief_register')return reply(403,{ok:false});
   // A diagnostic request proves the live secret/hostname/action without touching any beneficiary record.
   if(probe)return reply(200,{ok:true,probe:true});
   // Only after a real CAPTCHA; no unauthenticated amplification of HIBP.
   // Outages fail closed for new registration, never existing authentication.
   if(await passwordExposure(fields.p_password,fetcher))return reply(422,{ok:false,reason:'password_exposed'});
   const digest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(captcha_token))),v=>v.toString(16).padStart(2,'0')).join('');
   const dest=new URL('/rest/v1/rpc/family_identity_register_verified',baseURL);
   if(dest.protocol!=='https:'||dest.hostname!=='vfxxghfmkmgdqrczeowx.supabase.co'||dest.port||dest.username||dest.password)return reply(503,{ok:false});
   const r=await fetcher(dest.href,{method:'POST',redirect:'error',signal:AbortSignal.timeout(12000),
    headers:{'Content-Type':'application/json',apikey:serviceKey,Authorization:'Bearer '+serviceKey},body:JSON.stringify({...fields,p_captcha_digest:digest})});
   if(!r.ok)return reply(503,{ok:false});
   const out=await r.json();
   return reply(out?.ok===true?200:422,{ok:out?.ok===true});
  }catch{return reply(503,{ok:false});}
 };
}
