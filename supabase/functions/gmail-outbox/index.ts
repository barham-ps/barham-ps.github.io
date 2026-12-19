import { boundedJson, validRequestEnvelope } from '../_shared/bounded-http.mjs';
import { renderEvent, renderDeliveryTest, renderAuthEmail } from '../_shared/mail-catalog.mjs';

// Separate from relief-gmail and Make. No browser-callable sending or arbitrary recipients.
const SENDER='inc.barham@gmail.com';
const ADMIN='inc.barham@gmail.com';
const SCOPE='https://www.googleapis.com/auth/gmail.send';
const env=(n:string)=>Deno.env.get(n)||'';
const te=new TextEncoder();
const uuid=(v:unknown):v is string=>typeof v==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v);
const email=(v:unknown):v is string=>typeof v==='string'&&v.length<=254&&/^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$/.test(v);
const reply=(status:number,data:unknown)=>new Response(JSON.stringify(data),{status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});
const b64=(s:string)=>{const b=te.encode(s);let out='';for(let i=0;i<b.length;i+=8192)out+=String.fromCharCode(...b.subarray(i,i+8192));return btoa(out);};
const fold=(s:string)=>s.match(/.{1,76}/g)?.join('\r\n')||'';
function subjectHeader(s:string){let part='',words:string[]=[];for(const c of s){if(te.encode(part+c).length>42){words.push('=?UTF-8?B?'+b64(part)+'?=');part='';}part+=c;}if(part)words.push('=?UTF-8?B?'+b64(part)+'?=');return words.join('\r\n ');}
function mime(to:string,subject:string,body:string,html:boolean,id:string){
 if(!email(to)||!uuid(id)||!subject||subject.length>250||/[\r\n\0]/.test(subject)||typeof body!=='string'||te.encode(body).length>200000)throw Error('Invalid message');
 return b64(['From: '+subjectHeader('إدارة بوابة آل برهم')+' <'+SENDER+'>','To: '+to,'Subject: '+subjectHeader(subject),'MIME-Version: 1.0','Content-Type: text/'+(html?'html':'plain')+'; charset=UTF-8','Content-Transfer-Encoding: base64','X-Albarham-Job-Id: '+id,'',''+fold(b64(body))].join('\r\n')).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
async function authorized(req:Request){
 const expected=env('MAIL_DISPATCH_SECRET'),actual=req.headers.get('authorization')||'';
 if(expected.length<32||actual.length>4096)return false;
 const [a,b]=await Promise.all([crypto.subtle.digest('SHA-256',te.encode('Bearer '+expected)),crypto.subtle.digest('SHA-256',te.encode(actual))]);let d=0;const x=new Uint8Array(a),y=new Uint8Array(b);for(let i=0;i<x.length;i++)d|=x[i]^y[i];return d===0;
}
async function rpc(name:string,body:unknown){
 const key=env('SUPABASE_SERVICE_ROLE_KEY'),url=env('SUPABASE_URL');
 if(!key||!url)throw Error('Database unavailable');
 const r=await fetch(url+'/rest/v1/rpc/'+name,{method:'POST',headers:{apikey:key,Authorization:'Bearer '+key,'Content-Type':'application/json'},body:JSON.stringify(body),redirect:'error',signal:AbortSignal.timeout(8000)});
 if(!r.ok){void r.body?.cancel().catch(()=>{});throw Error('Database unavailable');}
 return await boundedJson(r,{max:131072,timeoutMs:8000});
}
async function googleToken(){
 const client=env('RELIEF_GMAIL_CLIENT_ID'),secret=env('RELIEF_GMAIL_CLIENT_SECRET'),refresh=env('MAIL_GMAIL_REFRESH_TOKEN')||await rpc('family_gmail_get_refresh',{});
 if(!/^[0-9]+-[A-Za-z0-9_-]+\.apps\.googleusercontent\.com$/.test(client)||secret.length<12||typeof refresh!=='string'||refresh.length<16)throw Error('not_configured');
 const r=await fetch('https://oauth2.googleapis.com/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({client_id:client,client_secret:secret,refresh_token:refresh,grant_type:'refresh_token'}),redirect:'error',signal:AbortSignal.timeout(10000)});
 if(!r.ok){void r.body?.cancel().catch(()=>{});throw Error('oauth_failed');}
 const t=await boundedJson(r,{max:65536});
 if(typeof t.access_token!=='string'||!String(t.scope||'').split(' ').includes(SCOPE))throw Error('scope_failed');
 const info=await fetch('https://openidconnect.googleapis.com/v1/userinfo',{headers:{Authorization:'Bearer '+t.access_token},redirect:'error',signal:AbortSignal.timeout(10000)});
 if(!info.ok){void info.body?.cancel().catch(()=>{});throw Error('identity_failed');}
 const u=await boundedJson(info,{max:65536});
 if(u.email!==SENDER||u.email_verified!==true)throw Error('identity_failed');
 return t.access_token as string;
}
type Outcome='sent'|'failed'|'uncertain';
async function deliver(token:string,raw:string):Promise<Outcome>{
 try{
  const r=await fetch('https://gmail.googleapis.com/gmail/v1/users/me/messages/send',{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify({raw}),redirect:'error',signal:AbortSignal.timeout(12000)});
  if(!r.ok){void r.body?.cancel().catch(()=>{});return r.status>=500?'uncertain':'failed';}
  const j=await boundedJson(r,{max:65536});return typeof j.id==='string'&&j.id.length>0?'sent':'uncertain';
 }catch{return 'uncertain';}
}
Deno.serve(async(req:Request)=>{
 if(req.method!=='POST')return reply(405,{error:'Method not allowed'});
 if(!validRequestEnvelope(req)||!await authorized(req))return reply(401,{error:'Unauthorized'});
 const action=new URL(req.url).searchParams.get('action');
 if(!['config-status','status','test','dispatch','auth-dispatch'].includes(action||''))return reply(404,{error:'Not found'});
 if(action==='config-status')return reply(200,{client_id_valid:/^[0-9]+-[A-Za-z0-9_-]+\.apps\.googleusercontent\.com$/.test(env('RELIEF_GMAIL_CLIENT_ID')),client_secret_present:env('RELIEF_GMAIL_CLIENT_SECRET').length>=12,token_key_present:env('RELIEF_GMAIL_TOKEN_KEY').length>=32||/^[a-f0-9]{64}$/.test(String(await rpc('family_gmail_get_state_key',{})))});
 let token:string;
 try{token=await googleToken();}catch(e){const reason=e instanceof Error&&['not_configured','oauth_failed','scope_failed','identity_failed'].includes(e.message)?e.message:'transport_unavailable';return reply(503,{configured:reason!=='not_configured',ready:false,reason});}
 if(action==='status')return reply(200,{configured:true,ready:true,sender:SENDER});
 if(action==='test'){
  const test=renderDeliveryTest();
  const r=await deliver(token,mime(SENDER,test.subject,test.html,true,crypto.randomUUID()));
  return reply(r==='sent'?200:503,{outcome:r});
 }
 const auth=action==='auth-dispatch';const prefix=auth?'family_auth_mail_':'family_mail_';
 // Credentials and mailbox identity are checked before reserving any job.
 // One job per invocation bounds execution time; reserve RPC enforces queue limits.
 let id:string|undefined;
 try{
  const jobs=await rpc(prefix+'reserve',{p_limit:1});
  if(!Array.isArray(jobs)||!jobs.length)return reply(200,{processed:0});
  if(!uuid(jobs[0]?.job_id))throw Error('Invalid queue');
  id=jobs[0].job_id;
  const result=await rpc(prefix+'claim',{p_job:id});
  const job=auth?result:result?.[0];
  if(!job){await rpc(prefix+'finish',{p_job:id,p_outcome:'failed'});return reply(200,{processed:1,outcome:'failed'});}
  let raw:string;
  try{
   if(auth){const r=renderAuthEmail(job.action,job.token,job.token_hash);const html=['recovery','reauthentication'].includes(job.action)?r.html.replace(/<a\b[^>]*>([\s\S]*?)<\/a>/gi,'$1'):r.html;raw=mime(job.to,r.subject,html,true,id);}
   else{const r=job.template_key==='admin_delivery_test'&&job.audience==='admin'?renderDeliveryTest():renderEvent(job.template_key,job.source_id);if(r.audience!==job.audience)throw Error('Audience mismatch');raw=mime(job.audience==='admin'?ADMIN:job.recipient_email,r.subject,r.html,true,id);}
  }catch{await rpc(prefix+'finish',{p_job:id,p_outcome:'failed'});return reply(200,{processed:1,outcome:'failed'});}
  const outcome=await deliver(token,raw);
  // No retry after uncertain delivery or failed acknowledgement.
  const done=await rpc(prefix+'finish',{p_job:id,p_outcome:outcome});
  if(done!==true)return reply(503,{processed:1,outcome:'uncertain'});
  return reply(200,{processed:1,outcome});
 }catch{return reply(503,{error:'Queue unavailable',outcome:id?'uncertain':'not_started'});}
});
