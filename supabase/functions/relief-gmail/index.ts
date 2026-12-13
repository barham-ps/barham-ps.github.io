import { boundedJson, validRequestEnvelope } from '../_shared/bounded-http.mjs';
// Session-only relief mail plus an explicitly selected administrator-only offline setup.
const ORIGINS = ["https://barham-ps.github.io","https://barham-ps.pages.dev"];
const SENDER = "moonerbrhm78@gmail.com";
const SCOPE = "openid email https://www.googleapis.com/auth/gmail.send";
const env = (n)=>Deno.env.get(n)||"";
async function oauthStateKey(){
 const configured=env("RELIEF_GMAIL_TOKEN_KEY");if(configured.length>=32)return configured;
 const base=env("SUPABASE_URL"),key=env("SUPABASE_SERVICE_ROLE_KEY");if(!base||!key)return "";
 try{
 const r=await fetch(base+"/rest/v1/rpc/family_gmail_get_state_key",{method:"POST",headers:{apikey:key,Authorization:"Bearer "+key,"Content-Type":"application/json"},body:"{}",redirect:"error",signal:AbortSignal.timeout(8000)});
 if(!r.ok){void r.body?.cancel().catch(()=>{});return "";}
 const v=await boundedJson(r,{max:4096});return typeof v==="string"&&/^[a-f0-9]{64}$/.test(v)?v:"";
 }catch{return "";}
}
const cfg = async()=>({client:env("RELIEF_GMAIL_CLIENT_ID"),secret:env("RELIEF_GMAIL_CLIENT_SECRET"),key:await oauthStateKey()});
const ready = c=>/^[0-9]+-[A-Za-z0-9_-]+\.apps\.googleusercontent\.com$/.test(c.client)&&c.secret.length>=12&&c.key.length>=32;
const te=new TextEncoder(),td=new TextDecoder();
const bytes64=b=>{let out="";for(let i=0;i<b.length;i+=8192)out+=String.fromCharCode(...b.subarray(i,i+8192));return btoa(out);};
const b64url=b=>bytes64(b).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const from64=s=>Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")),c=>c.charCodeAt(0));
const rand=n=>b64url(crypto.getRandomValues(new Uint8Array(n)));
const wrap=async(obj,key)=>{const iv=crypto.getRandomValues(new Uint8Array(12));const k=await crypto.subtle.importKey("raw",await crypto.subtle.digest("SHA-256",te.encode(key)),{name:"AES-GCM"},false,["encrypt"]);return b64url(iv)+"."+b64url(new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv},k,te.encode(JSON.stringify(obj)))));};
const unwrap=async(s,key)=>{if(typeof s!=="string"||s.length>16000)throw Error("Invalid handle");const [iv,body,...rest]=s.split(".");if(!iv||!body||rest.length)throw Error("Invalid handle");const k=await crypto.subtle.importKey("raw",await crypto.subtle.digest("SHA-256",te.encode(key)),{name:"AES-GCM"},false,["decrypt"]);return JSON.parse(td.decode(await crypto.subtle.decrypt({name:"AES-GCM",iv:from64(iv)},k,from64(body))));};
const mailAddr=s=>typeof s==="string"&&s.length<=254&&/^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$/.test(s);
const uuid=s=>typeof s==="string"&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s);
const fold=s=>s.match(/.{1,76}/g)?.join("\r\n")||"";
const text64=s=>bytes64(te.encode(s));
const encodedSubject=s=>{let out=[],part="";for(const c of s){if(te.encode(part+c).length>42){out.push("=?UTF-8?B?"+text64(part)+"?=");part="";}part+=c;}if(part)out.push("=?UTF-8?B?"+text64(part)+"?=");return out.join("\r\n ");};
const allowedFile=n=>/\.(pdf|docx|xlsx|txt|png|jpe?g)$/i.test(n)&&!/(albarham[-_ ](?:full|institution)[-_ ]register|سجل.*(?:أسرة|اسرة|أسر|اسر|هوي))/i.test(n);
const verifyFiles=files=>{if(!Array.isArray(files)||files.length>5)throw Error("Files");let size=0;return files.map(f=>{if(!f||typeof f.name!=="string"||f.name.length>120||/[\r\n\0/\\]/.test(f.name)||!allowedFile(f.name)||typeof f.data!=="string"||f.data.length>5_600_000||f.data.length%4!==0||! /^[A-Za-z0-9+/]*={0,2}$/.test(f.data))throw Error("Files");size+=f.data.length;if(size>5_600_000)throw Error("Files too large");return f;});};
function rawMail(to,subject,body,files){const boundary="barham-"+rand(18);let s="From: "+SENDER+"\r\nTo: "+to+"\r\nSubject: "+encodedSubject(subject)+"\r\nMIME-Version: 1.0\r\n";
if(!files.length)s+="Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n"+fold(text64(body));
else {s+='Content-Type: multipart/mixed; boundary="'+boundary+'"\r\n\r\n--'+boundary+'\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n'+fold(text64(body))+"\r\n";for(const f of files){s+='--'+boundary+'\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename="document.'+f.name.split(".").pop().toLowerCase()+'"; filename*=UTF-8\'\''+encodeURIComponent(f.name).replace(/['()*]/g,c=>'%'+c.charCodeAt(0).toString(16))+'\r\nContent-Transfer-Encoding: base64\r\n\r\n'+fold(f.data)+'\r\n';}s+="--"+boundary+"--\r\n";}
return b64url(te.encode(s));}
async function auth(req){const authorization=req.headers.get("authorization")||"";if(!/^Bearer [A-Za-z0-9._-]+$/.test(authorization))throw Error("Unauthorized");const base=env("SUPABASE_URL"),apikey=env("SUPABASE_ANON_KEY");if(!base||!apikey)throw Error("Unavailable");const headers={Authorization:authorization,apikey,"Content-Type":"application/json"};const user=await fetch(base+"/auth/v1/user",{headers,redirect:'error',signal:AbortSignal.timeout(10000)});if(!user.ok)throw Error("Unauthorized");const u=await boundedJson(user,{max:131072});if(!uuid(u.id))throw Error("Unauthorized");const claims=JSON.parse(td.decode(from64(authorization.split(".")[1])));if(claims.aal!=="aal2"||claims.sub!==u.id)throw Error("Unauthorized");const list=await fetch(base+"/rest/v1/rpc/family_identity_admin_institutions",{method:"POST",headers,body:"{}",redirect:'error',signal:AbortSignal.timeout(10000)});if(!list.ok)throw Error("Unauthorized");const institutions=await boundedJson(list,{max:2000000});if(!Array.isArray(institutions))throw Error("Unauthorized");return {uid:u.id,institutions};}
async function storeOfflineRefresh(refresh){
 if(typeof refresh!=="string"||refresh.length<16||refresh.length>4096||/\s/.test(refresh))throw Error("Offline credential missing");
 const base=env("SUPABASE_URL"),key=env("SUPABASE_SERVICE_ROLE_KEY");if(!base||!key)throw Error("Unavailable");
 const r=await fetch(base+"/rest/v1/rpc/family_gmail_store_refresh",{method:"POST",headers:{apikey:key,Authorization:"Bearer "+key,"Content-Type":"application/json"},body:JSON.stringify({p_refresh:refresh}),redirect:"error",signal:AbortSignal.timeout(10000)});
 if(!r.ok){void r.body?.cancel().catch(()=>{});throw Error("Secure storage unavailable");}
 if(await boundedJson(r,{max:4096})!==true)throw Error("Secure storage unavailable");
}
async function boundedBody(req){
 if((req.headers.get("content-type")||"").split(";")[0].trim().toLowerCase()!=="application/json")throw Error("Content type");
 return boundedJson(req,{max:6000000,timeoutMs:60000,request:true});
}
Deno.serve(async req=>{const origin=req.headers.get("origin")||"";const headers={"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Vary":"Origin"};if(ORIGINS.includes(origin)){headers["Access-Control-Allow-Origin"]=origin;headers["Access-Control-Allow-Headers"]="authorization, apikey, content-type, x-client-info";headers["Access-Control-Allow-Methods"]="POST, OPTIONS";}
const reply=(status,data)=>new Response(JSON.stringify(data),{status,headers});
if(!ORIGINS.includes(origin))return reply(403,{error:"Origin not permitted"});
if(req.method==="OPTIONS")return new Response(null,{status:204,headers});
if(req.method!=="POST")return reply(405,{error:"Method not allowed"});
if(!validRequestEnvelope(req))return reply(400,{error:"Invalid request"});
let actor;try{actor=await auth(req);}catch{return reply(401,{error:"Admin MFA required"});}
let p;try{p=await boundedBody(req);}catch{return reply(400,{error:"Invalid request"});}
if(!p||typeof p!=="object"||Array.isArray(p))return reply(400,{error:"Invalid request"});
const c=await cfg(),redirect=origin+"/families/admin/identity.html";
if(p.action==="status")return reply(200,{configured:ready(c),sender:SENDER});
if(!ready(c))return reply(503,{error:"Google OAuth not configured"});
try{
if(p.action==="begin"){const verifier=rand(48),challenge=b64url(new Uint8Array(await crypto.subtle.digest("SHA-256",te.encode(verifier))));const state=await wrap({type:"oauth",offline:p.offline===true,uid:actor.uid,origin,verifier,expires:Date.now()+600000,nonce:rand(16)},c.key);
const u=new URL("https://accounts.google.com/o/oauth2/v2/auth");for(const [k,v] of Object.entries({client_id:c.client,redirect_uri:redirect,response_type:"code",scope:SCOPE,state,code_challenge:challenge,code_challenge_method:"S256",login_hint:SENDER,access_type:p.offline===true?"offline":"online",include_granted_scopes:"false",prompt:p.offline===true?"consent select_account":"select_account"}))u.searchParams.set(k,v);return reply(200,{url:u.href,state});}
if(p.action==="finish"){const state=await unwrap(p.state,c.key);if(state.type!=="oauth"||state.uid!==actor.uid||state.origin!==origin||state.expires<Date.now()||typeof p.code!=="string"||p.code.length>2048)throw Error("OAuth");const r=await fetch("https://oauth2.googleapis.com/token",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({client_id:c.client,client_secret:c.secret,code:p.code,code_verifier:state.verifier,redirect_uri:redirect,grant_type:"authorization_code"}),redirect:'error',signal:AbortSignal.timeout(15000)});if(!r.ok)throw Error("OAuth");const token=await boundedJson(r,{max:65536});if(typeof token.access_token!=="string"||!Number.isFinite(token.expires_in)||!String(token.scope||"").split(" ").includes("https://www.googleapis.com/auth/gmail.send"))throw Error("Scope");const info=await fetch("https://openidconnect.googleapis.com/v1/userinfo",{headers:{Authorization:"Bearer "+token.access_token},redirect:'error',signal:AbortSignal.timeout(10000)});if(!info.ok)throw Error("Identity");const g=await boundedJson(info,{max:65536});if(g.email!==SENDER||g.email_verified!==true)throw Error("Wrong Gmail account");if(state.offline===true)await storeOfflineRefresh(token.refresh_token);const expires=Date.now()+Math.min(token.expires_in,3500)*1000;return reply(200,{automatic:state.offline===true,handle:await wrap({type:"gmail",uid:actor.uid,origin,access:token.access_token,expires},c.key),expires,sender:SENDER});}
if(p.action==="send"){const h=await unwrap(p.handle,c.key);if(h.type!=="gmail"||h.uid!==actor.uid||h.origin!==origin||h.expires<Date.now()||typeof h.access!=="string")return reply(401,{error:"Gmail authorization expired"});if(p.confirm!==true||p.generalOnly!==true||!Array.isArray(p.ids)||p.ids.length<1||p.ids.length>4||new Set(p.ids).size!==p.ids.length||p.ids.some(x=>!uuid(x))||typeof p.subject!=="string"||p.subject.trim().length<1||p.subject.length>120||/[\r\n\0]/.test(p.subject)||typeof p.message!=="string"||p.message.trim().length<1||p.message.length>5000)throw Error("Invalid message");const files=verifyFiles(p.files);const recipients=p.ids.map(id=>actor.institutions.find(x=>x.id===id&&x.active===true&&mailAddr(x.email)));if(recipients.some(x=>!x)||new Set(recipients.map(x=>x.email.toLowerCase())).size!==recipients.length)throw Error("Recipient not verified");const results=[];for(const x of recipients){try{const g=await fetch("https://gmail.googleapis.com/gmail/v1/users/me/messages/send",{method:"POST",headers:{Authorization:"Bearer "+h.access,"Content-Type":"application/json"},body:JSON.stringify({raw:rawMail(x.email,p.subject,p.message,files)}),redirect:'error',signal:AbortSignal.timeout(20000)});if(g.ok){const data=await boundedJson(g,{max:65536});results.push({id:x.id,status:typeof data.id==="string"?"accepted":"uncertain"});if(typeof data.id!=="string")break;}else{results.push({id:x.id,status:[401,403,429].includes(g.status)?"blocked":g.status>=500?"uncertain":"rejected"});break;}}catch{results.push({id:x.id,status:"uncertain"});break;}}
return reply(200,{results});}
return reply(400,{error:"Unknown action"});
}catch{return reply(400,{error:"Unable to complete request"});}
});
