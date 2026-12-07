// First-party fixed-schema collector. No request metadata or credentials are logged or retained.
const kinds=Object.freeze({malformed_request:'low',blocked_method:'low',blocked_path:'medium',canary:'high',scanner:'medium',rate_limited:'medium',csp_violation:'medium',asset_unavailable:'high',health_probe:'low'});
const reply=(status)=>new Response(null,{status,headers:{'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});
const re=/^[0-9a-f]{64}$/;
async function digest(token) { const b=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(token)); return Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join(''); }
function equal(a,b){if(!re.test(a)||!re.test(b))return false;let diff=0;for(let i=0;i<64;i++)diff|=a.charCodeAt(i)^b.charCodeAt(i);return diff===0;}
async function read(req) {
 const limit=1024;
 if(!req.body||Number(req.headers.get('content-length'))>limit)throw Error('body');
 const reader=req.body.getReader(),decoder=new TextDecoder('utf-8',{fatal:true});let s='',n=0;
 try {for(;;){const {value,done}=await reader.read();if(done)break;n+=value.byteLength;if(n>limit){await reader.cancel();throw Error('body');}s+=decoder.decode(value,{stream:true});}s+=decoder.decode();return JSON.parse(s);}
 finally{reader.releaseLock();}
}
export function collector({expectedDigest,ingest,now=Date.now}){
 return async req=>{
  if(req.method!=='POST')return reply(405);
  if(!re.test(expectedDigest||''))return reply(503);
  const auth=req.headers.get('authorization')||'';
  if(!/^Bearer [0-9a-f]{64}$/.test(auth)||!equal(await digest(auth.slice(7)),expectedDigest))return reply(401);
  if((req.headers.get('content-type')||'').split(';')[0].trim().toLowerCase()!=='application/json')return reply(415);
  let e;try{e=await read(req);}catch{return reply(400);}
  if(!e||typeof e!=='object'||Array.isArray(e)||Object.keys(e).sort().join(',')!=='id,kind,schema,severity,source,time'||e.schema!==1||e.source!=='barham-edge'||!Object.hasOwn(kinds,e.kind)||e.severity!==kinds[e.kind]||typeof e.id!=='string'||!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(e.id)||typeof e.time!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(e.time))return reply(400);
  const t=Date.parse(e.time),n=now();if(!Number.isFinite(t)||t<n-600000||t>n+60000)return reply(400);
  try{return reply(await ingest({p_id:e.id,p_kind:e.kind,p_event_at:e.time})===true?204:429);}catch{return reply(503);}
 };
}
