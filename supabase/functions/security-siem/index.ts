import { boundedJson } from '../_shared/bounded-http.mjs';
import {collector} from './core.mjs';
const expectedDigest=Deno.env.get('SIEM_TOKEN_SHA256')||'';
const url=Deno.env.get('SUPABASE_URL')||'';
const key=Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')||'';
Deno.serve(collector({expectedDigest,ingest:async (event:Record<string,unknown>)=>{
 if(!url||!key)throw Error('unconfigured');
 const response=await fetch(url+'/rest/v1/rpc/family_siem_ingest',{method:'POST',redirect:'error',signal:AbortSignal.timeout(3000),headers:{'Content-Type':'application/json','apikey':key,'Authorization':'Bearer '+key},body:JSON.stringify(event)});
 if(!response.ok){void response.body?.cancel().catch(()=>{});throw Error('unavailable');}
 return await boundedJson(response,{max:1024,timeoutMs:3000})===true;
}}));
