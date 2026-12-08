import {readCspBody} from './csp-body.mjs';
import {pqGenerate,pqPublic,pqEncapsulate,pqDecapsulate,pqSeal,pqOpen,pqId} from './pq-internal.mjs';
// OMEGA signal core: global, strongly consistent fixed-window counters, no IP or identity data.
const KINDS=new Set(['malformed_request','blocked_method','blocked_path','canary','scanner','rate_limited','csp_violation','asset_unavailable']);
const WEIGHTS=Object.freeze({malformed_request:1,blocked_method:1,blocked_path:2,canary:5,scanner:3,rate_limited:3,csp_violation:1,asset_unavailable:8});
const MAX=1000;
function weightedScore(counts) {
 let score=0;for(const kind of KINDS)score+=Math.min(20,Math.max(0,Number(counts[kind])||0))*WEIGHTS[kind];return score;
}
export function riskLevel(counts) {
 const score=weightedScore(counts);
 return score>=80?'critical':score>=40?'high':score>=15?'elevated':'normal';
}
// Robust EWMA of completed observed windows; not a trained AI model.
function baselineOf(previous){
 const b=previous?.baseline;
 return b&&Number.isFinite(b.mean)&&Number.isFinite(b.dev)&&Number.isInteger(b.windows)
  ?{mean:Math.min(100,Math.max(0,b.mean)),dev:Math.min(100,Math.max(0,b.dev)),windows:Math.min(60,Math.max(0,b.windows))}
  :{mean:0,dev:0,windows:0};
}
function updateBaseline(b,score){
 const capped=Math.min(100,score,b.windows>=5?b.mean+Math.max(10,3*b.dev):100);
 const mean=b.windows?b.mean+0.15*(capped-b.mean):capped;
 const dev=b.windows?b.dev+0.15*(Math.abs(capped-b.mean)-b.dev):0;
 return {mean,dev,windows:Math.min(60,b.windows+1)};
}
function anomalous(state){const b=state.baseline;return b.windows>=5&&weightedScore(state.counts)>=Math.max(20,b.mean+Math.max(12,4*b.dev));}
export function advanceSignal(previous,kind,now) {
 if(!KINDS.has(kind)&&kind!=='csp_budget')throw Error('invalid kind');
 const minute=Math.max(Math.floor(now/60000),previous?.minute??0);
 let baseline=baselineOf(previous);
 if(previous&&previous.minute<minute)baseline=updateBaseline(baseline,weightedScore(previous.counts||{}));
 const state=previous?.minute===minute?{minute,counts:{...previous.counts},csp:previous.csp,baseline}:{minute,counts:{},csp:0,baseline};
 if(kind==='csp_budget') {
   if(state.csp>=120)return {state,allowed:false,risk:riskLevel(state.counts),anomaly:anomalous(state)};
   state.csp++;
 } else state.counts[kind]=Math.min(MAX,(state.counts[kind]||0)+1);
 return {state,allowed:true,risk:riskLevel(state.counts),anomaly:anomalous(state)};
}
// Durable Object is exported by the existing Worker; there is no public route for this class.
export class OmegaSignal {
 constructor(ctx){this.storage=ctx.storage;this.pending=new Map();}
 async fetch(request){
  if(request.method!=='POST')return new Response(null,{status:405});
  const path=new URL(request.url).pathname;
  const now=Date.now();
  for(const [id,p] of this.pending)if(p.expires<=now)this.pending.delete(id);
  if(path==='/pq-v1/prepare'){
   if(this.pending.size>=128)return new Response(null,{status:429});
   const id=crypto.randomUUID(),entry={expires:now+20000,pair:null};
   this.pending.set(id,entry);
   try{
    entry.pair=await pqGenerate();
    return Response.json({id,publicKey:await pqPublic(entry.pair)},{headers:{'Cache-Control':'no-store'}});
   }catch{this.pending.delete(id);return new Response(null,{status:503});}
  }
  // Old cleartext route and unknown protocol versions have no fallback.
  if(path!=='/pq-v1/exchange')return new Response(null,{status:404});
  const parsed=await readCspBody(request,{max:4096,timeoutMs:3000});if(parsed.status)return new Response(null,{status:400});
  const body=parsed.value;
  if(!body||Object.keys(body).sort().join(',')!=='id,kem,packet'||!pqId(body.id))return new Response(null,{status:400});
  const entry=this.pending.get(body.id);
  if(!entry?.pair||entry.expires<=Date.now())return new Response(null,{status:403});
  // Consume the ephemeral private key before any await, including failed decrypt.
  this.pending.delete(body.id);
  let shared;
  try{
   shared=await pqDecapsulate(entry.pair,body.kem);
   const message=await pqOpen(shared,body.id,'request',body.packet);
   if(!message||Object.keys(message).join(',')!=='kind'||(!KINDS.has(message.kind)&&message.kind!=='csp_budget'))return new Response(null,{status:400});
   const result=await this.storage.transaction(async(txn)=>{
    const next=advanceSignal(await txn.get('window'),message.kind,Date.now());
    if(next.allowed)await txn.put('window',next.state);
    return {allowed:next.allowed,risk:next.risk,anomaly:next.anomaly};
   });
   const packet=await pqSeal(shared,body.id,'response',result);
   return Response.json(packet,{headers:{'Cache-Control':'no-store'}});
  }catch{return new Response(null,{status:400});}
  finally{shared?.fill(0);}
 }
}
export async function omegaSignal(env,kind){
 if(!env.OMEGA_SIGNAL)return null;
 if(!KINDS.has(kind)&&kind!=='csp_budget')throw Error('invalid kind');
 const stub=env.OMEGA_SIGNAL.get(env.OMEGA_SIGNAL.idFromName('global-signal-v1'));
 const prepare=await stub.fetch('https://omega.internal/pq-v1/prepare',{method:'POST'});
 if(!prepare.ok)throw Error('omega PQ preparation rejected');
 const {id,publicKey}=await prepare.json();
 if(!pqId(id))throw Error('invalid challenge');
 const {shared,kem}=await pqEncapsulate(publicKey);
 try{
  const packet=await pqSeal(shared,id,'request',{kind});
  const r=await stub.fetch('https://omega.internal/pq-v1/exchange',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id,kem,packet})});
  if(!r.ok)throw Error('omega PQ exchange rejected');
  const state=await pqOpen(shared,id,'response',await r.json());
  if(typeof state.allowed!=='boolean'||!['normal','elevated','high','critical'].includes(state.risk))throw Error('invalid signal');
  return {...state,anomaly:state.anomaly===true};
 }finally{shared.fill(0);}
}
