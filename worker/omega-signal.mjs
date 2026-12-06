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
 constructor(ctx){this.storage=ctx.storage;}
 async fetch(request){
  if(request.method!=='POST')return new Response(null,{status:405});
  const kind=new URL(request.url).pathname.slice(1);
  if(!KINDS.has(kind)&&kind!=='csp_budget')return new Response(null,{status:404});
  const result=await this.storage.transaction(async(txn)=>{
   const next=advanceSignal(await txn.get('window'),kind,Date.now());
   if(next.allowed)await txn.put('window',next.state);
   return {allowed:next.allowed,risk:next.risk,anomaly:next.anomaly};
  });
  return Response.json(result);
 }
}
export async function omegaSignal(env,kind){
 if(!env.OMEGA_SIGNAL)return null;
 const stub=env.OMEGA_SIGNAL.get(env.OMEGA_SIGNAL.idFromName('global-signal-v1'));
 const r=await stub.fetch('https://omega.internal/'+kind,{method:'POST'});
 if(!r.ok)throw Error('omega signal rejected');
 const state=await r.json();
 if(typeof state.allowed!=='boolean'||!['normal','elevated','high','critical'].includes(state.risk))throw Error('invalid signal');
 return {...state,anomaly:state.anomaly===true};
}
