import test from 'node:test';
import assert from 'node:assert/strict';
import {advanceSignal,riskLevel,OmegaSignal,omegaSignal} from '../worker/omega-signal.mjs';
import guard from '../worker/guard.mjs';
test('global fixed-window budget is strict, reset bounded and risk only aggregate',()=>{
 let state;for(let i=0;i<120;i++){const r=advanceSignal(state,'csp_budget',60_000);assert.ok(r.allowed);state=r.state;}
 const deny=advanceSignal(state,'csp_budget',60_000);assert.equal(deny.allowed,false);assert.equal(deny.state.csp,120);
 assert.equal(advanceSignal(state,'csp_budget',120_000).state.csp,1);
 for(let i=0;i<1500;i++)state=advanceSignal(state,'canary',60_000).state;
 assert.equal(state.counts.canary,1000);assert.equal(riskLevel(state.counts),'critical');assert.equal(riskLevel({}),'normal');
 assert.throws(()=>advanceSignal(state,'private-text',60_000));
});
test('DO transaction stores one bounded window and validates internal request',async()=>{
 let value,transactions=0;
 const storage={transaction:async f=>{transactions++;return f({get:async()=>value,put:async(_,v)=>{value=v;}});}};
 const object=new OmegaSignal({storage});
 const ns={idFromName:x=>x,get:()=>({fetch:(url,opts)=>object.fetch(new Request(url,opts))})};
 const env={OMEGA_SIGNAL:ns};assert.ok((await omegaSignal(env,'canary')).allowed);assert.equal(value.counts.canary,1);
 assert.equal((await object.fetch(new Request('https://omega.internal/unknown',{method:'POST'}))).status,404);assert.equal(transactions,1);
});
test('distributed quota outage limits telemetry only; normal assets remain reachable',async()=>{
 let calls=0;const env={ABUSE_LIMIT:{limit:async()=>({success:true})},OMEGA_SIGNAL:{idFromName:x=>x,get:()=>({fetch:async()=>{calls++;return Response.json({allowed:false,risk:'critical'});}})},ASSETS:{fetch:async()=>new Response('site')}};
 const report=()=>new Request('https://omega.invalid/__security/csp',{method:'POST',headers:{'Content-Type':'application/csp-report'},body:'{}'});
 assert.equal((await guard.fetch(report(),env)).status,429);assert.equal(calls,1);
 assert.equal((await guard.fetch(new Request('https://omega.invalid/'),env)).status,200);
 env.OMEGA_SIGNAL.get=()=>({fetch:async()=>{throw Error('unavailable');}});assert.equal((await guard.fetch(report(),env)).status,503);
 assert.equal((await guard.fetch(new Request('https://omega.invalid/'),env)).status,200);
});

test('adaptive aggregate baseline detects a surge, remains bounded and cannot rewind quota',()=>{
 let state;
 for(let minute=1;minute<=6;minute++)state=advanceSignal(state,'scanner',minute*60_000).state;
 assert.ok(state.baseline.windows>=5);
 let alert=false;
 for(let i=0;i<12;i++){const n=advanceSignal(state,'scanner',6*60_000);state=n.state;alert||=n.anomaly;}
 assert.equal(alert,true);assert.ok(state.baseline.mean<10);
 const next=advanceSignal(state,'csp_budget',5*60_000);
 assert.equal(next.state.minute,6);assert.equal(next.state.csp,1);
 for(let minute=7;minute<=80;minute++){
  for(let i=0;i<30;i++)state=advanceSignal(state,'scanner',minute*60_000).state;
 }
 assert.ok(state.baseline.mean<=100);assert.ok(state.baseline.dev<=100);assert.equal(state.baseline.windows,60);
});
