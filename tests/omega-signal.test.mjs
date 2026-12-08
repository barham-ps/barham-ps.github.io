import test from 'node:test';
import assert from 'node:assert/strict';
import {advanceSignal,riskLevel,OmegaSignal,omegaSignal} from '../worker/omega-signal.mjs';
import {pqEncapsulate,pqSeal,pqOpen} from '../worker/pq-internal.mjs';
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
 let calls=0;const object=new OmegaSignal({storage:{transaction:async f=>f({get:async()=>({minute:Math.floor(Date.now()/60000),counts:{},csp:120}),put:async()=>{throw Error('denied');}})}});
 const env={ABUSE_LIMIT:{limit:async()=>({success:true})},OMEGA_SIGNAL:{idFromName:x=>x,get:()=>({fetch:async(url,opts)=>{calls++;return object.fetch(new Request(url,opts));}})},ASSETS:{fetch:async()=>new Response('site')}};
 const report=()=>new Request('https://omega.invalid/__security/csp',{method:'POST',headers:{'Content-Type':'application/csp-report'},body:'{}'});
 assert.equal((await guard.fetch(report(),env)).status,429);assert.equal(calls,2);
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

test('PQ private exchange rejects plaintext, replay and tampered ciphertext before transaction',async()=>{
 let transactions=0;
 const object=new OmegaSignal({storage:{transaction:async f=>{transactions++;return f({get:async()=>null,put:async()=>{}});}}});
 const call=(path,body)=>object.fetch(new Request('https://omega.internal'+path,{method:'POST',...(body?{headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}:{})}));
 assert.equal((await call('/canary')).status,404);
 const {id,publicKey}=await (await call('/pq-v1/prepare')).json();
 const {shared,kem}=await pqEncapsulate(publicKey);
 const packet=await pqSeal(shared,id,'request',{kind:'canary'});
 const r=await call('/pq-v1/exchange',{id,kem,packet});assert.equal(r.status,200);
 assert.deepEqual(await pqOpen(shared,id,'response',await r.json()),{allowed:true,risk:'normal',anomaly:false});
 assert.equal((await call('/pq-v1/exchange',{id,kem,packet})).status,403);
 const second=await (await call('/pq-v1/prepare')).json(),secret=await pqEncapsulate(second.publicKey);
 const bad=await pqSeal(secret.shared,second.id,'request',{kind:'canary'});
 bad.data=(bad.data[0]==='A'?'B':'A')+bad.data.slice(1);
 assert.equal((await call('/pq-v1/exchange',{id:second.id,kem:secret.kem,packet:bad})).status,400);
 assert.equal(transactions,1);
 const third=await (await call('/pq-v1/prepare')).json(),wrong=await pqEncapsulate(third.publicKey);
 const pkt=await pqSeal(wrong.shared,third.id,'response',{kind:'canary'});
 assert.equal((await call('/pq-v1/exchange',{id:third.id,kem:wrong.kem,packet:pkt})).status,400);
 assert.equal(transactions,1);
});
test('live proof marker is emitted only after encrypted internal exchange, without an incident',async()=>{
 const object=new OmegaSignal({storage:{transaction:async f=>f({get:async()=>null,put:async()=>{}})}});
 const env={ABUSE_LIMIT:{limit:async()=>({success:true})},OMEGA_SIGNAL:{idFromName:x=>x,get:()=>({fetch:(url,opts)=>object.fetch(new Request(url,opts))})}};
 const request=()=>new Request('https://fixture.invalid/__security/csp',{method:'POST',headers:{'Content-Type':'application/csp-report'},body:'not-json'});
 const r=await guard.fetch(request(),env);assert.equal(r.status,400);assert.equal(r.headers.get('X-Portal-Internal-PQC'),'ML-KEM-1024');
 delete env.OMEGA_SIGNAL;assert.equal((await guard.fetch(request(),env)).headers.get('X-Portal-Internal-PQC'),null);
});

test('wrong KEM ciphertext and expired one-time challenge cannot reach storage',async()=>{
 let transactions=0;
 const object=new OmegaSignal({storage:{transaction:async()=>{transactions++;throw Error('must not run');}}});
 const call=(path,body)=>object.fetch(new Request('https://omega.internal'+path,{method:'POST',...(body?{headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}:{})}));
 const a=await (await call('/pq-v1/prepare')).json(), b=await (await call('/pq-v1/prepare')).json();
 const wrong=await pqEncapsulate(b.publicKey),packet=await pqSeal(wrong.shared,a.id,'request',{kind:'canary'});
 assert.equal((await call('/pq-v1/exchange',{id:a.id,kem:wrong.kem,packet})).status,400);
 const good=await pqEncapsulate(b.publicKey),expired=await pqSeal(good.shared,b.id,'request',{kind:'canary'});
 object.pending.get(b.id).expires=0;
 assert.equal((await call('/pq-v1/exchange',{id:b.id,kem:good.kem,packet:expired})).status,403);
 assert.equal(transactions,0);
});
