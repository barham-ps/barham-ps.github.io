import test from 'node:test';
import assert from 'node:assert/strict';
import {readBoundedJson} from '../supabase/functions/scan-request-attachment/bounded-json.mjs';
const req=(body,headers={})=>new Request('https://example.invalid',{method:'POST',body,headers,duplex:'half'});
test('attachment scanner accepts valid bounded JSON',async()=>{
 const value={request_id:'00000000-0000-0000-0000-000000000000'};
 assert.deepEqual(await readBoundedJson(req(JSON.stringify(value))),{status:0,value});
});
test('attachment scanner rejects actual and declared oversized bodies',async()=>{
 assert.equal((await readBoundedJson(req('x'.repeat(4097)))).status,413);
 assert.equal((await readBoundedJson(req('{}',{'Content-Length':'4097'}))).status,413);
 assert.equal((await readBoundedJson(req(JSON.stringify('ع'.repeat(2100))))).status,413);
});
test('attachment scanner rejects malformed JSON, UTF-8, conflicting framing and nonidentity encoding',async()=>{
 for(const r of [req('{'),req(new Uint8Array([0xff])),req('{}',{'Content-Length':'3'}),req('{}',{'Transfer-Encoding':'chunked','Content-Length':'2'})])
  assert.equal((await readBoundedJson(r)).status,400);
 assert.equal((await readBoundedJson(req('{}',{'Content-Encoding':'gzip'}))).status,415);
});
test('attachment scanner cancels streaming overrun and deadline',async()=>{
 let cancelled=false;
 const stream=new ReadableStream({pull(c){c.enqueue(new Uint8Array(4097));},cancel(){cancelled=true;}});
 assert.equal((await readBoundedJson(req(stream))).status,413);
 assert.equal(cancelled,true);
 let timedOut=false;
 const stalled=new ReadableStream({pull(){return new Promise(()=>{});},cancel(){timedOut=true;}});
 assert.equal((await readBoundedJson(req(stalled),{timeoutMs:15})).status,400);
 assert.equal(timedOut,true);
});

test('attachment reader rejects invalid budgets before reading and late completion',async(t)=>{
 const unread={headers:new Headers(),get body(){throw Error('must not read');}};
 for(const options of [{max:0},{max:Infinity},{timeoutMs:0},{timeoutMs:NaN},{timeoutMs:30001}])assert.equal((await readBoundedJson(unread,options)).status,400);
 let now=1000,reads=0,cancels=0;
 t.mock.method(Date,'now',()=>now);
 const reader={read:async()=>{if(++reads===1)return {done:false,value:new TextEncoder().encode('{}')};now+=20;return {done:true};},cancel:async()=>{cancels++;}};
 assert.equal((await readBoundedJson({headers:new Headers(),body:{getReader:()=>reader}},{timeoutMs:10})).status,400);
 assert.equal(cancels,1);
});
