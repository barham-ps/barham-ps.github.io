import test from 'node:test';
import assert from 'node:assert/strict';
import canary from '../deception/index.mjs';
import {readFileSync} from 'node:fs';
test('canary is isolated, rejects mutations and never reflects input',async t=>{
 const logs=t.mock.method(console,'info',()=>{});
 const env={CANARY_LOG_LIMIT:{limit:async()=>({success:true})}};
 const call=(path,method='GET')=>canary.fetch(new Request('https://fixture.invalid'+path,{method,headers:{Authorization:'Bearer private-fixture',Cookie:'private-cookie'}}),env);
 assert.equal((await call('/health','HEAD')).status,204);
 assert.equal((await call('/robots.txt')).status,200);
 for(const p of ['/admin/status','/api/v1/config','/backup/manifest.json']){
  const response=await call(p);assert.equal(response.status,403);assert.equal(await response.text(),'{"status":"restricted"}');
  assert.equal(response.headers.get('Cache-Control'),'no-store');
  assert.equal((await call(p+'?token=private')).status,404);
  assert.equal((await call(p,'POST')).status,404);
 }
 assert.equal((await call('/')).status,404);
 assert.equal(logs.mock.calls.length,3);
 assert.doesNotMatch(JSON.stringify(logs.mock.calls.map(c=>c.arguments)),/private|Bearer|fixture.invalid/);
 env.CANARY_LOG_LIMIT.limit=async()=>({success:false});
 assert.equal((await call('/admin/status')).status,403);
 assert.equal(logs.mock.calls.length,3);
});
test('deployment configuration has no secret, storage or service bindings',()=>{
 const cfg=JSON.parse(readFileSync('deception/wrangler.json','utf8'));
 assert.deepEqual(Object.keys(cfg).sort(),['compatibility_date','main','name','observability','preview_urls','ratelimits','workers_dev'].sort());
 assert.equal(cfg.observability.logs.invocation_logs,false);
 assert.equal(cfg.ratelimits[0].simple.limit,10);
 const src=readFileSync('deception/index.mjs','utf8');
 assert.doesNotMatch(src,/\b(?:await\s+fetch|globalThis\.fetch|env\.ASSETS|env\.DB)\b/);
});
