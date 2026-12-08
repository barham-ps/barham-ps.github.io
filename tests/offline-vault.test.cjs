const test=require('node:test'), assert=require('node:assert/strict');
const vault=require('../scripts/offline-vault/vault.js');
const password='synthetic-only-fixture-passphrase';
test('AES-GCM round-trip; distinct salt/nonce; authentication rejects tampering and wrong key',async()=>{
 const data=new TextEncoder().encode('synthetic archive only');
 const a=await vault.encrypt(data,password),b=await vault.encrypt(data,password);
 assert.notDeepEqual(a,b);assert.deepEqual(await vault.decrypt(a,password),data);
 await assert.rejects(vault.decrypt(a,password+'x'));
 const tampered=a.slice();tampered[tampered.length-1]^=1;
 await assert.rejects(vault.decrypt(tampered,password));
 const head=a.slice();head[6]^=1;await assert.rejects(vault.decrypt(head,password));
 await assert.rejects(vault.decrypt(a.subarray(0,12),password));
 await assert.rejects(vault.encrypt(data,'short'));
});
