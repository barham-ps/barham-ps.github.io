'use strict';
// Local-only file encryption. Fixed versioned binary format. Header is authenticated.
const OfflineVault=(()=>{
 const MAX=32*1024*1024, ITER=600000, MAGIC=new Uint8Array([66,86,76,84,1]), HEAD=33;
 const bytes=x=>x instanceof Uint8Array?x:new Uint8Array(x);
 async function key(password,salt){
  if(typeof password!=='string'||password.length<20||password.length>1024)throw Error('Passphrase must be 20–1024 characters');
  const pw=new TextEncoder().encode(password);
  try{
   const raw=await crypto.subtle.importKey('raw',pw,'PBKDF2',false,['deriveKey']);
   return await crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:ITER,hash:'SHA-256'},raw,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  }finally{pw.fill(0)}
 }
 async function encrypt(input,password){
  const data=bytes(input);if(data.length>MAX)throw Error('File exceeds 32 MiB');
  const header=new Uint8Array(HEAD);header.set(MAGIC);crypto.getRandomValues(header.subarray(5));
  const k=await key(password,header.slice(5,21));
  const encrypted=await crypto.subtle.encrypt({name:'AES-GCM',iv:header.slice(21),additionalData:header,tagLength:128},k,data);
  const result=new Uint8Array(HEAD+encrypted.byteLength);result.set(header);result.set(new Uint8Array(encrypted),HEAD);return result;
 }
 async function decrypt(input,password){
  const data=bytes(input);if(data.length<HEAD+16||data.length>MAX+HEAD+16||!MAGIC.every((n,i)=>data[i]===n))throw Error('Invalid archive');
  const header=data.slice(0,HEAD),k=await key(password,header.slice(5,21));
  return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:header.slice(21),additionalData:header,tagLength:128},k,data.slice(HEAD)));
 }
 return Object.freeze({MAX,encrypt,decrypt});
})();
if(typeof module==='object'&&module.exports)module.exports=OfflineVault;
