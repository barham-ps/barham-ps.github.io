// Application-layer confidentiality for the private, capability-authenticated
// Worker/DO binding. No public key endpoint, no keys at rest, no classical fallback.
// This is not evidence of the provider's underlying TLS group or PQ authentication.
const KEM='ML-KEM-1024', DOMAIN='barham/omega/pq-v1';
const encoder=new TextEncoder(),decoder=new TextDecoder('utf-8',{fatal:true});
const bytes=x=>new Uint8Array(x);
export const pqEncode=x=>btoa(String.fromCharCode(...bytes(x)));
export function pqDecode(s,n){
 if(typeof s!=='string'||s.length!==4*Math.ceil(n/3))throw Error('invalid encoding');
 const b=Uint8Array.from(atob(s),c=>c.charCodeAt(0));
 if(b.length!==n||pqEncode(b)!==s)throw Error('invalid encoding');
 return b;
}
export const pqId=id=>typeof id==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(id);
export const pqGenerate=()=>crypto.subtle.generateKey(KEM,false,['encapsulateBits','decapsulateBits']);
export const pqPublic=async pair=>pqEncode(await crypto.subtle.exportKey('spki',pair.publicKey));
export async function pqEncapsulate(publicKey){
 const key=await crypto.subtle.importKey('spki',pqDecode(publicKey,1590),KEM,false,['encapsulateBits']);
 const {sharedKey,ciphertext}=await crypto.subtle.encapsulateBits(KEM,key);
 if(bytes(sharedKey).length!==32||bytes(ciphertext).length!==1568)throw Error('invalid KEM output');
 return {shared:bytes(sharedKey),kem:pqEncode(ciphertext)};
}
export async function pqDecapsulate(pair,kem){
 return bytes(await crypto.subtle.decapsulateBits(KEM,pair.privateKey,pqDecode(kem,1568)));
}
async function keyFor(shared,id,direction){
 if(shared.length!==32||!pqId(id)||!['request','response'].includes(direction))throw Error('invalid context');
 const base=await crypto.subtle.importKey('raw',shared,'HKDF',false,['deriveKey']);
 return crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-384',salt:encoder.encode(id),info:encoder.encode(DOMAIN+'/'+direction)},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
const aad=(id,direction)=>encoder.encode(DOMAIN+'/'+id+'/'+direction);
export async function pqSeal(shared,id,direction,value){
 const input=encoder.encode(JSON.stringify(value));
 if(input.length>256)throw Error('message limit');
 const iv=crypto.getRandomValues(new Uint8Array(12)),key=await keyFor(shared,id,direction);
 const encrypted=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad(id,direction),tagLength:128},key,input);
 return {iv:pqEncode(iv),data:pqEncode(encrypted)};
}
export async function pqOpen(shared,id,direction,packet){
 if(!packet||Object.keys(packet).sort().join(',')!=='data,iv'||typeof packet.data!=='string'||packet.data.length>364)throw Error('message limit');
 const raw=Uint8Array.from(atob(packet.data),c=>c.charCodeAt(0));
 if(raw.length<16||raw.length>272||pqEncode(raw)!==packet.data)throw Error('invalid ciphertext');
 const key=await keyFor(shared,id,direction);
 const plain=await crypto.subtle.decrypt({name:'AES-GCM',iv:pqDecode(packet.iv,12),additionalData:aad(id,direction),tagLength:128},key,raw);
 return JSON.parse(decoder.decode(plain));
}
