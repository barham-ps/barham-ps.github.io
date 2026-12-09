// Shared bounded HTTP reader for authenticated Edge Functions and provider replies.
// No logging, credentials, or request metadata. Reject before JSON parsing.
export function validRequestEnvelope(req) {
 let count=0,bytes=0;
 for(const [key,value] of req.headers){
  if(++count>96||(bytes+=key.length+value.length)>32768||value.length>16384)return false;
 }
 if(req.headers.has('transfer-encoding')&&req.headers.has('content-length'))return false;
 const encoding=req.headers.get('content-encoding');
 if(encoding&&encoding.toLowerCase()!=='identity')return false;
 return true;
}
export async function boundedJson(message,{max=65536,timeoutMs=8000,maxChunks=8192,request=false}={}){
 if(!Number.isSafeInteger(max)||max<1||max>6000000||!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>60000||!Number.isSafeInteger(maxChunks)||maxChunks<1||maxChunks>8192)throw Error('Invalid budget');
 if(request&&!validRequestEnvelope(message))throw Error('Invalid request envelope');
 const length=message.headers.get('content-length');
 if(length!==null&&(!/^\d+$/.test(length)||Number(length)>max))throw Error('Invalid body length');
 if(!message.body)throw Error('Missing body');
 const reader=message.body.getReader(),decoder=new TextDecoder('utf-8',{fatal:true});
 const expires=Date.now()+timeoutMs;let timer,doneReading=false,count=0,total=0,text='';
 const deadline=new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('Body deadline')),timeoutMs);});
 try{
  for(;;){
   const {value,done}=await Promise.race([reader.read(),deadline]);
   if(Date.now()>=expires)throw Error('Body deadline');
   if(done){doneReading=true;break;}
   if(++count>maxChunks||!(value instanceof Uint8Array)||(total+=value.byteLength)>max)throw Error('Body budget');
   text+=decoder.decode(value,{stream:true});
  }
  // Fetch may decompress provider replies; only enforce exact framing on requests.
  if(request&&length!==null&&total!==Number(length))throw Error('Body length mismatch');
  return JSON.parse(text+decoder.decode());
 }finally{
  clearTimeout(timer);
  if(!doneReading)void reader.cancel().catch(()=>{});
 }
}
