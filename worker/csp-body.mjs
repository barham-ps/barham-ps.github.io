// Shared bounded reader for untrusted, optional telemetry. Never logs bodies.
export async function readCspBody(request,{max=8192,timeoutMs=5000}={}){
 // Reject invalid internal budgets before allocating timers or reading streams.
 if(!Number.isSafeInteger(max)||max<1||max>65536||!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>30000)return {status:400};
 // Bound optional reporting headers independently of the body and read-only routes.
 let count=0,bytes=0;
 for(const [name,value] of request.headers){
  count++;bytes+=name.length+value.length;
  if(count>96||bytes>32768||value.length>16384)return {status:400};
 }
 if(request.headers.has('Transfer-Encoding')&&request.headers.has('Content-Length'))return {status:400};
 const encoding=request.headers.get('Content-Encoding');
 if(encoding&&encoding.toLowerCase()!=='identity')return {status:415};
 const length=request.headers.get('Content-Length');
 if(length!==null){
  if(!/^\d+$/.test(length))return {status:400};
  if(Number(length)>max)return {status:413};
 }
 if(!request.body)return {status:400};
 const reader=request.body.getReader();
 const decoder=new TextDecoder('utf-8',{fatal:true});
 let timer,received=0,chunks=0,body='',complete=false;
 const end=Date.now()+timeoutMs;
 const deadline=new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('body deadline')),timeoutMs);});
 try{
  for(;;){
   const {value,done}=await Promise.race([reader.read(),deadline]);
   if(Date.now()>=end)return {status:400};
   if(done){complete=true;break;}
   // Bound work even if an immediately resolved stream starves the timer.
   if(++chunks>max+32||!(value instanceof Uint8Array))return {status:400};
   received+=value.byteLength;
   if(received>max)return {status:413};
   body+=decoder.decode(value,{stream:true});
  }
  if(length!==null&&received!==Number(length))return {status:400};
  return {status:0,value:JSON.parse(body+decoder.decode())};
 }catch{return {status:400};}
 finally{
  clearTimeout(timer);
  if(!complete)void reader.cancel().catch(()=>{});
 }
}
