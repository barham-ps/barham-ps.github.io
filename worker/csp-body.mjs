// Shared bounded reader for untrusted, optional telemetry. Never logs bodies.
export async function readCspBody(request,{max=8192,timeoutMs=5000}={}){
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
   if(done){complete=true;break;}
   // Bound work even if an immediately resolved stream starves the timer.
   if(++chunks>max+32||Date.now()>=end||!(value instanceof Uint8Array))return {status:400};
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
