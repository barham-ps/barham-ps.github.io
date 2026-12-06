// Per-isolate bounded breaker; only optional security telemetry is affected.
// No externally supplied state, identities, or persistent visitor tracking.
export function createSiemBreaker({now=Date.now,threshold=3,cooldown=60000}={}) {
 let failures=0,until=0,probing=false;
 return {async run(deliver) {
   const stamp=now();
   if(until>stamp || probing)return 'circuit-open';
   const half=until!==0;
   if(half)probing=true;
   try {
     let result;
     try { result=await deliver(); } catch { result='unavailable'; }
     if(result==='unavailable'||result==='rejected') {
       failures=Math.min(threshold,failures+1);
       if(half||failures>=threshold)until=now()+cooldown;
     } else if(result==='delivered') {failures=0;until=0;}
     // Unconfigured or throttled is not evidence of collector health.
     else if(half)until=now()+cooldown;
     return result;
   } finally {if(half)probing=false;}
 }};
}
