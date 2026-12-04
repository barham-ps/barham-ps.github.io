// Bounded owner-only read/denial checks; never read private file bodies or use accounts.
import {pathToFileURL} from "node:url";
const EDGE="https://barham-ps-github-io.m0had-b0rh0m.workers.dev";
const REQUIRED=["strict-transport-security","content-security-policy","x-content-type-options",
 "x-frame-options","referrer-policy","permissions-policy","x-atomic-shield"];
export async function verifyAtomic(target=EDGE,fetcher=fetch){
  if(target!==EDGE&&target!==EDGE+"/")throw Error("Only the owned Cloudflare Worker origin is supported");
  async function probe(path,method="GET"){
    const r=await fetcher(EDGE+path,{method,redirect:"manual",signal:AbortSignal.timeout(12000),
      headers:{"User-Agent":"PortalAtomicVerify/1.0","Cache-Control":"no-cache"}});
    const result={status:r.status,headers:r.headers};
    await r.body?.cancel();
    return result;
  }
  const root=await probe("/");
  const missing=REQUIRED.filter(h=>!root.headers.get(h));
  const headers=root.status===200&&!missing.length&&root.headers.get("x-atomic-shield")==="ACTIVE";
  const decoy=await probe("/__security/canary");
  const decoyOk=decoy.status===403&&decoy.headers.get("x-atomic-shield")==="ENGAGED";
  const method=await probe("/security-firewall-check","PUT");
  const methodOk=method.status===405;
  return {headers,missing,decoy:decoyOk,method:methodOk,pass:headers&&decoyOk&&methodOk,
    telegram:"Delivery requires confirmation in the owner Telegram channel; HTTP status is not proof of delivery."};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
  try{const result=await verifyAtomic(process.argv[2]||EDGE);console.log(JSON.stringify(result,null,2));if(!result.pass)process.exitCode=1;}
  catch{console.error("ATOMIC verification failed or target not authorized");process.exitCode=1;}
}
