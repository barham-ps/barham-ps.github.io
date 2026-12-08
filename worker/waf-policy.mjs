// Shared request envelope validation and explicit static storage authorization.
// No request data is sent to a separate service or logged.
const SCANNER_UA=/(?:^|[^a-z0-9])(?:sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|wpscan|acunetix)(?:$|[^a-z0-9])/i;
export function looksLikeScanner(request){
 return SCANNER_UA.test(String(request.headers.get('User-Agent')||'').slice(0,512));
}
export function validReadEnvelope(request){
 if(!['GET','HEAD'].includes(request.method)||request.body!==null)return false;
 if(request.headers.has('Transfer-Encoding'))return false;
 const length=request.headers.get('Content-Length');
 if(length!==null&&!/^0$/.test(length))return false;
 let count=0,bytes=0;
 for(const [name,value] of request.headers){
  count++;bytes+=name.length+value.length;
  if(count>96||bytes>32768||value.length>16384)return false;
 }
 return true;
}
// This predicate is exhaustively compared to a symbolic policy and is the last
// decision before static storage access. Its inputs are not visitor-supplied flags.
export function authorizeStatic(read,envelope,allowed,privatePath,scanner){
 return read===true&&envelope===true&&allowed===true&&privatePath===false&&scanner===false;
}
