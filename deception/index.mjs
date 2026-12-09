// Isolated synthetic canary: no production credentials, storage, network calls, or user inputs retained.
const traps=new Map([['/admin/status','admin_probe'],['/api/v1/config','config_probe'],['/backup/manifest.json','backup_probe']]);
const headers={'Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer','X-Robots-Tag':'noindex, noarchive, nofollow','Cross-Origin-Resource-Policy':'same-origin','Strict-Transport-Security':'max-age=31536000'};
function reply(status,body=null,extra={}){return new Response(body,{status,headers:{...headers,...extra}});}
export default {async fetch(req,env){
 const url=new URL(req.url),method=req.method;
 if(url.pathname==='/health'&&!url.search&&(method==='HEAD'||method==='GET'))return reply(204,null,{'X-Canary-Health':'v1'});
 if(url.pathname==='/robots.txt'&&!url.search&&(method==='HEAD'||method==='GET'))return reply(200,method==='HEAD'?null:'User-agent: *\nDisallow: /\n',{'Content-Type':'text/plain; charset=utf-8'});
 const kind=traps.get(url.pathname);
 if(!kind||url.search||!['GET','HEAD'].includes(method))return reply(404);
 // A fixed event only. No URL, headers, address, request body, or attacker text.
 try{if((await env.CANARY_LOG_LIMIT.limit({key:'synthetic-canary-event'})).success)console.info('isolated_canary_event',kind);}catch{}
 return reply(403,method==='HEAD'?null:'{"status":"restricted"}',{'Content-Type':'application/json'});
}};
