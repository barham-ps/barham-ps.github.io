"use strict";
const fs=require("node:fs");
const path=require("node:path");
const {spawnSync}=require("node:child_process");
const root=path.resolve("dist");
function walk(dir){return fs.readdirSync(dir,{withFileTypes:true}).flatMap(e=>e.isDirectory()?walk(path.join(dir,e.name)):e.name.endsWith(".html")?[path.join(dir,e.name)]:[]);}
const pages=walk(root).sort();
if(!pages.length)throw Error("No published HTML pages");
let failures=0;
for(const [i,file] of pages.entries()){
 const relative=path.relative(root,file).split(path.sep).map(encodeURIComponent).join("/");
 const url="http://127.0.0.1:8766/"+relative;
 const out="/tmp/portal-lighthouse/"+i+".json";
 const run=spawnSync(process.execPath,["node_modules/lighthouse/cli/index.js",url,"--chrome-flags=--headless --no-sandbox","--output=json","--output-path="+out,"--quiet","--blocked-url-patterns=*.supabase.co/*","--blocked-url-patterns=challenges.cloudflare.com/*"],{stdio:"inherit",timeout:90000});
 if(run.status!==0||!fs.existsSync(out)){console.error("Audit failed:",relative);failures++;continue;}
 const r=JSON.parse(fs.readFileSync(out,"utf8"));
 const scores=Object.fromEntries(Object.entries(r.categories).map(([k,v])=>[k,v.score]));
 const accessibility=(r.categories.accessibility?.auditRefs||[]).map(a=>({id:a.id,score:r.audits[a.id]?.score})).filter(a=>a.score!==null&&a.score!==undefined&&a.score<1);
 console.log(JSON.stringify({page:relative,accessibilityFindings:accessibility}));
 console.log(JSON.stringify({page:relative,scores,lcp:r.audits["largest-contentful-paint"]?.numericValue,cls:r.audits["cumulative-layout-shift"]?.numericValue}));
 if(r.runtimeError||scores.accessibility==null||scores.performance==null)failures++;
 if(scores.accessibility<0.95||scores.performance<0.95)console.warn("Target not met:",relative);
}
if(failures)process.exitCode=1;
