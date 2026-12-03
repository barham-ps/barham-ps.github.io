'use strict';
const r=require(process.argv[2]);
const a=r.audits;
// Only public synthetic lab data: omit URLs, snippets and resource names.
const out={};
for(const id of ['first-contentful-paint','largest-contentful-paint','cumulative-layout-shift','total-blocking-time','render-blocking-insight','render-blocking-resources','lcp-breakdown-insight','unused-javascript','unused-css-rules','layout-shifts']){
 const q=a[id];if(!q)continue;out[id]={score:q.score,value:q.numericValue??null,unit:q.numericUnit??null,display:q.displayValue??null,itemCount:q.details?.items?.length??0};
}
console.log('Public homepage lab diagnostics:',JSON.stringify(out,null,2));

// Report which public accessibility checks failed, without node HTML, URLs or content.
const accessibility=(r.categories.accessibility.auditRefs||[]).filter(x=>x.weight>0&&a[x.id]?.score!==null&&a[x.id]?.score<1).map(x=>({id:x.id,score:a[x.id].score,items:a[x.id].details?.items?.length||0,selectors:x.id==='aria-allowed-attr'?(a[x.id].details?.items||[]).map(item=>({selector:item.node?.selector||'unknown',attributes:item.node?.selector==='html'?String(item.node?.snippet||'').match(/aria-[\\w-]+(?:=[^\\s>]+)?/g)||[]:[],explanation:String(item.node?.explanation||'').slice(0,500)})):undefined}));
console.log('Accessibility audit failures:',JSON.stringify(accessibility));
