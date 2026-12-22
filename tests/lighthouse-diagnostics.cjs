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

 // Report only a fixed category for the synthetic LCP. Never log a selector or text.
 const sections = [
   ['title', /family-hero-copy.*h1/], ['lead', /family-lead/],
   ['intro', /family-description/], ['entry', /family-entry-actions/],
   ['news', /home-news|home-latest-news|news-empty|portal-loading/], ['footer', /footer/],
   ['hero', /home-intro|family-welcome|family-hero|village|portal-signature/], ['navigation', /#hdr|\.brand|topline|mobile-dock|#nav|#greet/]
 ];
 function categoryOf(value) {
   if(!value || typeof value !== 'object')return;
   if(value.type==='node') {
     if (/^<img\b/i.test(value.snippet||'')) {
       if (/barham-emblem\.webp/.test(value.snippet)) return 'emblem';
       if (/news-|gallery/.test(value.selector||'') || /storage\/v1/.test(value.snippet)) return 'news-cover';
     }
     const known=sections.find(([,pattern])=>pattern.test(value.selector||''));
     if(known)return known[0];
     // Only expose a whitelisted HTML element type, never attributes or content.
     const tag=/^<(h[1-6]|div|svg|img|span|a|button|section|p|main|body|article|nav)\b/i.exec(value.snippet||'');
     return tag ? 'element-'+tag[1] : 'other';
   }
   for(const child of Object.values(value)){
     const result=categoryOf(child);
     if(result)return result;
   }
 }
 const lcpCategory=categoryOf(a['lcp-breakdown-insight']?.details)||categoryOf(a['largest-contentful-paint-element']?.details)||'unknown';
 console.log('Public LCP category:',lcpCategory);
