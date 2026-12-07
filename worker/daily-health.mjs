// Read-only, bounded daily operational checks. No login, private data retrieval,
// arbitrary URLs, brute force, database writes or public report endpoint.
import {deliverDailyReport} from "./atomic-edge.mjs";
export const DAILY_CRON="0 16 * * *";
const PUBLIC="https://barham-ps.github.io";
const EDGE="https://barham-ps-github-io.m0had-b0rh0m.workers.dev";
const PAGES_MIRROR="https://barham-ps.pages.dev";
const PAGES=[
  ["/","الرئيسية"],["/about/","عن الموقع"],["/history/","التاريخ"],
  ["/news/","الأخبار"],["/membership/","العضوية"],["/verify/","التحقق"],
  ["/trust/","مركز الثقة"],["/genealogy/","شجرة العائلة"],["/martyrs/","الذاكرة"],
  ["/en/","النسخة الإنجليزية"],["/families/","العائلات"]
];
const FILES=[
  ["/portal.js","سكريبت الموقع",/javascript/],
  ["/security-config.js","إعدادات الأمان",/javascript/],
  ["/atomic-guard.js","حارس ATOMIC",/javascript/],
  ["/sw.js","عامل الخدمة",/javascript/],
  ["/portal.css","التنسيقات",/text\/css/]
];
const SAFE_HEADERS={
  csp:"content-security-policy",hsts:"strict-transport-security",frame:"x-frame-options",
  mime:"x-content-type-options",referrer:"referrer-policy",permissions:"permissions-policy",
  coop:"cross-origin-opener-policy",corp:"cross-origin-resource-policy",
  report:"content-security-policy-report-only",cache:"cache-control",atomic:"x-atomic-shield"
};
function evidence(response){
  const result={status:response.status,headers:response.headers};
  // Even on unexpected response types, do not read or retain body content.
  response.body?.cancel().catch(()=>{});
  return result;
}
async function publicProbe(path,fetcher,origin=PUBLIC){
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),8000);
  try{
    return evidence(await fetcher(origin+path,{method:"HEAD",redirect:"manual",signal:controller.signal,
      headers:{"User-Agent":"PortalDailyHealth/1.0","Cache-Control":"no-cache"}}));
  }catch{return null;}finally{clearTimeout(timer);}
}
async function edgeProbe(probe,path,method="HEAD",extraHeaders={}){
  try{
    return evidence(await probe(new Request(EDGE+path,{method,headers:{
      "User-Agent":"PortalDailyHealth/1.0","CF-Connecting-IP":"daily-health-check",
      "Cache-Control":"no-cache",...extraHeaders}})));
  }catch{return null;}
}
const status=(r,s)=>r?.status===s;
const header=(r,name)=>r?.headers.get(name)||"";
function item(label,pass){return {label,pass:Boolean(pass)};}
function htmlOk(r){return status(r,200)&&/text\/html/i.test(header(r,"content-type"));}
async function batch(values,fn){
  const results=[];
  // Cloudflare limits simultaneous open connections: probe in batches of at most four.
  for(let i=0;i<values.length;i+=4)results.push(...await Promise.all(values.slice(i,i+4).map(fn)));
  return results;
}
export async function collectDailyChecks(env,probe,fetcher=fetch){
  const checks=[];
  const publicResults=await batch(PAGES,async([path,label])=>
    item("الموقع العام / "+label,htmlOk(await publicProbe(path,fetcher))));
  checks.push(...publicResults);
  checks.push(...await batch(FILES,async([path,label,type])=>{
    const r=await publicProbe(path,fetcher);
    return item("ملفات التشغيل / "+label,status(r,200)&&type.test(header(r,"content-type")));
  }));
  const mirror=await publicProbe("/",fetcher,PAGES_MIRROR);
  checks.push(item("نسخة Cloudflare Pages / الرئيسية",htmlOk(mirror)));
  checks.push(item("نسخة Cloudflare Pages / الترويسات الأمنية",status(mirror,200)&&/object-src 'none'/.test(header(mirror,"content-security-policy"))&&/frame-ancestors 'none'/.test(header(mirror,"content-security-policy"))&&Number(/max-age\s*=\s*(\d+)/i.exec(header(mirror,"strict-transport-security"))?.[1]||0)>=31536000&&header(mirror,"x-frame-options")==="DENY"&&header(mirror,"x-content-type-options")==="nosniff"&&header(mirror,"referrer-policy")==="no-referrer"&&Boolean(header(mirror,"permissions-policy"))&&header(mirror,"cross-origin-opener-policy")==="same-origin"&&header(mirror,"cross-origin-resource-policy")==="same-origin"));
  const root=await edgeProbe(probe,"/");
  const h=k=>header(root,SAFE_HEADERS[k]);
  checks.push(item("نسخة Cloudflare / الرئيسية (داخلي)",htmlOk(root)));
  checks.push(item("سياسة المحتوى CSP",status(root,200)&&/default-src '(?:none|self)'/.test(h("csp"))&&/object-src 'none'/.test(h("csp"))&&/frame-ancestors 'none'/.test(h("csp"))));
  checks.push(item("إلزام التشفير HSTS",status(root,200)&&Number(/max-age\s*=\s*(\d+)/i.exec(h("hsts"))?.[1]||0)>=31536000));
  checks.push(item("منع التأطير Clickjacking",h("frame").toUpperCase()==="DENY"));
  checks.push(item("منع تخمين أنواع الملفات MIME",h("mime").toLowerCase()==="nosniff"));
  checks.push(item("خصوصية مصدر الزيارات",h("referrer").toLowerCase()==="no-referrer"));
  checks.push(item("منع الكاميرا والميكروفون والموقع",["camera","microphone","geolocation"].every(k=>new RegExp("(?:^|,)[ ]*"+k+"=\\(\\)").test(h("permissions")))));
  checks.push(item("عزل المصادر COOP / CORP",h("coop")==="same-origin"&&h("corp")==="same-origin"));
  checks.push(item("سياسة الإبلاغ CSP",h("report").includes("report-uri /__security/csp")));
  checks.push(item("منع تخزين الصفحة الرئيسية",/\bno-store\b/i.test(h("cache"))));
  checks.push(item("تفعيل درع ATOMIC",h("atomic")==="ACTIVE"));
  // Internal guard probes never emit real incident alerts. All paths fixed in source.
  const fw=await edgeProbe(probe,"/security-firewall-check","GET");
  checks.push(item("جاهزية جدار الحماية",status(fw,204)&&header(fw,"x-family-guard")==="active"));
  const decoy=await edgeProbe(probe,"/__security/canary","GET");
  checks.push(item("صدّ محاولة تجريبية (داخلي)",status(decoy,403)&&header(decoy,"x-atomic-shield")==="ENGAGED"&&Boolean(header(decoy,"x-atomic-trace"))));
  const secret=await edgeProbe(probe,"/.env");
  const repo=await edgeProbe(probe,"/.git/config");
  checks.push(item("حجب المسارات الحساسة (داخلي)",status(secret,404)&&status(repo,404)&&header(secret,"x-family-guard")==="path-blocked"&&header(repo,"x-family-guard")==="path-blocked"));
  const method=await edgeProbe(probe,"/security-firewall-check","PUT");
  checks.push(item("رفض طرق HTTP المحظورة",status(method,405)&&header(method,"x-family-guard")==="method-blocked"));
  const csp=await edgeProbe(probe,"/__security/csp","GET");
  checks.push(item("حماية مستقبِل بلاغات CSP",status(csp,405)&&header(csp,"x-family-guard")==="report-method"));
  try{
    const limits=await Promise.all([env.ABUSE_LIMIT.limit({key:"daily-health-binding"}),env.ATOMIC_ALERT_LIMIT.limit({key:"daily-health-binding"})]);
    checks.push(item("جاهزية محددات المعدل للحماية والتنبيه",limits.every(r=>r.success===true)));
  }catch{checks.push(item("جاهزية محددات المعدل للحماية والتنبيه",false));}
  return checks;
}
export function renderDailyReport(checks,scheduledTime){
  const date=new Date(scheduledTime);
  const time=new Intl.DateTimeFormat("ar-PS",{timeZone:"Asia/Hebron",dateStyle:"full",timeStyle:"short"}).format(date);
  const passed=checks.filter(c=>c.pass).length,failed=checks.length-passed;
  return [
    "🛡️ التقرير الأمني اليومي — بوابة آل برهم",
    "📅 "+time,
    "🌐 barham-ps.github.io",
    "",
    ...checks.map(c=>c.label+" — "+(c.pass?"✅ نجاح":"❌ فشل")),
    "",
    "النتيجة: "+(failed?"❌ فشل — توجد بنود تحتاج مراجعة":"✅ نجاح — اجتازت جميع البنود المفحوصة"),
    "✅ نجاح: "+passed+" | ❌ فشل: "+failed+" | الإجمالي: "+checks.length,
    "",
    "فحص تشغيلي للصفحات العامة والضوابط الداخلية، وليس ضمانًا ضد كل الثغرات.",
    "التنبيهات الأمنية الفورية مستمرة بصورة مستقلة."
  ].join("\n");
}
export async function runScheduledDailyReport(env,probe,scheduledTime,fetcher=fetch){
  const trace=crypto.randomUUID();
  let checks;
  try{checks=await collectDailyChecks(env,probe,fetcher);}
  catch{checks=[item("اكتمال الفحص اليومي",false)];}
  const report=renderDailyReport(checks,scheduledTime);
  const failed=checks.filter(c=>!c.pass).length;
  console.info("daily_health_result",checks.length,failed,trace);
  const result=await deliverDailyReport(env,report,trace,fetcher);
  if(result!=="delivered")throw Error("daily_report_delivery_failed");
  return {checks,report,result,trace};
}
