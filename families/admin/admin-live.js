(()=>{'use strict';const $=id=>document.getElementById(id);
// Do not initialize session access or administrative actions in an embedded page.
if(window.top!==window.self){$('admin-content').hidden=true;$('gate').textContent='افتح لوحة الإدارة مباشرةً في نافذة مستقلة.';$('gate-actions').hidden=true;return;}

const db=window.supabase?.createClient('https://vfxxghfmkmgdqrczeowx.supabase.co','sb_publishable_-LW-iVjvk4hmvdzcR9jgYw_my4buOkw',{auth:{persistSession:true,autoRefreshToken:true,detectSessionInUrl:false}});
let allowed=false,busy=false,lastSummary=null,epoch=0,syncInFlight=false;
const num=n=>new Intl.NumberFormat('ar-EG').format(Number(n)||0);const date=v=>new Intl.DateTimeFormat('ar-PS',{dateStyle:'medium',timeStyle:'short',timeZone:'Asia/Gaza'}).format(new Date(v));
function status(text,err=false){const e=$('admin-message');e.textContent=text;e.classList.toggle('error',err);e.hidden=false;}
async function rpc(name,args={}){if(!db)throw Error('Unavailable');const {data,error}=await db.rpc(name,args);if(error)throw Object.assign(Error('Request failed'),{code:error.code});return data;}
function hideDetails(){ $('details').hidden=true;$('detail-rows').replaceChildren();$('hide-detail').hidden=true;$('detail-date').textContent=''; }
function deny(message){hideDetails();epoch++;allowed=false;lastSummary=null;$('admin-content').hidden=true;$('gate').hidden=false;$('gate').textContent=message;$('gate-actions').hidden=false;$('report-rows').replaceChildren();for(const id of ['registered','persons'])$(id).textContent='—';}
function rows(s){return [['الأسر المسجلة',Number(s.registered)],['إجمالي أفراد الأسر المسجلة',Number(s.persons)]];}
function paint(s){lastSummary=s;const hint=$('sync-hint');if(hint)hint.textContent='آخر مزامنة: '+date(Date.now())+' • تحديث تلقائي كل ٣٠ ثانية';for(const id of ['registered','persons'])$(id).textContent=num(s[id]);$('registration-open').checked=s.registration_open===true;$('updates-open').checked=s.updates_open===true;$('registration-status').textContent=s.registration_open?'مفتوح':'مغلق';$('updates-status').textContent=s.updates_open?'مفتوح':'مغلق';$('report-date').textContent='تاريخ إعداد التقرير: '+date(Date.now());const target=$('report-rows');target.replaceChildren();for(const [label,n] of rows(s)){const tr=target.insertRow();tr.insertCell().textContent=label;tr.insertCell().textContent=num(n);}}
function setBusy(value){busy=value;for(const e of $('admin-content').querySelectorAll('button,input'))e.disabled=busy||!allowed;}
async function verify(){hideDetails();const e=++epoch;try{if(await rpc('family_is_admin')!==true){if(e===epoch)deny('الدخول متاح للمشرف المخوّل فقط بعد التحقق الثنائي.');return;}const s=await rpc('family_identity_admin_summary');if(e!==epoch)return;if(!s)throw Error('Unavailable');allowed=true;paint(s);$('gate').hidden=true;$('gate-actions').hidden=true;$('admin-content').hidden=false;setBusy(false);}catch(_){if(e===epoch)deny('تعذر التحقق من جلسة المشرف. سجل الدخول ثم أعد المحاولة.');}}
async function refresh(){hideDetails();const e=epoch;const s=await rpc('family_identity_admin_summary');if(!s||!allowed||e!==epoch)throw Error('Session changed');paint(s);return s;}
function hasDraft(){return !lastSummary||$('registration-open').checked!==(lastSummary.registration_open===true)||$('updates-open').checked!==(lastSummary.updates_open===true);}
async function autoSync(){if(!allowed||busy||syncInFlight||document.hidden||!$('details').hidden||hasDraft())return;const e=epoch;syncInFlight=true;try{const s=await rpc('family_identity_admin_summary');if(allowed&&e===epoch&&!busy&&!document.hidden&&!hasDraft())paint(s);}catch(_){if(allowed&&e===epoch&&!busy){status('تعذر مزامنة الإحصاءات؛ أعد المحاولة.',true);if(_?.code==='42501'||_?.code==='PGRST301'||_?.code==='P0001')deny('تعذر التحقق من صلاحية الإدارة.');}}finally{syncInFlight=false;}}
async function run(fn){if(!allowed||busy)return;epoch++;setBusy(true);const e=epoch;try{await fn(e);}catch(_){if(e!==epoch)return;if(_?.code==='42501'||_?.code==='PGRST301'||_?.code==='P0001')deny('تعذر التحقق من صلاحية الإدارة.');else status('تعذر تأكيد العملية من الخادم. حدّث الإحصاءات للتحقق قبل إعادة الحفظ.',true);}finally{setBusy(false);}}
$('retry').onclick=verify;$('refresh-admin').onclick=()=>run(async()=>{await refresh();status('تم تحديث الإحصاءات.');});
$('save-settings').onclick=()=>run(async()=>{const p_registration=$('registration-open').checked,p_updates=$('updates-open').checked;await rpc('family_identity_admin_settings',{p_registration,p_updates});const s=await refresh();if(s.registration_open!==p_registration||s.updates_open!==p_updates)throw Error('State mismatch');status('تم حفظ الإعدادات والتحقق منها في قاعدة البيانات.');});
$('close-all').onclick=()=>run(async()=>{await rpc('family_identity_admin_settings',{p_registration:false,p_updates:false});const s=await refresh();if(s.registration_open!==false||s.updates_open!==false)throw Error('State mismatch');status('تم إغلاق التسجيل والتحديث على الخادم.');});
function cleanSnapshot(r){
 if(!r||!Array.isArray(r.records)||!Number.isSafeInteger(r.registered)||r.registered!==r.records.length||!Number.isSafeInteger(r.persons)||r.records.some(x=>!Number.isInteger(x.persons)||x.persons<1||x.persons>50||!/^\*{5}[0-9]{4}$/.test(x.identity)||!/^\*{6}[0-9]{4}$/.test(x.phone)||typeof x.name!=='string'||typeof x.area!=='string'||!Number.isFinite(Date.parse(x.created_at))||!Number.isFinite(Date.parse(x.updated_at)))||r.records.reduce((a,x)=>a+x.persons,0)!==r.persons||!Number.isFinite(Date.parse(r.generated_at)))throw Error('Invalid report');
 return r;
}
async function snapshot(){const e=epoch,r=cleanSnapshot(await rpc('family_identity_admin_report'));if(!allowed||e!==epoch)throw Error('Session changed');return r;}
function detailRows(r){return r.records.map((x,i)=>[i+1,x.name,x.identity,x.phone,x.area,x.persons,date(x.created_at),date(x.updated_at)]);}
function showReport(r){
 const target=$('detail-rows');target.replaceChildren();
 for(const values of detailRows(r)){const tr=target.insertRow();for(const value of values)tr.insertCell().textContent=String(value);}
 $('detail-date').textContent='تاريخ إعداد الكشف: '+date(r.generated_at);$('sync-hint').textContent='لقطة كشف الأسر: '+date(r.generated_at)+' • أخفِ الكشف لاستئناف التحديث التلقائي';
 $('report-date').textContent='تاريخ إعداد التقرير: '+date(r.generated_at);
 $('registered').textContent=num(r.registered);$('persons').textContent=num(r.persons);
 const summary=$('report-rows');summary.replaceChildren();for(const [label,n] of rows(r)){const tr=summary.insertRow();tr.insertCell().textContent=label;tr.insertCell().textContent=num(n);}
 $('detail-empty').hidden=r.records.length!==0;$('details').hidden=false;$('hide-detail').hidden=false;
}
$('load-detail').onclick=()=>run(async()=>{showReport(await snapshot());status('تم تحميل كشف الأسر والتحقق من تطابق الأعداد.');});
$('hide-detail').onclick=hideDetails;
$('xlsx').onclick=()=>run(async()=>{const r=await snapshot();const bytes=window.ReliefReport.buildDetailed(detailRows(r),r.registered,r.persons,date(r.generated_at));const url=URL.createObjectURL(new Blob([bytes],{type:'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'}));const a=document.createElement('a');a.href=url;a.download='albarham-family-register-'+new Date(r.generated_at).toISOString().slice(0,10)+'.xlsx';a.click();setTimeout(()=>URL.revokeObjectURL(url),30000);status('تم تجهيز كشف Excel التفصيلي. احفظه في مكان آمن.');});
$('pdf').onclick=()=>run(async()=>{showReport(await snapshot());window.print();});
window.addEventListener('pagehide',hideDetails);
if(db)db.auth.onAuthStateChange(event=>{if(event==='SIGNED_OUT')deny('انتهت الجلسة. سجل الدخول مجددًا.');});window.addEventListener('pageshow',event=>{if(event.persisted)verify();});document.addEventListener('visibilitychange',()=>{if(!document.hidden)autoSync();});window.setInterval(autoSync,30000);verify();
})();