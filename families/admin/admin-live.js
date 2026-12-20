(()=>{'use strict';
const $=id=>document.getElementById(id);
if(window.top!==window.self){$('gate').textContent='افتح لوحة الإدارة في نافذة مستقلة.';return;}
const db=window.supabase?.createClient('https://vfxxghfmkmgdqrczeowx.supabase.co','sb_publishable_-LW-iVjvk4hmvdzcR9jgYw_my4buOkw',{global:{fetch:window.FAMILY_SECURITY_CONFIG.apiFetch},auth:{persistSession:true,autoRefreshToken:true,detectSessionInUrl:false}});
let revealIdentifiers=false, maskTimer, detailTimer, currentUser=null, verifyOnReturn=false;
const REVEAL_MS=60000, DETAIL_IDLE_MS=300000;
// Keep a timer independent of the background summary refresh. Never leave
// clear identifiers on screen just because the operator is still active.
function setIdentifiers(visible){
 clearTimeout(maskTimer);
 revealIdentifiers=visible;
 $('toggle-identifiers').textContent=visible?'إخفاء أرقام الهوية والجوال':'إظهار أرقام الهوية والجوال';
 $('toggle-identifiers').setAttribute('aria-pressed',String(visible));
 if(visible)maskTimer=setTimeout(()=>{if(report)setIdentifiers(false);},REVEAL_MS);
 if(selected)$('person-label').textContent=selected.name+' • '+masked(selected.identity);
 if(report)render();
}
function renewDetailTimer(){
 clearTimeout(detailTimer);
 if(!report)return;
 detailTimer=setTimeout(()=>{
  if(!report)return;
  hideDetails();
  status('أُغلق كشف الأسر بعد ٥ دقائق من عدم النشاط. افتحه مجددًا عند الحاجة.');
 },DETAIL_IDLE_MS);
}
for(const event of ['pointerdown','keydown','input','wheel','touchmove']){
 document.addEventListener(event,e=>{if(report&&e.isTrusted&&!document.hidden)renewDetailTimer();},{passive:true});
}
const masked=v=>revealIdentifiers?String(v):'•••••'+String(v).slice(-4);
let allowed=false,busy=false,epoch=0,summary=null,report=null,selected=null,syncing=false,secretTimer,institutions=[];
const counters=['registered','persons','verified','pending','today','needs'];
const names=['الغذاء','مياه الشرب','الإيواء','الملابس','الدعم النقدي','النظافة','التعليم'];
const labels={pending:'قيد المراجعة',verified:'معتمدة',review:'تحتاج متابعة'};
const num=n=>new Intl.NumberFormat('ar-EG').format(n);
const date=v=>new Intl.DateTimeFormat('ar-PS',{dateStyle:'medium',timeStyle:'short',timeZone:'Asia/Gaza'}).format(new Date(v));
const documentRef=(generated,kind='REG')=>'AB-'+kind+'-'+new Date(generated).toISOString().replace(/[-:TZ.]/g,'');
const needs=m=>names.filter((_,i)=>m&(1<<i)).join('، ')||'—';
const rows=s=>[['الأسر المسجلة',s.registered],['إجمالي الأفراد',s.persons],['الأسر المعتمدة',s.verified],['تحتاج المراجعة',s.pending],['مسجلة أو محدثة اليوم',s.today],['أسر لديها احتياجات',s.needs],...(Number.isInteger(s.camp_count)?[['مخيم • صفوف واردة للمراجعة',s.camp_count]]:[])];
function status(s,err=false){const el=$('admin-message');el.textContent=s;el.classList.toggle('error',err);el.hidden=false;}
async function rpc(n,a={}){if(!db)throw Error('Unavailable');const {data,error}=await db.rpc(n,a);if(error)throw Object.assign(Error('Request failed'),{code:error.code});return data;}
function hideReset(){clearTimeout(secretTimer);$('reset-value').textContent='';$('reset-secret').hidden=true;}
function closeEditor(){selected=null;hideReset();$('record-editor').hidden=true;$('correction-form').reset();$('person-label').textContent='';}
function hideDetails(){clearCamp();clearTimeout(detailTimer);report=null;setIdentifiers(false);$('needs-distribution').textContent='';$('report-reference').hidden=true;$('report-reference').textContent='';$('report-certification').hidden=true;closeEditor();$('details').hidden=true;$('detail-rows').replaceChildren();$('hide-detail').hidden=true;$('detail-date').textContent='';$('registry-search').value='';$('registry-filter').value='';}
function wipe(){
 $('gmail-subject').value=$('gmail-subject').defaultValue||'';
 $('admin-message').hidden=true;$('admin-message').textContent='';
 $('registration-open').checked=$('updates-open').checked=false;
 for(const id of ['intake-count','sync-hint','report-date','registration-status','updates-status'])$(id).textContent='—';
 resetMail();institutions=[];$('institution-select').value='';$('institution-select').replaceChildren();$('institution-info').textContent='اختر مؤسسة موثقة.';hideDetails();$('activity-panel').hidden=true;$('activity-rows').replaceChildren();$('outreach-message').value='';$('org-name').value='';$('org-email').value='';}
function deny(s){epoch++;allowed=false;summary=null;wipe();$('admin-content').hidden=true;$('gate').hidden=false;$('gate').textContent=s;$('gate-actions').hidden=false;$('report-rows').replaceChildren();counters.forEach(id=>$(id).textContent='—');}
function checkedSummary(s){if(!s||!Number.isSafeInteger(s.camp_count)||s.camp_count<0||counters.some(k=>!Number.isSafeInteger(s[k])||s[k]<0)||s.verified+s.pending!==s.registered||typeof s.registration_open!=='boolean'||typeof s.updates_open!=='boolean')throw Error('Invalid summary');return s;}
function paint(s){summary=checkedSummary(s);$('intake-count').textContent=num(s.camp_count);counters.forEach(id=>$(id).textContent=num(s[id]));$('registration-open').checked=s.registration_open;$('updates-open').checked=s.updates_open;$('registration-status').textContent=s.registration_open?'مفتوح':'مغلق';$('updates-status').textContent=s.updates_open?'مفتوح':'مغلق';$('sync-hint').textContent='آخر مزامنة: '+date(Date.now());$('report-date').textContent='تاريخ إعداد التقرير: '+date(Date.now());const target=$('report-rows');target.replaceChildren();for(const [label,n] of rows(s)){const tr=target.insertRow();tr.insertCell().textContent=label;tr.insertCell().textContent=num(n);}}
function setBusy(v){busy=v;for(const el of $('admin-content').querySelectorAll('button,input,select,textarea'))el.disabled=v||!allowed||el.hasAttribute('data-permanent-disabled');}
function hasDraft(){return !summary||$('registration-open').checked!==summary.registration_open||$('updates-open').checked!==summary.updates_open;}
async function verify(){
 if(document.hidden){verifyOnReturn=true;return;}
 verifyOnReturn=false;
 const e=++epoch;
 try{
  if(await rpc('family_is_admin')!==true)throw Error('Unauthorized');
  if(e!==epoch||document.hidden)return;
  const s=await rpc('family_identity_admin_summary');
  if(e!==epoch||document.hidden)return;
  paint(s);
  allowed=true;
  $('gate').hidden=$('gate-actions').hidden=true;
  $('admin-content').hidden=false;
  setBusy(false);
  void restoreMail();
 }catch{
  if(e===epoch)deny('تعذر التحقق من صلاحية المشرف. سجل الدخول بالتحقق الثنائي ثم أعد المحاولة.');
 }
}
async function fresh(e=epoch){const s=checkedSummary(await rpc('family_identity_admin_summary'));if(!allowed||e!==epoch||document.hidden)throw Error('Session changed');return s;}
async function run(f){if(!allowed||busy||document.hidden)return;const e=++epoch;setBusy(true);try{await f(e);}catch(err){if(e!==epoch)return;if(err.code==='PIN_CANCEL'){status('أُلغي التصدير أو لم يُعتمد الرقم السري.',true);return;}if(['42501','PGRST301'].includes(err.code))deny('انتهت صلاحية الإدارة.');else if(err.code==='PT403'){hideDetails();status('يلزم تأكيد حديث برمز تطبيق المصادقة والرقم السري عند التصدير. أعد المحاولة.',true);}else status('تعذر تأكيد العملية. راجع الاتصال والبيانات.',true);}finally{if(e===epoch||!allowed)setBusy(false);}}
async function autoSync(){if(!allowed||busy||syncing||document.hidden||report||hasDraft())return;const e=epoch;syncing=true;try{const s=await fresh(e);if(!busy&&!hasDraft()&&!report)paint(s);}catch(err){if(e===epoch&&['42501','PGRST301'].includes(err.code))deny('انتهت صلاحية الإدارة.');}finally{syncing=false;}}
$('retry').onclick=verify;
$('refresh-admin').onclick=()=>run(async e=>{hideDetails();paint(await fresh(e));status('تم تحديث الإحصاءات.');});
async function settings(e,p_registration,p_updates){await rpc('family_identity_admin_settings',{p_registration,p_updates});const s=await fresh(e);if(s.registration_open!==p_registration||s.updates_open!==p_updates)throw Error('Mismatch');hideDetails();paint(s);status('تم حفظ حالة الخدمة.');}
$('save-settings').onclick=()=>run(e=>settings(e,$('registration-open').checked,$('updates-open').checked));
$('close-all').onclick=()=>{if(window.confirm('هل تريد إيقاف التسجيل والتحديث لجميع الأسر؟'))run(e=>settings(e,false,false));};
function validCamp(data){
 return Array.isArray(data)&&data.every(x=>x&&Number.isInteger(x.row)&&[x.name,x.identity,x.phone].every(v=>typeof v==='string')&&/^\d+$/.test(x.identity)&&/^\d+$/.test(x.phone));
}
function validReport(r){if(!r||!validCamp(r.camp)||!Array.isArray(r.records)||!Number.isSafeInteger(r.registered)||r.registered!==r.records.length||!Number.isSafeInteger(r.persons)||r.records.reduce((a,x)=>a+x.persons,0)!==r.persons||!Number.isFinite(Date.parse(r.generated_at))||r.records.some(x=>!Number.isInteger(x.persons)||x.persons<1||x.persons>50||!/^\d{9}$/.test(x.identity)||!/^05[69]\d{7}$/.test(x.phone)||! /^[a-f0-9]{64}$/.test(x.ref)||typeof x.name!=='string'||typeof x.area!=='string'||!Number.isFinite(Date.parse(x.created_at))||!Number.isFinite(Date.parse(x.updated_at))||!Number.isInteger(x.needs_mask)||x.needs_mask<0||x.needs_mask>127||!Object.hasOwn(labels,x.review_status)))throw Error('Invalid report');return r;}
// A short MFA window is only a UX precheck. The database independently enforces
// signed AMR time, active administrator session and the server-side breaker.
function freshTotp(level,now=Math.floor(Date.now()/1000)){
 return level?.currentLevel==='aal2'&&Array.isArray(level.currentAuthenticationMethods)&&level.currentAuthenticationMethods.some(m=>m?.method==='totp'&&Number.isSafeInteger(m.timestamp)&&m.timestamp>=now-270&&m.timestamp<=now+30);
}
async function requireExportMfa(e){
 const current=()=>allowed&&e===epoch&&!document.hidden;
 if(!current())throw Error('Session changed');
 let result=await db.auth.mfa.getAuthenticatorAssuranceLevel();
 if(result.error||!current())throw Error('MFA unavailable');
 if(freshTotp(result.data))return;
 const factors=await db.auth.mfa.listFactors();
 if(factors.error||!current())throw Error('MFA unavailable');
 const verified=(factors.data?.totp||[]).filter(f=>f.status==='verified'&&typeof f.id==='string');
 if(!verified.length)throw Object.assign(Error('MFA required'),{code:'PT403'});
 let factor=verified[0];
 if(verified.length>1){
  const pick=window.prompt('اختر رقم تطبيق المصادقة المسجل (١ إلى '+verified.length+'):', '1');
  const index=Number(String(pick||'').replace(/[٠-٩]/g,d=>'٠١٢٣٤٥٦٧٨٩'.indexOf(d)))-1;
  if(!Number.isInteger(index)||!verified[index])throw Object.assign(Error('MFA cancelled'),{code:'PT403'});
  factor=verified[index];
 }
 const input=window.prompt('لحماية بيانات الأسر: أدخل رمز تطبيق المصادقة الحالي (٦ أرقام). لن يُخزَّن الرمز.');
 const code=String(input||'').trim().replace(/[٠-٩]/g,d=>'٠١٢٣٤٥٦٧٨٩'.indexOf(d));
 if(!/^[0-9]{6}$/.test(code)||!current())throw Object.assign(Error('MFA cancelled'),{code:'PT403'});
 const check=await db.auth.mfa.challengeAndVerify({factorId:factor.id,code});
 if(check.error||!current())throw Object.assign(Error('MFA verification failed'),{code:'PT403'});
 result=await db.auth.mfa.getAuthenticatorAssuranceLevel();
 if(result.error||!current()||!freshTotp(result.data))throw Object.assign(Error('MFA required'),{code:'PT403'});
}
async function pinFor(e,scope){const result=await window.AdminExportPin.confirm(db,scope,()=>allowed&&e===epoch&&!document.hidden,true);if(result!=='admin')throw Object.assign(Error('Export cancelled'),{code:'PIN_CANCEL'});}
async function snapshot(e,kind='view'){await requireExportMfa(e);if(kind!=='view')await pinFor(e,'relief_'+kind);const r=validReport(await rpc('family_identity_admin_private_report',{p_confirm:true,p_kind:kind}));if(!allowed||e!==epoch||document.hidden)throw Error('Session changed');return r;}
const details=r=>r.records.map((x,i)=>[i+1,x.name,x.identity,x.phone,x.area,x.persons,date(x.created_at),date(x.updated_at),needs(x.needs_mask),labels[x.review_status]]);
const statReport=r=>({camp_count:r.camp.length,registered:r.registered,persons:r.persons,verified:r.records.filter(x=>x.review_status==='verified').length,pending:r.records.filter(x=>x.review_status!=='verified').length,today:r.records.filter(x=>new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Gaza'}).format(new Date(x.updated_at))===new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Gaza'}).format(new Date(r.generated_at))).length,needs:r.records.filter(x=>x.needs_mask).length});
function render(){if(!report)return;renderCamp();const q=$('registry-search').value.trim().toLowerCase(),f=$('registry-filter').value,sort=$('registry-sort').value;let rr=report.records.filter(x=>(!f||x.review_status===f)&&(!q||[x.name,x.area,x.identity,x.phone].some(v=>v.toLowerCase().includes(q))));if(sort==='date')rr.sort((a,b)=>Date.parse(b.updated_at)-Date.parse(a.updated_at));else if(sort==='size')rr.sort((a,b)=>b.persons-a.persons);else rr.sort((a,b)=>a.name.localeCompare(b.name,'ar'));const target=$('detail-rows');target.replaceChildren();rr.forEach((x,i)=>{const tr=target.insertRow();for(const v of [i+1,x.name,masked(x.identity),masked(x.phone),x.area,x.persons,date(x.created_at),date(x.updated_at),needs(x.needs_mask),labels[x.review_status]])tr.insertCell().textContent=String(v);const td=tr.insertCell();td.className='no-print';const b=document.createElement('button');b.type='button';b.textContent='إدارة';b.onclick=()=>edit(x);td.append(b);});$('filter-info').textContent='عرض '+num(rr.length)+' من '+num(report.registered)+' أسرة';$('detail-empty').hidden=rr.length!==0;$('needs-distribution').textContent=names.map((label,i)=>label+': '+num(rr.filter(x=>x.needs_mask&(1<<i)).length)).join(' • ');}
function showReport(r){hideDetails();report=r;
 campRows=r.camp;
 $('intake-count').textContent=num(campRows.length);
 $('camp-load').hidden=true;
 $('camp-panel').hidden=false;
 renewDetailTimer();$('report-reference').textContent='مرجع الكشف: '+documentRef(r.generated_at);$('report-reference').hidden=false;$('report-certification').hidden=false;const s=statReport(r);counters.forEach(id=>$(id).textContent=num(s[id]));const target=$('report-rows');target.replaceChildren();for(const [l,n] of rows(s)){const tr=target.insertRow();tr.insertCell().textContent=l;tr.insertCell().textContent=num(n);}$('report-date').textContent='تاريخ إعداد التقرير: '+date(r.generated_at);$('detail-date').textContent='لقطة السجل: '+date(r.generated_at);$('sync-hint').textContent='لقطة السجل: '+date(r.generated_at)+' • أخفِ السجل لاستئناف المزامنة';$('details').hidden=$('hide-detail').hidden=false;render();}
function edit(x){if(!allowed||busy)return;closeEditor();selected=x;$('person-label').textContent=x.name+' • '+masked(x.identity);$('edit-name').value=x.name;$('edit-area').value=x.area;$('edit-size').value=x.persons;$('record-editor').hidden=false;$('record-editor').scrollIntoView({block:'nearest'});}
$('toggle-identifiers').onclick=()=>{if(!allowed||busy||!report||document.hidden)return;
 if(!revealIdentifiers&&!window.confirm('عرض أرقام الهوية والجوال كاملة لمدة دقيقة؟ تأكد من خصوصية الشاشة.'))return;
 closeEditor();setIdentifiers(!revealIdentifiers);};
function campIssues(row){
  const issues=[];
  if(!/^[0-9]{9}$/.test(row.identity))issues.push('طول الهوية');
  if(row.repeated_id)issues.push('هوية مكررة');
  if(row.repeated_phone)issues.push('جوال مشترك');
  if(row.registered_match)issues.push('تطابق مع السجل');
  return issues;
}
const intakeExport=r=>r.camp.map(x=>[x.row,x.name,x.identity,x.phone,campIssues(x).join(' • ')||'بانتظار المراجعة']);
let campRows=[];
function clearCamp(){if(report)report.camp=[];
 campRows=[];
 $('camp-body').replaceChildren();
 $('camp-panel').hidden=true;
 $('camp-info').textContent='';
 $('camp-search').value='';
 $('camp-filter').value='';
 $('camp-load').hidden=false;
}
function renderCamp(){
 if(!report||$('camp-panel').hidden)return;
 const q=$('camp-search').value.trim().replace(/[٠-٩]/g,c=>String(c.charCodeAt(0)-1632));
 const filter=$('camp-filter').value;
 const target=$('camp-body');
 target.replaceChildren();
 let count=0;
 for(const row of campRows){
  const issues=campIssues(row);
  if(filter==='check'&&!issues.length||filter==='match'&&!row.registered_match)continue;
  if(q&&![row.name,row.phone,row.identity].some(v=>v.includes(q)))continue;
  const tr=target.insertRow();
  for(const value of [num(row.row),row.name,masked(row.identity),masked(row.phone),issues.join(' • ')||'بانتظار المراجعة']){
   tr.insertCell().textContent=value;
  }
  count++;
 }
 $('camp-info').textContent='عرض '+num(count)+' من '+num(campRows.length)+' صفًا';
}
$('camp-search').oninput=renderCamp;
$('camp-filter').onchange=renderCamp;
$('camp-close').onclick=clearCamp;
$('camp-load').onclick=()=>{
 if(!report||!window.confirm('فتح ملحق مخيم السري للمراجعة الإدارية؟'))return;
 const active=report;
 run(async e=>{
  await requireExportMfa(e);
  if(report!==active||document.hidden||e!==epoch||!allowed)return;
  const data=await rpc('family_identity_admin_camp_view',{p_confirm:true});
  if(report!==active||document.hidden||e!==epoch||!allowed)return;
  if(!validCamp(data))throw Error('Invalid intake');
  campRows=data;
  $('camp-panel').hidden=false;
  $('camp-load').hidden=true;
  setIdentifiers(false);
  renewDetailTimer();
 });
};
$('registry-search').oninput=render;$('registry-filter').onchange=render;$('registry-sort').onchange=render;
$('load-detail').onclick=()=>{if(!window.confirm('عرض سجل الأسر وملحق مخيم بما فيهما أرقام الهوية والجوال؟'))return;run(async e=>{showReport(await snapshot(e));status('تم تحميل السجل. سيُغلق تلقائيًا بعد ٥ دقائق من عدم النشاط.');});};
$('hide-detail').onclick=hideDetails;$('cancel-edit').onclick=closeEditor;$('hide-reset').onclick=hideReset;
$('correction-form').onsubmit=ev=>{ev.preventDefault();if(!selected||!window.confirm('هل تم التحقق من التصحيح؟ سيعاد السجل إلى المراجعة.'))return;const p_ref=selected.ref,p_name=$('edit-name').value.trim(),p_area=$('edit-area').value.trim(),p_size=Number($('edit-size').value);run(async e=>{await rpc('family_identity_admin_correct',{p_ref,p_name,p_area,p_size});closeEditor();showReport(await snapshot(e));status('تم حفظ التصحيح.');});};
function review(p_status){if(!selected||!window.confirm(p_status==='verified'?'هل تحققت خارج النظام من ملكية الهوية وأهلية الأسرة؟':'إعادة السجل للمراجعة؟'))return;const p_ref=selected.ref;run(async e=>{await rpc('family_identity_admin_review',{p_ref,p_status});closeEditor();showReport(await snapshot(e));status('تم تحديث حالة الاعتماد.');});}
$('verify-family').onclick=()=>review('verified');$('review-family').onclick=()=>review('review');
$('reset-family').onclick=()=>{if(!selected||!window.confirm('أؤكد أنني تحققت مباشرة من ملكية الحساب، وسأسلم المفتاح لصاحبه فقط.'))return;const p_ref=selected.ref;run(async e=>{const t=await rpc('family_identity_admin_reset',{p_ref,p_verified:true});if(e!==epoch||document.hidden||!selected||selected.ref!==p_ref||! /^[a-f0-9]{48}$/.test(t))return;hideReset();$('reset-value').textContent=t;$('reset-secret').hidden=false;secretTimer=setTimeout(hideReset,60000);});};
function download(bytes,filename){const blob=bytes instanceof Blob?bytes:new Blob([bytes],{type:'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'});const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download=filename;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),60000);}
const stamp=()=>new Date().toISOString().slice(0,10);
$('xlsx').onclick=()=>{if(!window.confirm('يشمل التصدير سجل الأسر وملحق مخيم ويتضمن الأسماء وأرقام الهوية والجوال كاملة. احفظه في مكان آمن ولا تشاركه دون موافقات.'))return;run(async e=>{const r=await snapshot(e,'xlsx');if(e!==epoch||document.hidden)return;download(window.ReliefReport.buildDetailed(details(r),r.registered,r.persons,date(r.generated_at),rows(statReport(r)),documentRef(r.generated_at),intakeExport(r)),'albarham-full-register-'+stamp()+'.xlsx');status('تم تجهيز سجل Excel التفصيلي.');});};
$('summary-xlsx').onclick=()=>run(async e=>{await requireExportMfa(e);await pinFor(e,'relief_aggregate');const s=await fresh(e);await rpc('family_identity_admin_export_event',{p_kind:'aggregate'});if(e!==epoch||document.hidden)return;download(window.ReliefReport.build(rows(s),date(Date.now())),'albarham-statistics-'+stamp()+'.xlsx');status('تم تجهيز التقرير الإحصائي.');});
$('pdf').onclick=()=>{if(!window.confirm('تنزيل سجل الأسر وملحق مخيم بصيغة PDF بما فيه أرقام الهوية والجوال؟ احفظه في مكان آمن.'))return;run(async e=>{const r=await snapshot(e,'pdf');const active=()=>allowed&&e===epoch&&!document.hidden;const pdf=await window.ReliefReport.buildPdf(details(r),r.registered,r.persons,date(r.generated_at),documentRef(r.generated_at),active,intakeExport(r));if(!active())return;download(pdf,'albarham-full-register-'+stamp()+'.pdf');status('تم تجهيز ملف PDF للتنزيل المباشر.');});};
function draft(lang,s){const org=$('org-name').value.trim(),line='';return lang==='ar'?'السادة/ '+(org||'المؤسسة الإنسانية المحترمة')+'،\nتحية طيبة وبعد،\nنتواصل معكم باسم إدارة التكافل والاستجابة الإنسانية لآل برهم في بني سهيلا، قطاع غزة، لبحث فرص التنسيق وتقديم الدعم الإنساني للأسر وفق معايير الاستحقاق. '+line+'\nنرجو إفادتنا بإجراءات التعاون وقنوات التواصل الرسمية وآليات حماية البيانات. نلتزم بعدم مشاركة السجلات الشخصية دون موافقة وضمانات مناسبة.\nمع التقدير،\nإدارة التكافل والاستجابة الإنسانية – آل برهم':'Dear '+(org||'Humanitarian Organization')+',\nOn behalf of the Al Barham humanitarian coordination team in Bani Suheila, Gaza, we would welcome the opportunity to coordinate humanitarian assistance in accordance with eligibility criteria. '+line+'\nPlease advise on partnership procedures, official contact channels and data protection safeguards. Personal records will not be shared without appropriate consent and safeguards.\nKind regards,\nAl Barham Humanitarian Coordination Team';}
function prepare(lang){run(async e=>{const s=await fresh(e);await rpc('family_identity_admin_export_event',{p_kind:'outreach_draft'});if(e!==epoch||document.hidden)return;$('outreach-message').value=draft(lang,s);status('تم إعداد المسودة؛ لم تُرسل.');});}
$('draft-ar').onclick=()=>prepare('ar');$('draft-en').onclick=()=>prepare('en');
$('copy-draft').onclick=()=>{const msg=$('outreach-message').value;if(!msg.trim())return status('أنشئ مسودة أولًا.',true);navigator.clipboard.writeText(msg).then(()=>status('تم نسخ المسودة.')).catch(()=>status('حدد نص المسودة وانسخه يدويًا.',true));};
$('email-draft').onclick=()=>{const to=$('org-email').value.trim(),msg=$('outreach-message').value;if(!msg.trim()||! /^[^\s@?&#]+@[^\s@?&#]+\.[^\s@?&#]+$/.test(to))return status('أدخل بريد المؤسسة الصحيح وأنشئ رسالة.',true);window.location.href='mailto:'+encodeURIComponent(to)+'?subject='+encodeURIComponent('Humanitarian coordination | Al Barham')+'&body='+encodeURIComponent(msg);};
function currentInstitution(){return institutions.find(x=>x.id===$('institution-select').value&&x.active);}
function showInstitution(){const x=currentInstitution();$('institution-info').textContent=x?'المستلم: '+x.name+' • '+x.email+' • عدد الأسر ذات الموافقة السارية: '+num(x.consents):'اختر مؤسسة موثقة.';if(x){$('org-name').value=x.name;$('org-email').value=x.email;}}
async function loadInstitutions(e,selectId){const r=await rpc('family_identity_admin_institutions');if(e!==epoch||document.hidden)return;if(!Array.isArray(r))throw Error('Invalid');institutions=r;const target=$('institution-select'),before=selectId||target.value;target.replaceChildren();const blank=document.createElement('option');blank.value='';blank.textContent='اختر مؤسسة موثقة';target.append(blank);for(const x of r.filter(z=>z.active)){const o=document.createElement('option');o.value=x.id;o.textContent=x.name+' — '+x.email;target.append(o);}target.value=r.some(x=>x.active&&x.id===before)?before:'';showInstitution();paintMailRecipients();}
$('institution-select').onchange=showInstitution;
$('load-institution-list').onclick=()=>run(e=>loadInstitutions(e));
$('add-institution').onclick=()=>{const p_name=$('org-name').value.trim(),p_email=$('org-email').value.trim().toLowerCase();if(p_name.length<2||! /^[^\s@?&#]+@[^\s@?&#]+\.[^\s@?&#]+$/.test(p_email))return status('أدخل اسم المؤسسة وبريدها الرسمي.',true);if(!window.confirm('أؤكد أنني تحققت من هوية المؤسسة وقناة الاستلام الرسمية، وأن غرض المشاركة هو التحقق الإغاثي.'))return;run(async e=>{const id=await rpc('family_identity_admin_add_institution',{p_name,p_email,p_verified:true});if(e!==epoch||document.hidden)return;await loadInstitutions(e,id);status('أضيفت المؤسسة. يمكن للأسر الآن الموافقة على مشاركة سجلاتها معها.');});};
$('disable-institution').onclick=()=>{const x=currentInstitution();if(!x||!window.confirm('إيقاف أي تصدير لاحق لهذه المؤسسة؟'))return;run(async e=>{await rpc('family_identity_admin_disable_institution',{p_id:x.id});if(e!==epoch||document.hidden)return;await loadInstitutions(e);status('تم إيقاف المشاركة مع المؤسسة.');});};
function validInstitutionReport(r,x){if(!r||r.institution!==x.name||r.email!==x.email||!Number.isSafeInteger(r.registered)||!Number.isSafeInteger(r.persons)||!Array.isArray(r.records)||r.records.length!==r.registered||!Number.isFinite(Date.parse(r.generated_at))||r.records.reduce((n,z)=>n+z.persons,0)!==r.persons||r.records.some(z=>typeof z.name!=='string'||typeof z.area!=='string'||! /^\d{9}$/.test(z.identity)||! /^05[69]\d{7}$/.test(z.phone)||!Number.isInteger(z.persons)||z.persons<1||z.persons>50||!Number.isInteger(z.needs_mask)||z.needs_mask<0||z.needs_mask>127||!Object.hasOwn(labels,z.review_status)||![z.created_at,z.updated_at,z.agreed_at].every(v=>Number.isFinite(Date.parse(v)))))throw Error('Invalid report');return r;}
$('share-detailed').onclick=()=>{const x=currentInstitution();if(!x)return status('اختر المؤسسة المستلمة أولًا.',true);if(!window.confirm('سيتم تنزيل ملف تفصيلي بأسماء وأرقام هوية وجوال الأسر التي وافقت على المشاركة مع '+x.name+'. أؤكد أنني سأرسله إلى هذه المؤسسة فقط عبر قناة آمنة.'))return;run(async e=>{await requireExportMfa(e);await pinFor(e,'relief_institution');const r=validInstitutionReport(await rpc('family_identity_admin_institution_report',{p_institution:x.id,p_confirm:true}),x);if(e!==epoch||document.hidden)return;if(!r.records.length)return status('لا توجد أسر وافقت على المشاركة مع هذه المؤسسة بعد.',true);const list=r.records.map((z,i)=>[i+1,z.name,z.identity,z.phone,z.area,z.persons,date(z.created_at),date(z.updated_at),needs(z.needs_mask),labels[z.review_status],date(z.agreed_at)]);download(window.ReliefReport.buildInstitution(list,r.registered,r.persons,date(r.generated_at),{name:r.institution,email:r.email},documentRef(r.generated_at,'ORG')),'albarham-institution-register-'+stamp()+'.xlsx');status('تم تجهيز السجل التفصيلي لـ '+x.name+' — '+num(r.registered)+' أسرة. لم يتم إرساله.');});};
$('activity-load').onclick=()=>run(async e=>{const a=await rpc('family_identity_admin_activity');if(e!==epoch||document.hidden||!Array.isArray(a))return;const table=$('activity-rows');table.replaceChildren();const translation={view_register:'عرض السجل',private_register_view:'عرض السجل الكامل',private_register_xlsx:'تصدير السجل الكامل Excel',private_register_pdf:'طباعة السجل الكامل',service_settings:'تغيير حالة الخدمة',correct_family:'تصحيح سجل',issue_password_reset:'إصدار مفتاح استعادة',review_verified:'اعتماد أسرة',review_review:'إعادة للمراجعة',review_pending:'قيد المراجعة',prepare_xlsx:'تجهيز Excel',prepare_pdf:'تجهيز PDF',prepare_aggregate:'تجهيز تقرير مجمّع',prepare_outreach_draft:'إعداد مسودة مراسلة',institution_added:'إضافة مؤسسة',institution_disabled:'إيقاف مؤسسة',prepare_institution_register:'تجهيز سجل تفصيلي لمؤسسة'};for(const x of a){const tr=table.insertRow();tr.insertCell().textContent=translation[x.action]||x.action;tr.insertCell().textContent=date(x.happened_at);}$('activity-panel').hidden=false;});

let mailHandle='',mailExpires=0,mailCancel=false,mailSending=false;
const mailState=(s)=>{$('gmail-state').textContent=s;};
const mailProgress=(s)=>{$('gmail-progress').textContent=s;};
function resetMail(){mailHandle='';mailExpires=0;mailCancel=true;$('gmail-files').value='';$('gmail-confirm').checked=false;$('gmail-recipients').replaceChildren();$('gmail-results').replaceChildren();mailState('لم يُربط البريد في هذه الجلسة.');mailProgress('');}
function paintMailRecipients(){const target=$('gmail-recipients');const old=new Set(Array.from(target.selectedOptions||[],o=>o.value));target.replaceChildren();const addresses=new Set();for(const x of institutions.filter(z=>z.active)){const email=String(x.email).toLowerCase();if(addresses.has(email))continue;addresses.add(email);const o=document.createElement('option');o.value=x.id;o.textContent=x.name+' — '+x.email;o.selected=old.has(x.id);target.append(o);}}
async function mailCall(payload){const {data,error}=await db.functions.invoke('relief-gmail',{body:payload});if(error||!data)throw Error('Mail request failed');return data;}
const mailAllowed=e=>allowed&&e===epoch&&!document.hidden;
$('gmail-status').onclick=()=>run(async e=>{const r=await mailCall({action:'status'});if(!mailAllowed(e))return;mailState(r.configured?(mailHandle&&mailExpires>Date.now()?'مرتبط بحساب Gmail المعتمد.':'الخدمة جاهزة. اربط حساب Gmail لهذه الجلسة.'):'الإرسال غير مفعّل؛ يلزم تفويض Google على الخادم.');});
const connectMail=offline=>run(async e=>{const r=await mailCall({action:'status'});if(!mailAllowed(e))return;if(!r.configured){mailState('يلزم تفعيل إعدادات Google OAuth بواسطة مالك الموقع أولًا.');return;}const d=await mailCall({action:'begin',...(offline?{offline:true}:{})});if(!mailAllowed(e))return;const u=new URL(d.url);if(u.origin!=='https://accounts.google.com'||u.pathname!=='/o/oauth2/v2/auth'||typeof d.state!=='string'||u.searchParams.get('state')!==d.state)throw Error('Invalid OAuth');window.sessionStorage.setItem('relief-gmail-state',d.state);window.location.assign(u.href);});

$('gmail-connect').onclick=()=>connectMail(false);
if($('gmail-auto-connect'))$('gmail-auto-connect').onclick=()=>connectMail(true);
$('gmail-disconnect').onclick=()=>{mailHandle='';mailExpires=0;mailCancel=true;mailState('انتهى ارتباط Gmail بهذه الجلسة. لا تُحفظ رموز Google في المتصفح.');};
$('gmail-select').onclick=()=>{for(const [i,o] of Array.from($('gmail-recipients').options||[]).entries())o.selected=i<100;};
$('gmail-clear').onclick=()=>{for(const o of $('gmail-recipients').options||[])o.selected=false;};
$('gmail-cancel').onclick=()=>{mailCancel=true;mailProgress('سيتم إيقاف الدفعات اللاحقة بعد نتيجة الطلب الجاري.');};
async function restoreMail(){if(!window.location||!window.sessionStorage)return;const u=new URL(window.location.href),code=u.searchParams.get('code'),state=u.searchParams.get('state'),error=u.searchParams.get('error');if(!code&&!error)return;const expected=window.sessionStorage.getItem('relief-gmail-state');window.sessionStorage.removeItem('relief-gmail-state');u.searchParams.delete('code');u.searchParams.delete('state');u.searchParams.delete('error');u.searchParams.delete('scope');u.searchParams.delete('authuser');u.searchParams.delete('prompt');window.history.replaceState(null,'',u.pathname+u.search+u.hash);if(!code||!state||state!==expected||error){mailState('لم يكتمل تفويض Gmail. أعد الربط.');return;}run(async e=>{const r=await mailCall({action:'finish',code,state});if(!mailAllowed(e))return;if(r.sender!=='inc.barham@gmail.com'||typeof r.handle!=='string'||!Number.isFinite(r.expires))throw Error('Invalid Gmail account');mailHandle=r.handle;mailExpires=r.expires;mailCancel=false;mailState(r.automatic===true?'تم حفظ التفويض المستمر للإرسال الآلي بأمان على الخادم. لا يعني ذلك تشغيل الجدولة قبل اختبار التسليم.':'تم ربط Gmail المعتمد بنجاح لهذه الجلسة.');});}
const file64=async f=>{const a=new Uint8Array(await f.arrayBuffer());let s='';for(let i=0;i<a.length;i+=8192)s+=String.fromCharCode(...a.subarray(i,i+8192));return btoa(s);};
function mailResult(x,st){const li=document.createElement('li');li.textContent=x.name+' — '+({accepted:'قبل Gmail الإرسال',rejected:'رُفض الطلب',blocked:'توقف بسبب صلاحية أو حد الإرسال',uncertain:'النتيجة غير مؤكدة؛ لا تعد الإرسال تلقائيًا',pending:'لم يُرسل'}[st]||'نتيجة غير مؤكدة');$('gmail-results').append(li);}
$('gmail-send').onclick=()=>{if(!allowed||busy||mailSending)return;if(!mailHandle||Date.now()>=mailExpires){mailState('اربط Gmail المعتمد أولًا.');return;}const ids=Array.from($('gmail-recipients').selectedOptions||[],o=>o.value),chosen=ids.map(id=>institutions.find(x=>x.active&&x.id===id)),subject=$('gmail-subject').value.trim(),message=$('outreach-message').value.trim(),files=Array.from($('gmail-files').files||[]);if(!ids.length||ids.length>100||chosen.some(x=>!x)||new Set(chosen.map(x=>x.email.toLowerCase())).size!==ids.length||!subject||subject.length>120||!message||!$('gmail-confirm').checked)return mailProgress('اختر من ١ إلى ١٠٠ مؤسسة، وأدخل عنوان الرسالة ومحتواها وأكد شروط الخصوصية.');if(files.length>5||files.reduce((a,f)=>a+f.size,0)>4*1024*1024||files.some(f=>!/\.(pdf|docx|xlsx|txt|png|jpe?g)$/i.test(f.name)||/(albarham[-_ ](?:full|institution)[-_ ]register|سجل.*(?:أسرة|اسرة|أسر|اسر|هوي))/i.test(f.name)))return mailProgress('المرفقات غير مقبولة: خمسة ملفات عامة فقط بإجمالي ٤ ميغابايت. يُمنع إرفاق سجلات الأسر.');if(!window.confirm('إرسال الرسالة بعنوان «'+subject+'» إلى '+num(ids.length)+' مؤسسة برسائل منفصلة؟ أؤكد مراجعة المستلمين والمرفقات.'))return;run(async e=>{mailSending=true;mailCancel=false;$('gmail-results').replaceChildren();$('gmail-cancel').disabled=false;let accepted=0,i=0;try{const attachments=await Promise.all(files.map(async f=>({name:f.name,data:await file64(f)})));for(;i<ids.length&&!mailCancel&&mailAllowed(e);){const batch=ids.slice(i,i+4);let results;try{const r=await mailCall({action:'send',handle:mailHandle,ids:batch,subject,message,files:attachments,confirm:true,generalOnly:true});results=r.results;if(!Array.isArray(results)||!results.length||results.length>batch.length||results.some((v,n)=>v.id!==batch[n]))throw Error('Uncertain');}catch{if(!mailAllowed(e))return;for(const id of batch)mailResult(chosen.find(x=>x.id===id),'uncertain');i+=batch.length;break;}if(!mailAllowed(e))return;for(const v of results){mailResult(chosen.find(x=>x.id===v.id),v.status);if(v.status==='accepted')accepted++;i++;}mailProgress('قبل Gmail إرسال '+num(accepted)+' من '+num(ids.length)+' رسالة.');if(results.length!==batch.length||results.some(v=>v.status!=='accepted'))break;}if(mailAllowed(e)){for(;i<ids.length;i++)mailResult(chosen[i],'pending');mailProgress('انتهت الدفعة: '+num(accepted)+' رسالة مقبولة من Gmail من أصل '+num(ids.length)+'. راجع النتائج قبل إعادة أي محاولة.');}}finally{mailSending=false;$('gmail-files').value='';$('gmail-confirm').checked=false;}});};

// A page restored by the browser must obtain fresh server authorization
// before restoring any counters or controls. Never restore a private report.
function suspendAdmin(){
 verifyOnReturn=true;
 deny('عند العودة، سنعيد التحقق من صلاحية الإدارة.');
}
function resumeAdmin(){
 if(verifyOnReturn&&!document.hidden)void verify();
}
window.addEventListener('pagehide',suspendAdmin);
window.addEventListener('pageshow',ev=>{if(ev.persisted)resumeAdmin();});
document.addEventListener('visibilitychange',()=>{if(document.hidden)suspendAdmin();else resumeAdmin();});
if(db)db.auth.onAuthStateChange((event,session)=>{
 const next=session?.user?.id||null;
 const changed=currentUser!==null&&next!==currentUser;
 currentUser=next;
 if(event==='SIGNED_OUT'||changed){
  verifyOnReturn=false;
  deny('تغيّرت الجلسة. أعد التحقق من صلاحية الإدارة.');
 }
});
window.setInterval(autoSync,30000);
verify();
})();
