(()=>{'use strict';
const API='https://vfxxghfmkmgdqrczeowx.supabase.co', PUBLIC_KEY='sb_publishable_-LW-iVjvk4hmvdzcR9jgYw_my4buOkw';
const $=id=>document.getElementById(id), db=window.supabase?.createClient(API,PUBLIC_KEY,{global:{fetch:window.FAMILY_SECURITY_CONFIG.apiFetch},auth:{persistSession:false,autoRefreshToken:false,detectSessionInUrl:false}});
let state={registration_open:false,updates_open:false},mode='register',captchaRequired=false,captchaToken='',captchaWidget=null,captchaLoading=null,serviceState='loading',step=0,busy=false,session='',timer,epoch=0,seq=0;
if(window.top!==window.self||!db){$('status-title').textContent='الخدمة غير متاحة';$('refresh').disabled=true;return;}
const digits=s=>s.replace(/[٠-٩۰-۹]/g,c=>String(c.charCodeAt(0)-(c.charCodeAt(0)<1776?1632:1776)));
const val=id=>$(id).value.trim();
const idValue=id=>digits(val(id));
const phone=id=>digits(val(id)).replace(/[\s()-]/g,'').replace(/^(?:\+|00)?970/,'0');
const goodId=s=>/^\d{9}$/.test(s)&&s!=='000000000';
const goodPhone=s=>/^05[69]\d{7}$/.test(s);
const goodPassword=s=>Array.from(s).length>=10&&new TextEncoder().encode(s).length<=72&&s.trim().length>0;
const goodNewPassword=s=>goodPassword(s)&&Array.from(s).length>=15;
const needs=prefix=>Array.from($(prefix+'-needs').querySelectorAll('[data-need]')).reduce((n,e)=>n|(e.checked?Number(e.dataset.need):0),0);
const setNeeds=(prefix,mask)=>{for(const e of $(prefix+'-needs').querySelectorAll('[data-need]'))e.checked=!!(Number(mask)&Number(e.dataset.need));};
const fields=prefix=>({p_needs:needs(prefix),p_phone:phone(prefix+'-phone'),p_area:val(prefix+'-area'),p_size:Number($(prefix+'-size').value)});
const valid=d=>goodPhone(d.p_phone)&&d.p_area.length>=2&&d.p_area.length<=100&&Number.isInteger(d.p_size)&&d.p_size>=1&&d.p_size<=50;
function note(id,s,error=false){const e=$(id);e.textContent=s;e.classList.toggle('error',error);e.hidden=false;}
function failure(id){note(id,'تعذر إتمام الطلب. راجع البيانات أو تواصل مع الإدارة. للأسر المسجلة: استخدم التحديث.',true);}
async function rpc(name,args={}){const {data,error}=await db.rpc(name,args);if(error)throw Error('Request failed');return data;}
const passwordIds=['register-password','register-confirm','verify-password','recover-password','recover-confirm'];
function maskPasswords(){for(const id of passwordIds){const input=$(id),button=document.querySelector('[aria-controls="'+id+'"].password-toggle');input.type='password';button.textContent='إظهار';button.setAttribute('aria-pressed','false');button.setAttribute('aria-label','إظهار '+(id==='register-confirm'?'تأكيد كلمة المرور':'كلمة المرور'));}}
for(const id of passwordIds){const input=$(id),button=document.querySelector('[aria-controls="'+id+'"].password-toggle');button.onclick=()=>{const shown=input.type==='password';input.type=shown?'text':'password';button.textContent=shown?'إخفاء':'إظهار';button.setAttribute('aria-pressed',String(shown));button.setAttribute('aria-label',(shown?'إخفاء ':'إظهار ')+(id==='register-confirm'?'تأكيد كلمة المرور':'كلمة المرور'));};}
function revokeSession(token){if(typeof token!=='string'||! /^[0-9a-f]{64}$/.test(token))return;
  // Best-effort keepalive for pagehide: no token in URL, browser storage or logs.
  void window.FAMILY_SECURITY_CONFIG.apiFetch(API+'/rest/v1/rpc/family_identity_logout',{method:'POST',keepalive:true,cache:'no-store',redirect:'error',headers:{'Content-Type':'application/json',apikey:PUBLIC_KEY},body:JSON.stringify({p_token:token})}).catch(()=>{});
}
function clearSession(){maskPasswords();epoch++;clearTimeout(timer);const previous=session;session='';revokeSession(previous);$('institution-options').replaceChildren();$('share-message').hidden=true;$('verify-form').reset();$('recover-form').reset();$('recover-form').hidden=true;$('update-form').reset();$('update-form').hidden=true;$('verify-form').hidden=false;}
function paint(){const r=state.registration_open===true,u=state.updates_open===true;if(!u&&session)clearSession();$('mode-register').disabled=busy||!r;$('mode-update').disabled=busy||!u;$('register-fields').disabled=busy||!r;$('verify-fields').disabled=busy||!u||!!session;$('update-fields').disabled=busy||!u||!session;$('recover-fields').disabled=busy;$('refresh').disabled=busy||serviceState==='loading';$('delete-account').disabled=busy||!session;$('load-institutions').disabled=busy||!session;for(const b of $('institution-options').querySelectorAll('button'))b.disabled=busy||!session;$('status-title').textContent='التسجيل: '+(r?'مفتوح':'معلّق')+' • التحديث: '+(u?'مفتوح':'معلّق');$('status-bar').dataset.state=r||u?'open':'closed';$('mode-register').lastChild.nodeValue=r?' تسجيل أسرة جديدة':' خدمة التسجيل معلّقة';$('mode-update').lastChild.nodeValue=u?' تحديث بيانات أسرة':' خدمة التحديث معلّقة';document.querySelector('.service-intro').textContent=r&&u?'تسجيل أسرة جديدة أو تحديث سجل قائم.':r?'التسجيل متاح للأسر غير المسجلة.':u?'التحديث متاح للأسر المسجلة.':'التسجيل والتحديث موقوفان مؤقتًا.';$('register-panel').hidden=mode!=='register'||!r;$('update-panel').hidden=mode!=='update'||!u;document.querySelector('.hero-actions .cta').firstChild.nodeValue=r||u?'انتقل إلى التسجيل والتحديث ':'حالة الخدمة ';if(serviceState!=='ready'){$('status-title').textContent=serviceState==='loading'?'جارٍ التحقق من حالة الخدمة…':'تعذر التحقق من حالة الخدمة';$('status-bar').dataset.state=serviceState;$('mode-register').lastChild.nodeValue=' تسجيل أسرة جديدة';$('mode-update').lastChild.nodeValue=' تحديث بيانات أسرة';document.querySelector('.service-intro').textContent=serviceState==='loading'?'جارٍ التحقق من إتاحة الخدمة…':'تعذر الاتصال بالخادم. أعد المحاولة.';}$('status-bar').setAttribute('aria-busy',String(serviceState==='loading'));}
function resetReliefCaptcha(){captchaToken='';if(captchaWidget!==null&&window.turnstile){try{window.turnstile.reset(captchaWidget);}catch{}}}
function loadTurnstile(){
 return new Promise((resolve,reject)=>{
  if(window.turnstile){resolve();return;}
  const script=document.createElement('script');script.src='https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';script.async=true;
  const timeout=setTimeout(()=>{script.remove();reject(Error('CAPTCHA timeout'));},30000);
  script.onload=()=>{clearTimeout(timeout);window.turnstile?resolve():reject(Error('CAPTCHA unavailable'));};
  script.onerror=()=>{clearTimeout(timeout);script.remove();reject(Error('CAPTCHA unavailable'));};
  document.head.appendChild(script);
 });
}
function prepareReliefCaptcha(){
 const box=$('relief-captcha');box.hidden=!captchaRequired||step!==2||mode!=='register';
 if(box.hidden||captchaWidget!==null||captchaLoading)return;
 captchaLoading=loadTurnstile().then(()=>{if(!captchaRequired||step!==2||mode!=='register')return;
  captchaWidget=window.turnstile.render($('relief-captcha-widget'),{sitekey:window.FAMILY_SECURITY_CONFIG?.turnstileSiteKey,action:'relief_register',language:'ar',theme:'auto',size:'flexible',retry:'auto','retry-interval':8000,'refresh-expired':'auto','refresh-timeout':'auto',
   callback:t=>{captchaToken=t;},'expired-callback':()=>{captchaToken='';},'error-callback':()=>{captchaToken='';note('register-message','تعذر التحقق الأمني. انتظر إعادة المحاولة التلقائية أو ارجع إلى الخطوة السابقة ثم أعد فتح المراجعة. جرّب Chrome المحدث عند استمرار المشكلة.',true);return false;},'timeout-callback':()=>{captchaToken='';}});
 }).catch(()=>note('register-message','تعذر تحميل التحقق الأمني. أعد فتح خطوة المراجعة وحاول لاحقًا.',true)).finally(()=>{captchaLoading=null;});
}
async function registerFamily(fields){
 if(!captchaRequired)throw Error('Secure registration unavailable');
 const token=captchaToken;captchaToken='';
 if(!token)throw Error('CAPTCHA required');
 try{const r=await window.FAMILY_SECURITY_CONFIG.apiFetch(API+'/functions/v1/relief-register',{method:'POST',cache:'no-store',redirect:'error',headers:{'Content-Type':'application/json',apikey:PUBLIC_KEY},body:JSON.stringify({...fields,captcha_token:token})});if(r.ok)return await r.json();if(r.status===422){const out=await r.json();if(out?.reason==='password_exposed')return {ok:false,passwordExposed:true};}return {ok:false};}
 finally{resetReliefCaptcha();}
}
async function recoverFamily(fields){
 const r=await window.FAMILY_SECURITY_CONFIG.apiFetch(API+'/functions/v1/relief-register',{method:'POST',cache:'no-store',redirect:'error',headers:{'Content-Type':'application/json',apikey:PUBLIC_KEY},body:JSON.stringify({recovery:true,...fields})});
 if(r.ok)return await r.json();
 if(r.status===422){const out=await r.json();if(out?.reason==='password_exposed')return {ok:false,passwordExposed:true};}
 if(r.status===503)throw Error('Recovery screening unavailable');
 return {ok:false};
}
function view(next){mode=next;resetReliefCaptcha();clearSession();showStep(0);$('register-password').value=$('register-confirm').value='';$('register-message').hidden=$('update-message').hidden=true;$('register-panel').hidden=next!=='register';$('update-panel').hidden=next!=='update';$('mode-register').setAttribute('aria-pressed',String(next==='register'));$('mode-update').setAttribute('aria-pressed',String(next==='update'));paint();}
async function refresh(){const n=++seq;if(serviceState!=='ready'){serviceState='loading';$('status-text').textContent='جارٍ التحقق من إتاحة الخدمة…';paint();}try{const s=await rpc('family_identity_status');if(n!==seq)return;if(typeof s?.registration_open!=='boolean'||typeof s?.updates_open!=='boolean'||typeof s?.captcha_required!=='boolean')throw Error('Invalid status');serviceState='ready';captchaRequired=s.captcha_required;state={registration_open:s.registration_open&&captchaRequired,updates_open:s.updates_open};prepareReliefCaptcha();if(!state.registration_open&&state.updates_open&&mode==='register')view('update');if(!state.updates_open&&state.registration_open&&mode==='update')view('register');$('status-text').textContent=state.registration_open||state.updates_open?'حالة التسجيل والتحديث تُحددها الإدارة وفق الوضع التشغيلي الموضح أعلاه.':'التسجيل والتحديث موقوفان مؤقتًا.';}catch{if(n!==seq)return;serviceState='error';state={registration_open:false,updates_open:false};clearSession();$('status-text').textContent='تعذر الاتصال؛ أعد المحاولة. لا يمكن إرسال الطلب حتى التحقق من حالة الخدمة.';}paint();}
async function run(fn,id){if(busy)return;busy=true;maskPasswords();paint();try{await fn();}catch{note(id,'تعذر الاتصال بالخادم. حاول لاحقًا.',true);}finally{for(const field of document.querySelectorAll('input[type=password]'))field.value='';busy=false;paint();}}
$('mode-register').onclick=()=>view('register');$('mode-update').onclick=()=>view('update');$('refresh').onclick=refresh;$('lock').onclick=()=>{clearSession();paint();$('update-message').hidden=true;};
function showStep(n,focus=false){step=n;if(n!==2)resetReliefCaptcha();prepareReliefCaptcha();for(let i=0;i<3;i++)$('register-step-'+i).hidden=i!==n;$('register-progress').textContent=['الخطوة ١ من ٣ — بيانات الأسرة','الخطوة ٢ من ٣ — الاحتياجات وكلمة المرور','الخطوة ٣ من ٣ — المراجعة والموافقة'][n];$('register-back').hidden=n===0;$('register-next').hidden=n===2;if(focus){$('register-progress').tabIndex=-1;$('register-progress').focus();}}
function advance(){if(busy||!state.registration_open)return;const d=fields('register'),name=val('register-name').replace(/\s+/g,' '),password=$('register-password').value;if(step===0&&(!valid(d)||!goodId(idValue('register-id'))||name.split(' ').length<4||name.length>120||! /^[\p{L}\p{M} ]+$/u.test(name))){note('register-message','تحقق من الاسم الكامل والهوية والجوال والمنطقة وعدد الأفراد.',true);return;}if(step===1&&(!goodNewPassword(password)||password!==$('register-confirm').value)){note('register-message','أدخل كلمة مرور صحيحة من ١٥ خانة على الأقل وتأكد من تطابقها.',true);return;}$('register-message').hidden=true;showStep(Math.min(step+1,2),true);}
$('register-next').onclick=advance;$('register-back').onclick=()=>{if(!busy){$('register-message').hidden=true;showStep(Math.max(0,step-1),true);}};
$('register-form').onsubmit=e=>{e.preventDefault();if(!state.registration_open)return;if(step<2){advance();return;}const d=fields('register'),p_id=idValue('register-id'),p_name=val('register-name').replace(/\s+/g,' '),p_password=$('register-password').value;
if(!valid(d)||!goodId(p_id)||p_name.split(' ').length<4||p_name.length>120||! /^[\p{L}\p{M} ]+$/u.test(p_name)||!goodNewPassword(p_password)||p_password!==$('register-confirm').value||!$('consent').checked){note('register-message','أدخل الاسم الكامل (أربعة أجزاء فأكثر) والهوية (٩ أرقام) والجوال الصحيحين والمنطقة والعدد وكلمتي مرور متطابقتين، ثم أكد الموافقة.',true);return;}
if(captchaRequired&&!captchaToken){prepareReliefCaptcha();note('register-message','أكمل التحقق الأمني قبل الإرسال.',true);return;}
run(async()=>{const r=await registerFamily({...d,p_id,p_name,p_password,p_consent:true});$('register-password').value=$('register-confirm').value='';if(!r?.ok){if(r?.passwordExposed){showStep(1,true);note('register-message','كلمة المرور ظهرت في تسريبات سابقة. اختر كلمة مرور جديدة وفريدة.',true);}else failure('register-message');return;}$('register-form').reset();showStep(0);note('register-message','تم تسجيل الأسرة. احتفظ بكلمة المرور. التسجيل لا يضمن استلام المساعدة.');},'register-message');};
$('verify-form').onsubmit=e=>{e.preventDefault();if(!state.updates_open)return;const p_id=idValue('verify-id'),p_password=$('verify-password').value,n=epoch;if(!goodId(p_id)||!goodPassword(p_password)){failure('update-message');return;}run(async()=>{const r=await rpc('family_identity_login',{p_id,p_password});$('verify-form').reset();if(n!==epoch||document.hidden){if(r?.ok)revokeSession(r.token);return;}if(!r?.ok){failure('update-message');return;}session=r.token;setNeeds('update',r.needs_mask);for(const key of ['name','id','phone','area','size'])$('update-'+key).value=r[key];$('verify-form').hidden=true;$('update-form').hidden=false;$('update-message').hidden=true;timer=setTimeout(()=>{clearSession();paint();note('update-message','انتهت جلسة التحديث؛ تحقق مجددًا.',true);},300000);},'update-message');};
$('update-form').onsubmit=e=>{e.preventDefault();if(!state.updates_open||!session)return;const d=fields('update'),p_token=session;if(!valid(d)){note('update-message','تحقق من الجوال والمنطقة والعدد.',true);return;}run(async()=>{const r=await rpc('family_identity_update_v2',{...d,p_token});clearSession();if(!r?.ok){failure('update-message');return;}note('update-message','تم حفظ التحديث وإغلاق الجلسة.');},'update-message');};
$('recover-open').onclick=()=>{$('verify-form').hidden=true;$('recover-form').hidden=false;$('recover-id').value=idValue('verify-id');$('update-message').hidden=true;};
$('recover-cancel').onclick=()=>{clearSession();paint();};
$('recover-form').onsubmit=e=>{e.preventDefault();const p_id=idValue('recover-id'),p_token=val('recover-token').toLowerCase(),p_password=$('recover-password').value;if(!goodId(p_id)||! /^[0-9a-f]{48}$/.test(p_token)||!goodNewPassword(p_password)||p_password!==$('recover-confirm').value){note('update-message','تحقق من الهوية ومفتاح الاستعادة وكلمتي المرور.',true);return;}run(async()=>{const r=await recoverFamily({p_id,p_token,p_password});if(!r?.ok){if(r?.passwordExposed)note('update-message','كلمة المرور ظهرت في تسريبات سابقة. اختر كلمة مرور جديدة وفريدة.',true);else failure('update-message');return;}clearSession();note('update-message','تم تعيين كلمة المرور. سجّل الدخول.');},'update-message');};
async function sharingOptions(){const n=epoch,t=session;const list=await rpc('family_identity_share_options',{p_token:t});if(n!==epoch||t!==session||document.hidden)return;if(!Array.isArray(list))throw Error('Invalid response');const target=$('institution-options');target.replaceChildren();if(!list.length){note('share-message','لا توجد مؤسسات متاحة حاليًا.');return;}for(const x of list){const item=document.createElement('div');item.className='institution-choice';const title=document.createElement('strong');title.textContent=x.name;const contact=document.createElement('small');contact.textContent=x.email;contact.dir='ltr';const label=document.createElement('small');label.textContent=x.consented?'موافقة سارية حتى '+new Intl.DateTimeFormat('ar-PS',{dateStyle:'medium'}).format(new Date(x.expires_at)):'لم توافق على المشاركة';const button=document.createElement('button');button.type='button';button.className='quiet-button';button.textContent=x.consented?'سحب الموافقة':'الموافقة على مشاركة سجلي';button.onclick=()=>{if(!session||busy)return;if(!window.confirm(x.consented?'سحب الموافقة على التصدير اللاحق؟':'أوافق طوعًا على مشاركة بيانات سجلي التفصيلية مع '+x.name+' فقط لغرض التحقق من المساعدة لمدة ٩٠ يومًا.'))return;run(async()=>{const r=await rpc('family_identity_share_set',{p_token:session,p_institution:x.id,p_consent:!x.consented});if(!r?.ok)throw Error('Unable');if(n!==epoch||!session)return;await sharingOptions();note('share-message',x.consented?'تم سحب الموافقة.':'تم حفظ الموافقة لهذه المؤسسة فقط.');},'share-message');};item.append(title,contact,label,button);target.append(item);}}
$('load-institutions').onclick=()=>{if(session)run(sharingOptions,'share-message');};
$('delete-account').onclick=()=>{if(!session||busy||!window.confirm('هل تريد حذف سجل الأسرة من قاعدة البيانات؟ هذا الإجراء لا يمكن التراجع عنه.'))return;const p_token=session;run(async()=>{const r=await rpc('family_identity_delete',{p_token,p_confirm:true});clearSession();if(!r?.ok){failure('update-message');return;}note('update-message','تم حذف السجل من قاعدة البيانات النشطة.');},'update-message');};
function clear(){clearSession();$('register-form').reset();showStep(0);paint();}
window.addEventListener('pagehide',clear);window.addEventListener('pageshow',refresh);document.addEventListener('visibilitychange',()=>{if(document.hidden){resetReliefCaptcha();maskPasswords();if(session){clearSession();paint();}}else refresh();});showStep(0);view('register');refresh();window.setInterval(()=>{if(!document.hidden&&!busy)refresh();},30000);

// Explicit diagnostic view: separate from registration, contains no data input.
// The same production action/hostname and secret are exercised, without a database write.
if(new URLSearchParams(location.search).get('captcha-check')==='1'){
 const panel=$('relief-captcha-probe'),button=$('relief-probe-run'),message=$('relief-probe-message');panel.hidden=false;
 let proof='',widget=null,passed=false;const clearProof=()=>{proof='';button.disabled=true;};
 loadTurnstile().then(()=>{
  widget=window.turnstile.render($('relief-probe-widget'),{sitekey:window.FAMILY_SECURITY_CONFIG?.turnstileSiteKey,action:'relief_register',language:'ar',theme:'auto',size:'flexible',retry:'auto','retry-interval':8000,'refresh-expired':'auto','refresh-timeout':'auto',callback:t=>{if(passed)return;proof=t;button.disabled=false;message.textContent='التحقق جاهز؛ اضغط اختبار الخادم.';},'expired-callback':clearProof,'error-callback':()=>{clearProof();message.textContent='تعذر تحميل التحقق. حاول مجددًا.';},'timeout-callback':clearProof});
 }).catch(()=>{message.textContent='تعذر تحميل التحقق.';});
 button.onclick=async()=>{
  const token=proof;if(!token)return;clearProof();message.textContent='جارٍ التحقق من الخادم…';
  try{const r=await window.FAMILY_SECURITY_CONFIG.apiFetch(API+'/functions/v1/relief-register',{method:'POST',cache:'no-store',redirect:'error',headers:{'Content-Type':'application/json',apikey:PUBLIC_KEY},body:JSON.stringify({probe:true,captcha_token:token})});const result=await r.json();passed=r.ok&&result.ok===true&&result.probe===true;message.textContent=passed?'نجح التحقق من الخادم دون تسجيل أي أسرة.':'تعذر إثبات التحقق من الخادم.';}
  catch{message.textContent='تعذر الاتصال بخادم التحقق.';}
  finally{if(widget!==null){if(passed){window.turnstile.remove(widget);widget=null;}else window.turnstile.reset(widget);}}
 };
}
})();
