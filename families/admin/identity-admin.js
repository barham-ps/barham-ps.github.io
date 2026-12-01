(()=>{'use strict';const $=id=>document.getElementById(id);if(window.top!==window.self||!window.supabase)return;const db=window.supabase.createClient('https://vfxxghfmkmgdqrczeowx.supabase.co','sb_publishable_-LW-iVjvk4hmvdzcR9jgYw_my4buOkw',{auth:{persistSession:true,autoRefreshToken:true,detectSessionInUrl:false}});
let allowed=false,busy=false,epoch=0;
const msg=s=>$('gate').textContent=s;
function clear(){$('token').textContent='';$('secret').hidden=true;$('approval').reset();}
function deny(){epoch++;allowed=false;$('content').hidden=true;clear();msg('الدخول متاح للمشرف المخوّل بعد التحقق الثنائي فقط.');}
async function rpc(n,a={}){const{data,error}=await db.rpc(n,a);if(error)throw Error('Request failed');return data;}
async function sync(){const r=await rpc('family_identity_admin_summary');if(!r)throw Error('Unavailable');if(!allowed)return;$('families').textContent=String(r.registered);$('persons').textContent=String(r.persons);$('registration').checked=r.registration_open===true;$('updates').checked=r.updates_open===true;}
async function verify(){try{if(await rpc('family_is_admin')!==true)throw Error('Denied');allowed=true;await sync();$('content').hidden=false;msg('تم التحقق من صلاحية الإدارة.');}catch{deny();}}
async function run(f){if(!allowed||busy)return;busy=true;const n=epoch;for(const e of $('content').querySelectorAll('input,button'))e.disabled=true;try{await f(n);}catch{deny();}finally{busy=false;for(const e of $('content').querySelectorAll('input,button'))e.disabled=!allowed;}}
$('save').onclick=()=>run(async()=>{await rpc('family_identity_admin_settings',{p_registration:$('registration').checked,p_updates:$('updates').checked});await sync();msg('تم حفظ حالة الخدمة.');});
$('refresh').onclick=()=>run(sync);$('clear').onclick=clear;
$('approval').onsubmit=e=>{e.preventDefault();if(!window.confirm('هل تحققت من صاحب الهوية ورقم جواله بشكل مستقل؟'))return;const p_id=$('id').value.trim(),p_phone=$('phone').value.trim();if(!/^\d{9}$/.test(p_id)||!/^05[69]\d{7}$/.test(p_phone)){msg('تحقق من صيغة الهوية والهاتف.');return;}run(async n=>{clear();const t=await rpc('family_identity_admin_approve',{p_id,p_phone});if(n!==epoch||document.hidden)return;if(!t){msg('تعذر إصدار رمز جديد.');return;}$('token').textContent=t;$('secret').hidden=false;msg('تم إصدار رمز التفعيل.');});};
db.auth.onAuthStateChange(e=>{if(e==='SIGNED_OUT')deny();});window.addEventListener('pagehide',()=>{epoch++;clear();});document.addEventListener('visibilitychange',()=>{if(document.hidden){epoch++;clear();}});verify();
})();