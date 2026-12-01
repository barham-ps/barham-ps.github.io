(()=>{'use strict';const $=id=>document.getElementById(id);if(window.top!==window.self||!window.supabase)return;const db=window.supabase.createClient('https://vfxxghfmkmgdqrczeowx.supabase.co','sb_publishable_-LW-iVjvk4hmvdzcR9jgYw_my4buOkw',{auth:{persistSession:true,autoRefreshToken:true,detectSessionInUrl:false}});
let allowed=false,busy=false,epoch=0;
const msg=s=>$('gate').textContent=s;
function clear(){}
function deny(){epoch++;allowed=false;$('content').hidden=true;clear();msg('الدخول متاح للمشرف المخوّل بعد التحقق الثنائي فقط.');}
async function rpc(n,a={}){const{data,error}=await db.rpc(n,a);if(error)throw Error('Request failed');return data;}
async function sync(){const r=await rpc('family_identity_admin_summary');if(!r)throw Error('Unavailable');if(!allowed)return;$('families').textContent=String(r.registered);$('persons').textContent=String(r.persons);$('registration').checked=r.registration_open===true;$('updates').checked=r.updates_open===true;}
async function verify(){try{if(await rpc('family_is_admin')!==true)throw Error('Denied');allowed=true;await sync();$('content').hidden=false;msg('تم التحقق من صلاحية الإدارة.');}catch{deny();}}
async function run(f){if(!allowed||busy)return;busy=true;const n=epoch;for(const e of $('content').querySelectorAll('input,button'))e.disabled=true;try{await f(n);}catch{deny();}finally{busy=false;for(const e of $('content').querySelectorAll('input,button'))e.disabled=!allowed;}}
$('save').onclick=()=>run(async()=>{await rpc('family_identity_admin_settings',{p_registration:$('registration').checked,p_updates:$('updates').checked});await sync();msg('تم حفظ حالة الخدمة.');});
$('refresh').onclick=()=>run(sync);
db.auth.onAuthStateChange(e=>{if(e==='SIGNED_OUT')deny();});window.addEventListener('pagehide',()=>{epoch++;clear();});document.addEventListener('visibilitychange',()=>{if(document.hidden){epoch++;clear();}});verify();
})();