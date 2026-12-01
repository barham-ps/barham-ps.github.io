(()=>{'use strict';
const $=id=>document.getElementById(id),api=window.FamilyPreview;if(!api)return;let svc=api.create(),mode='register';
if(window.top!==window.self){$('status-title').textContent='افتح المعاينة في نافذة مستقلة';for(const x of document.querySelectorAll('button,input,select'))x.disabled=true;return;}
const messages={invalid:'تحقق من حقول الاختبار والموافقة.',closed:'الخدمة التجريبية مغلقة.',duplicate:'هذه الهوية مسجلة مسبقًا. استخدم تحديث بيانات أسرة.',verification:'تعذر التحقق. تحقق من الهوية وتاريخ الميلاد وكلمة المرور التجريبية.'};
function opt(select,value,label){const o=document.createElement('option');o.value=value;o.textContent=label;select.appendChild(o);}
for(const f of api.fixtures){opt($('fixture'),f.id,f.id+' — '+f.name);opt($('verify-id'),f.id,f.id);}
for(const id of ['phone','u-phone']){for(const p of api.phones)opt($(id),p,p);}
for(const id of ['area','u-area']){for(const a of api.areas)opt($(id),a,a);}
function note(id,text,error=false){const e=$(id);e.textContent=text;e.classList.toggle('error',error);e.hidden=false;}
function hide(id){$(id).hidden=true;}
function lock(){svc.closeSession();$('verify-password').value='';$('update-form').hidden=true;$('verify-form').hidden=false;for(const id of ['u-name','u-id','u-dob','u-size'])$(id).value='';$('u-phone').selectedIndex=0;$('u-area').selectedIndex=0;}
function display(){const s=svc.status(),st=svc.stats();$('status-title').textContent='التسجيل: '+(s.registration?'مفتوح':'مغلق')+' • التحديث: '+(s.updates?'مفتوح':'مغلق');$('status-bar').dataset.state=s.registration||s.updates?'open':'closed';$('register-fields').disabled=!s.registration;$('verify-fields').disabled=!s.updates;$('update-fields').disabled=!s.updates;$('registration-open').checked=s.registration;$('updates-open').checked=s.updates;$('families-count').textContent=st.families.toLocaleString('ar');$('persons-count').textContent=st.persons.toLocaleString('ar');}
function view(m){mode=m;lock();hide('register-message');hide('update-message');$('register-panel').hidden=m!=='register';$('update-panel').hidden=m!=='update';$('mode-register').setAttribute('aria-pressed',String(m==='register'));$('mode-update').setAttribute('aria-pressed',String(m==='update'));display();}
function fillFixture(){$('password').value='';$('confirm-password').value='';let f=api.fixtures.find(x=>x.id===$('fixture').value);for(const id of ['name','id','dob','size'])$(id).value=f?f[id]:'';if(f){$('phone').value=f.phone;$('area').value=f.area;}else{$('phone').selectedIndex=0;$('area').selectedIndex=0;}$('consent').checked=false;hide('register-message');}
$('fixture').addEventListener('change',fillFixture);
$('mode-register').addEventListener('click',()=>view('register'));$('mode-update').addEventListener('click',()=>view('update'));
$('register-form').addEventListener('submit',e=>{e.preventDefault();if($('password').value!==$('confirm-password').value){note('register-message','كلمتا المرور التجريبيتان غير متطابقتين.',true);return;}let r=svc.register({id:$('id').value,name:$('name').value,dob:$('dob').value,phone:$('phone').value,area:$('area').value,size:Number($('size').value),password:$('password').value},$('consent').checked);note('register-message',r.ok?'تم تسجيل الأسرة التجريبية بنجاح.':messages[r.reason],!r.ok);if(r.ok){$('consent').checked=false;$('password').value='';$('confirm-password').value='';}display();});
$('verify-form').addEventListener('submit',e=>{e.preventDefault();let r=svc.verify($('verify-id').value,$('verify-dob').value,$('verify-password').value);$('verify-password').value='';if(!r.ok){note('update-message',messages[r.reason],true);return;}for(const id of ['name','id','dob','phone','area','size'])$('u-'+id).value=r.record[id];$('verify-form').hidden=true;$('update-form').hidden=false;hide('update-message');});
$('update-form').addEventListener('submit',e=>{e.preventDefault();let r=svc.update({phone:$('u-phone').value,area:$('u-area').value,size:Number($('u-size').value)});if(r.ok){lock();note('update-message','تم حفظ التحديث وإغلاق الجلسة التجريبية.');}else note('update-message',messages[r.reason],true);display();});
$('logout').addEventListener('click',()=>{lock();hide('update-message');});
$('try-sample').addEventListener('click',()=>{view('update');$('verify-id').value='TEST-0001';$('verify-dob').value='1980-01-15';$('verify-password').value='Demo-1234';$('verify-password').focus();});
function control(){svc.setOpen($('registration-open').checked,$('updates-open').checked);if(!$('updates-open').checked)lock();display();}
$('registration-open').addEventListener('change',control);$('updates-open').addEventListener('change',control);
$('reset').addEventListener('click',()=>{svc=api.create();$('fixture').value='';fillFixture();$('verify-id').value='';$('verify-dob').value='';view('register');});
view('register');fillFixture();
})();
