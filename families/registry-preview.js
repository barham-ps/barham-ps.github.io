(()=>{'use strict';
// Demo only: fabricated identifiers, dates and codes; in memory, not persistent.
const $=id=>document.getElementById(id);
const modes={register:{button:$('mode-register'),panel:$('register-panel')},update:{button:$('mode-update'),panel:$('update-panel')}};
const fakeTokens={'DEMO-001':'TEST-A','DEMO-002':'TEST-B','DEMO-003':'TEST-C'};
const dates={'1985-01-01':'١٩٨٥/٠١/٠١','1990-02-02':'١٩٩٠/٠٢/٠٢'};
const records=new Map([['DEMO-001',{birth:'1985-01-01',token:'TEST-A',phone:'A',area:'A',count:4}]]);
const fields={phone:$('demo-phone'),area:$('demo-area'),count:$('demo-count')};
let verified=null;
function message(node,text,error=false){node.textContent=text;node.classList.toggle('error',error);node.hidden=false;}
function lock(){verified=null;$('verified-demo-content').hidden=true;$('verify-demo').hidden=false;$('verify-result').hidden=true;$('demo-result').hidden=true;for(const key of ['verify-id','verify-birth','verify-token'])$(key).value='';}
function show(mode){lock();for(const [name,entry] of Object.entries(modes)){const active=name===mode;entry.button.setAttribute('aria-pressed',String(active));entry.panel.hidden=!active;}}
modes.register.button.addEventListener('click',()=>show('register'));modes.update.button.addEventListener('click',()=>show('update'));
$('register-demo-submit').addEventListener('click',()=>{
 const id=$('register-demo-id').value,birth=$('register-demo-birth').value,node=$('register-demo-result');
 if(!Object.hasOwn(fakeTokens,id)||!Object.hasOwn(dates,birth)){message(node,'تعذر إكمال عملية التسجيل التجريبية.',true);return;}
 if(records.has(id)){message(node,'لم تتم إضافة سجل: رقم الهوية التجريبي موجود مسبقًا.',true);return;}
 records.set(id,{birth,token:fakeTokens[id],phone:'A',area:'A',count:4});
 message(node,'تم تسجيل السجل الاصطناعي. رمز التحديث التجريبي: '+fakeTokens[id]+'؛ يبقى السجل في ذاكرة الصفحة فقط.');
});
$('verify-submit').addEventListener('click',()=>{
  const id=$('verify-id').value,birth=$('verify-birth').value,token=$('verify-token').value;
  const record=records.get(id);
  if(!record||record.birth!==birth||record.token!==token){verified=null;$('verified-demo-content').hidden=true;message($('verify-result'),'تعذر التحقق من البيانات. راجع الاختيارات وحاول مجددًا.',true);return;}
  verified=id;$('verify-demo').hidden=true;$('verify-result').hidden=true;$('verified-demo-content').hidden=false;
  $('locked-id').value=id+' (مثال)';$('locked-birth').value=dates[record.birth]+' (مثال)';
  fields.phone.value=record.phone;fields.area.value=record.area;fields.count.value=String(record.count);
});
$('verify-exit').addEventListener('click',lock);
for(const field of Object.values(fields))field.addEventListener('change',()=>{$('demo-result').hidden=true;});
$('demo-save').addEventListener('click',()=>{
  const record=records.get(verified);if(!record)return;
  const phone=fields.phone.value,area=fields.area.value,count=Number(fields.count.value);
  if(!['A','B','C'].includes(phone)||!['A','B','C'].includes(area)||!Number.isInteger(count)||count<1||count>15)return;
  // The only accepted updates; identity, birth and verification token remain unchanged.
  records.set(verified,{...record,phone,area,count});
  message($('demo-result'),'تم تحديث الحقول الثلاثة في السجل الاصطناعي. لم تتغير بيانات التعريف، ولم تُرسل أي بيانات إلى الخادم.');
});
show('register');
})();