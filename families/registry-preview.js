(()=>{'use strict';
const byId=id=>document.getElementById(id);
const modes={register:{button:byId('mode-register'),panel:byId('register-panel')},update:{button:byId('mode-update'),panel:byId('update-panel')}};
function show(mode){for(const [name,entry] of Object.entries(modes)){const active=name===mode;entry.button.setAttribute('aria-pressed',String(active));entry.panel.hidden=!active;}}
modes.register.button.addEventListener('click',()=>show('register'));
modes.update.button.addEventListener('click',()=>show('update'));
const fields={phone:byId('demo-phone'),area:byId('demo-area'),count:byId('demo-count')};
const result=byId('demo-result');
let demoState=Object.freeze({phone:'A',area:'A',count:4});
for(const field of Object.values(fields))field.addEventListener('change',()=>{result.hidden=true;});
byId('demo-save').addEventListener('click',()=>{
  const phone=fields.phone.value,area=fields.area.value,count=Number(fields.count.value);
  if(!['A','B','C'].includes(phone)||!['A','B','C'].includes(area)||!Number.isInteger(count)||count<1||count>15)return;
  // Explicit allowlist: no identity fields are read or accepted by the demo update.
  demoState=Object.freeze({phone,area,count});
  result.textContent='تم تحديث الحقول الثلاثة في السجل الاصطناعي فقط. الاسم ورقم الهوية وتاريخ الميلاد لم تتغير. لم تُرسل أي بيانات أو تُخزّن خارج هذه الصفحة.';
  result.hidden=false;
});
show('register');
})();