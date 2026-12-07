(() => {
  'use strict';
  const scopes=new Set(['relief_xlsx','relief_pdf','relief_aggregate','relief_institution','portal_download','portal_print','portal_attachment']);
  let pending=false;
  // Password-masked dialog; never persist the PIN or reveal the configured value.
  function readPin(){
    return new Promise(resolve=>{
      const dialog=document.createElement('dialog'),form=document.createElement('form');
      dialog.className='admin-export-pin';dialog.dir='rtl';dialog.setAttribute('aria-label','تأكيد تنزيل المشرف');
      const title=document.createElement('h2');title.textContent='تأكيد التصدير الإداري';
      const hint=document.createElement('p');hint.textContent='أدخل الرقم السري المكوّن من ٤ أرقام للمتابعة.';
      const label=document.createElement('label');label.textContent='الرقم السري';
      const value=document.createElement('input');value.type='password';value.inputMode='numeric';value.autocomplete='off';value.maxLength=4;value.required=true;value.pattern='[0-9٠-٩۰-۹]{4}';label.append(value);
      const submit=document.createElement('button');submit.type='submit';submit.textContent='تأكيد التنزيل';
      const cancel=document.createElement('button');cancel.type='button';cancel.textContent='إلغاء';
      form.append(title,hint,label,submit,cancel);dialog.append(form);document.body.append(dialog);
      let done=false;
      const finish=v=>{if(done)return;done=true;value.value='';document.removeEventListener('visibilitychange',hidden);window.removeEventListener('pagehide',abort);if(dialog.open)dialog.close();dialog.remove();resolve(v);};
      const abort=()=>finish(null);const hidden=()=>{if(document.hidden)abort();};
      cancel.onclick=abort;dialog.addEventListener('cancel',e=>{e.preventDefault();abort();});
      dialog.addEventListener('close',abort);document.addEventListener('visibilitychange',hidden);window.addEventListener('pagehide',abort);
      form.onsubmit=e=>{e.preventDefault();const pin=value.value.replace(/[٠-٩]/g,d=>String('٠١٢٣٤٥٦٧٨٩'.indexOf(d))).replace(/[۰-۹]/g,d=>String('۰۱۲۳۴۵۶۷۸۹'.indexOf(d)));finish(/^[0-9]{4}$/.test(pin)?pin:null);};
      try{dialog.showModal();value.focus();}catch{abort();}
    });
  }
  async function confirm(client,scope,active,required=false){
    if(!scopes.has(scope)||!active()||pending)throw Error('Export unavailable');
    pending=true;
    try{
      const role=await client.rpc('family_admin_export_subject');
      if(role.error||typeof role.data!=='boolean'||!active())throw Error('Authorization unavailable');
      if(!role.data){if(required)throw Error('Forbidden');return 'member';}
      const pin=await readPin();
      if(pin===null||!active())return null;
      const result=await client.rpc('family_admin_export_authorize',{p_pin:pin,p_scope:scope});
      if(result.error||!active())throw Error('Authorization unavailable');
      if(result.data!==true){window.alert('الرقم السري غير صحيح أو تم بلوغ حدّ المحاولات. حاول لاحقًا.');return null;}
      return 'admin';
    }finally{pending=false;}
  }
  window.AdminExportPin=Object.freeze({confirm});
})();
