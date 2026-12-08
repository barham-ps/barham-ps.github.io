'use strict';
const $=id=>document.getElementById(id);
async function perform(encrypt){
 const file=$('file').files[0],password=$('password').value,confirm=$('confirm').value;
 const status=$('status');let input,output,linkUrl;
 $('encrypt').disabled=$('decrypt').disabled=true;
 try{
  if(location.protocol!=='file:'||!isSecureContext||!crypto.subtle||!file||password.length<20||file.size>OfflineVault.MAX+(encrypt?0:49)||encrypt&&password!==confirm)throw Error('invalid input');
  status.textContent='جارٍ المعالجة محليًا…';
  input=new Uint8Array(await file.arrayBuffer());
  output=await (encrypt?OfflineVault.encrypt(input,password):OfflineVault.decrypt(input,password));
  linkUrl=URL.createObjectURL(new Blob([output],{type:'application/octet-stream'}));
  const link=document.createElement('a');link.href=linkUrl;link.download=encrypt?'encrypted.vault':'restored.bin';link.click();
  status.textContent='اكتملت المعالجة. تحقق من الملف المستعاد قبل الاعتماد عليه.';
 }catch{status.textContent='تعذرت المعالجة: تحقق من الملف وكلمة المرور والمتصفح.'}
 finally{input?.fill(0);output?.fill(0);if(linkUrl)setTimeout(()=>URL.revokeObjectURL(linkUrl),1000);$('password').value=$('confirm').value='';$('file').value='';$('encrypt').disabled=$('decrypt').disabled=false;}
}
$('encrypt').addEventListener('click',()=>perform(true));$('decrypt').addEventListener('click',()=>perform(false));
