(function(root,factory){'use strict';if(typeof module==='object'&&module.exports)module.exports=factory();else root.FamilyPreview=factory();})(typeof window!=='undefined'?window:this,function(){'use strict';
const fixtures=Object.freeze([
 Object.freeze({id:'TEST-0001',name:'نموذج أول وهمي تجريبي',dob:'1980-01-15',phone:'PHONE-TEST-A',area:'منطقة اختبار أ',size:5}),
 Object.freeze({id:'TEST-0002',name:'نموذج ثان وهمي تجريبي',dob:'1990-06-20',phone:'PHONE-TEST-B',area:'منطقة اختبار ب',size:4}),
 Object.freeze({id:'TEST-0003',name:'نموذج ثالث وهمي تجريبي',dob:'1988-09-10',phone:'PHONE-TEST-C',area:'منطقة اختبار ج',size:6})
]);
const phones=Object.freeze(['PHONE-TEST-A','PHONE-TEST-B','PHONE-TEST-C','PHONE-TEST-D']),areas=Object.freeze(['منطقة اختبار أ','منطقة اختبار ب','منطقة اختبار ج','منطقة اختبار د']);
const find=id=>fixtures.find(x=>x.id===id), validSize=n=>Number.isInteger(n)&&n>=1&&n<=50;
function validPassword(s){return typeof s==='string'&&Array.from(s).length>=8&&Array.from(s).length<=72&&s.trim().length>0;}
function validMutable(d){return d&&phones.includes(d.phone)&&areas.includes(d.area)&&validSize(d.size);}
function create(){
 let records=new Map([[fixtures[0].id,{...fixtures[0],password:'Demo-1234'}]]),registration=true,updates=true,session=null;
 const fail=reason=>({ok:false,reason});
 return {
  register(d,consent){if(!registration)return fail('closed');let f=d&&find(d.id);if(!f||d.name!==f.name||d.dob!==f.dob||!validMutable(d)||!validPassword(d.password)||consent!==true)return fail('invalid');if(records.has(d.id))return fail('duplicate');records.set(f.id,{id:f.id,name:f.name,dob:f.dob,phone:d.phone,area:d.area,size:d.size,password:d.password});return {ok:true};},
  verify(id,dob,password){session=null;if(!updates)return fail('closed');let r=records.get(id);if(!r||r.dob!==dob||r.password!==password)return fail('verification');session=id;const {password:ignored,...record}=r;return {ok:true,record};},
  update(d){if(!updates){session=null;return fail('closed');}if(!session)return fail('verification');if(!validMutable(d))return fail('invalid');let r=records.get(session);records.set(session,{...r,phone:d.phone,area:d.area,size:d.size});session=null;return {ok:true};},
  closeSession(){session=null;},
  setOpen(r,u){registration=r===true;updates=u===true;if(!updates)session=null;return this.status();},
  status(){return {registration,updates};},
  stats(){return {families:records.size,persons:[...records.values()].reduce((sum,r)=>sum+r.size,0)};}
 };
}
return Object.freeze({fixtures,phones,areas,create});
});
