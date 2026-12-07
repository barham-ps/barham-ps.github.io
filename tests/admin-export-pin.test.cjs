const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),vm=require('node:vm');
const source=fs.readFileSync('admin-export-pin.js','utf8');
function setup({admin=true,allowed=true,roleError=false}={}){
 const nodes=[],calls=[],alerts=[];
 const document={hidden:false,body:{append(){}},addEventListener(){},removeEventListener(){},createElement(tag){
  const e={tag,open:false,value:'',append(){},setAttribute(){},addEventListener(){},remove(){},focus(){},showModal(){this.open=true},close(){this.open=false}};
  nodes.push(e);return e;
 }};
 const window={addEventListener(){},removeEventListener(){},alert(v){alerts.push(v)}};
 vm.runInNewContext(source,{window,document});
 const client={async rpc(name,args){calls.push([name,args]);return name==='family_admin_export_subject'?{data:admin,error:roleError}:{data:allowed}}};
 const check=(scope='portal_download',required=false)=>window.AdminExportPin.confirm(client,scope,()=>true,required);
 const enter=async value=>{await new Promise(r=>setImmediate(r));const input=nodes.find(n=>n.tag==='input');assert.equal(input.type,'password');input.value=value;nodes.find(n=>n.tag==='form').onsubmit({preventDefault(){}});assert.equal(input.value,'');};
 return {check,enter,calls,nodes,alerts};
}
test('ordinary members are never asked for export PIN',async()=>{
 const s=setup({admin:false});assert.equal(await s.check(),'member');assert.equal(s.nodes.length,0);assert.equal(s.calls.length,1);
 await assert.rejects(s.check('portal_download',true));
});
test('admin sends entered digits only to the server and receives explicit confirmation',async()=>{
 const s=setup();const p=s.check('relief_pdf',true);await s.enter('١٢٣٤');assert.equal(await p,'admin');assert.equal(s.calls[1][0],'family_admin_export_authorize');assert.equal(s.calls[1][1].p_pin,'1234');
});
test('server refusal or authorization lookup failure never permits downloads',async()=>{
 const s=setup({allowed:false});const p=s.check();await s.enter('1234');assert.equal(await p,null);assert.equal(s.alerts.length,1);
 const failed=setup({roleError:true});await assert.rejects(failed.check());assert.equal(failed.nodes.length,0);
});
test('PIN cancellation or invalid format never reaches server',async()=>{
 const s=setup();const p=s.check();await s.enter('12');assert.equal(await p,null);assert.equal(s.calls.length,1);
});
test('all sensitive export RPCs require the server-side scoped grant and maintain recent MFA',()=>{
 const sql=fs.readFileSync('database/admin_export_pin_enforce.sql','utf8');
 assert.match(sql,/p_kind<>'view'.*consume_export_pin\('relief_'\|\|p_kind\)/);
 assert.match(sql,/consume_export_pin\('relief_institution'\)/);
 assert.equal((sql.match(/consume_export_pin\(/g)||[]).length,3);
 assert.equal((sql.match(/require_recent_totp\(/g)||[]).length,3);
});
