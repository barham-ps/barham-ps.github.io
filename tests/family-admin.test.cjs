const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const path=require('node:path');
const read=p=>fs.readFileSync(path.join(__dirname,'..',p),'utf8');
const html=read('families/admin/index.html');
const script=read('families/admin/admin-live.js');
const tick=()=>new Promise(resolve=>setImmediate(resolve));

test('both administration URLs expose the current registry and omit code management',()=>{
  assert.equal(read('families/admin/identity.html'),html);
  for(const phrase of ['إدارة رموز الأسر','إدارة الصلاحية والإلغاء','إصدار رمز جديد','إزالة الأعداد المنتهية','الرموز غير المستخدمة','٩٠ يومًا'])assert.ok(!html.includes(phrase));
  assert.doesNotMatch(script,/relief_household_admin_|revoke-code|issued-code|clearSecret/);
  assert.doesNotMatch(read('families/legacy.html'),/<form|registry-live\.js/);
});

function setup(admin=true){
  const elements=new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(([,id])=>[id,{
    hidden:true,checked:false,textContent:'',classList:{toggle(){}},
    querySelectorAll(){return[]},replaceChildren(){this.rows=[]},
    insertRow(){const row=[];this.rows.push(row);return{insertCell(){const c={};row.push(c);return c;}}}
  }]));
  const summary={registered:7,persons:32,registration_open:true,updates_open:false};
  const calls=[];
  let authCallback;
  let prints=0;
  const window={addEventListener(){},setInterval(){},print(){prints++},supabase:{createClient(){return {
    auth:{onAuthStateChange(fn){authCallback=fn}},
    async rpc(name,args){calls.push([name,args]);switch(name){
      case 'family_is_admin':return {data:admin};
      case 'family_identity_admin_summary':return {data:{...summary}};
      case 'family_identity_admin_settings':summary.registration_open=args.p_registration;summary.updates_open=args.p_updates;return {data:null};
      default:throw Error('Unexpected RPC '+name);
    }}
  }}}};
  window.top=window.self=window;
  const document={getElementById:id=>elements.get(id),addEventListener(){},hidden:false};
  vm.runInNewContext(script,{window,document,Intl,Date});
  return {elements,calls,summary,signOut:()=>authCallback('SIGNED_OUT'),prints:()=>prints};
}
test('admin shows current totals, saves current settings, closes service and prints',async()=>{
  const {elements:e,calls,summary,signOut,prints}=setup();
  await tick();
  assert.equal(e.get('admin-content').hidden,false);
  assert.equal(e.get('registered').textContent,new Intl.NumberFormat('ar-EG').format(7));
  assert.equal(e.get('report-rows').rows.length,2);
  e.get('updates-open').checked=true;
  await e.get('save-settings').onclick();
  assert.equal(summary.updates_open,true);
  await e.get('close-all').onclick();
  assert.equal(summary.registration_open,false);
  assert.equal(summary.updates_open,false);
  await e.get('pdf').onclick();
  assert.equal(prints(),1);
  assert.ok(calls.every(([n])=>n==='family_is_admin'||n.startsWith('family_identity_admin_')));
  signOut();
  assert.equal(e.get('admin-content').hidden,true);
  assert.equal(e.get('report-rows').rows.length,0);
});
test('non-admin cannot view or change registry',async()=>{
  const {elements:e,calls}=setup(false);
  await tick();
  assert.equal(e.get('admin-content').hidden,true);
  await e.get('close-all').onclick();
  assert.deepEqual(calls.map(c=>c[0]),['family_is_admin']);
});
