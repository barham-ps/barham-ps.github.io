const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const path=require('node:path');
const read=p=>fs.readFileSync(path.join(__dirname,'..',p),'utf8');
const html=read('families/admin/identity.html');
const script=read('families/admin/admin-live.js');
const tick=()=>new Promise(resolve=>setImmediate(resolve));

test('both administration URLs expose the current registry and omit code management',()=>{
  assert.equal(read('families/admin/index.html'),html);
  for(const phrase of ['إدارة رموز الأسر','إدارة الصلاحية والإلغاء','إصدار رمز جديد','إزالة الأعداد المنتهية','الرموز غير المستخدمة','٩٠ يومًا'])assert.ok(!html.includes(phrase));
  assert.doesNotMatch(script,/relief_household_admin_|revoke-code|issued-code|clearSecret/);
  assert.equal(fs.existsSync(path.join(__dirname,'../families/legacy.html')),false);
});

function setup(admin=true,options={}){
  const elements=new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(([,id])=>[id,{
    hidden:true,checked:false,textContent:'',value:'',setAttribute(){},reset(){},scrollIntoView(){},classList:{toggle(){}},
    querySelectorAll(){return[]},append(){},replaceChildren(){this.rows=[]},
    insertRow(){const row=[];this.rows.push(row);return{insertCell(){const c={append(){}};row.push(c);return c;}}}
  }]));
  const summary={camp_count:1,registered:7,persons:32,verified:5,pending:2,today:7,needs:3,registration_open:true,updates_open:false};
  const records=Array.from({length:7},(_,i)=>({name:'اسم تجريبي '+i,ref:i.toString(16).padStart(64,'0'),review_status:i<5?'verified':'pending',needs_mask:i<3?1:0,identity:'001230123',phone:'0590004567',area:'منطقة اختبار',persons:i<4?5:4,created_at:'2026-12-01T12:00:00Z',updated_at:'2026-12-01T12:00:00Z'}));
  const calls=[];
  let mfaTime=options.stale?0:Math.floor(Date.now()/1000),challenges=0;
  let authCallback;
  let prints=0;const downloads=[];let pdfRows;
  const events={},timers=new Map();
  const listen=(name,handler)=>{events[name]=handler;};
  const window={FAMILY_SECURITY_CONFIG:{apiFetch:()=>{throw Error('No network in fixtures');}},AdminExportPin:{async confirm(client,scope,active,required){calls.push(['family_admin_export_authorize',{p_scope:scope}]);return options.pinDenied?null:(active()?'admin':null);}},ReliefReport:{async buildPdf(rows){pdfRows=rows;return new Blob(['%PDF-1.4'],{type:'application/pdf'});}},addEventListener:listen,setInterval(){},print(){prints++},confirm(){return true},prompt(){return options.cancel?null:'123456'},supabase:{createClient(){return {
    auth:{onAuthStateChange(fn){authCallback=fn},mfa:{
      async getAuthenticatorAssuranceLevel(){return {data:{currentLevel:'aal2',currentAuthenticationMethods:[{method:'totp',timestamp:mfaTime}]}};},
      async listFactors(){return {data:{totp:[{id:'synthetic-factor',status:'verified'}]}};},
      async challengeAndVerify(){challenges++;if(options.fail)return {error:{}};mfaTime=Math.floor(Date.now()/1000);return {data:{}};}
    }},
    async rpc(name,args){calls.push([name,args]);switch(name){
      case 'family_is_admin':return {data:options.isAdmin?await options.isAdmin():admin};
      case 'family_identity_admin_summary':return {data:{...summary}};
      case 'family_identity_admin_camp_view':return {data:[{row:1,name:'اختبار',identity:'001230123',phone:'0590004567',repeated_id:true,registered_match:false}]};
      case 'family_identity_admin_private_report':if(options.delay)await options.delay;return {data:{...summary,generated_at:'2026-12-01T12:00:00Z',records,camp:[{row:1,name:'اختبار',identity:'001230123',phone:'0590004567',repeated_id:true,registered_match:false}]}};
      case 'family_identity_admin_export_event':return {data:null};
      case 'family_identity_admin_activity':return {data:[]};
      case 'family_identity_admin_institutions':return {data:[{id:'example-org',name:'Test organization',email:'test@example.invalid',active:true,consents:0}]};
      case 'family_identity_admin_institution_report':return {data:{institution:'Test organization',email:'test@example.invalid',registered:0,persons:0,records:[],generated_at:'2026-12-01T12:00:00Z'}};
      case 'family_identity_admin_settings':summary.registration_open=args.p_registration;summary.updates_open=args.p_updates;return {data:null};
      default:throw Error('Unexpected RPC '+name);
    }}
  }}}};
  window.top=window.self=window;
  const document={body:{append(){}},createElement(){return{click(){if(this.download)downloads.push(this.download)},remove(){}}},getElementById:id=>elements.get(id),addEventListener:listen,hidden:false};
  vm.runInNewContext(script,{window,document,Intl,Date,Blob,URL:{createObjectURL(){return 'blob:test'},revokeObjectURL(){}},clearTimeout:id=>timers.delete(id),setTimeout:(fn,ms)=>{const id=Symbol();timers.set(id,{fn,ms});return id;}});
  return {elements,calls,summary,events,document,timers,authCallback,
    expire(ms){for(const [id,t] of [...timers])if(t.ms===ms){timers.delete(id);t.fn();}},
    visibility(hidden){document.hidden=hidden;events.visibilitychange();},challenges:()=>challenges,signOut:()=>authCallback('SIGNED_OUT'),prints:()=>prints,downloads,pdfRows:()=>pdfRows};
}
test('admin shows current totals, saves current settings, closes service and downloads PDF',async()=>{
  const {elements:e,calls,summary,signOut,prints,downloads,pdfRows}=setup();
  await tick();
  assert.equal(e.get('admin-content').hidden,false);
  assert.equal(e.get('registered').textContent,new Intl.NumberFormat('ar-EG').format(7));
  assert.equal(e.get('report-rows').rows.length,7);
  e.get('updates-open').checked=true;
  await e.get('save-settings').onclick();
  assert.equal(summary.updates_open,true);
  await e.get('close-all').onclick();await tick();
  assert.equal(summary.registration_open,false);
  assert.equal(summary.updates_open,false);
  await e.get('pdf').onclick();await tick();
  assert.equal(prints(),0);assert.match(downloads[0],/\.pdf$/);assert.equal(pdfRows()[0][2],'001230123');assert.equal(pdfRows()[0][3],'0590004567');
  assert.ok(calls.some(([n,a])=>n==='family_identity_admin_private_report'&&a.p_confirm===true&&a.p_kind==='pdf'));
  await e.get('load-detail').onclick();await tick();
  assert.equal(e.get('detail-rows').rows[0][2].textContent,'•••••0123');
  assert.equal(e.get('detail-rows').rows[0][3].textContent,'•••••4567');
  await e.get('toggle-identifiers').onclick();
  assert.equal(e.get('detail-rows').rows[0][2].textContent,'001230123');
  assert.equal(e.get('detail-rows').rows[0][3].textContent,'0590004567');
  await e.get('toggle-identifiers').onclick();
  assert.equal(e.get('detail-rows').rows[0][2].textContent,'•••••0123');
  assert.equal(e.get('detail-rows').rows.length,7);
  assert.equal(e.get('details').hidden,false);
  assert.equal(e.get('report-certification').hidden,false);
  assert.match(e.get('report-reference').textContent,/AB-REG-/);
  assert.ok(calls.every(([n])=>n==='family_is_admin'||n==='family_admin_export_authorize'||n.startsWith('family_identity_admin_')));
  signOut();
  assert.equal(e.get('admin-content').hidden,true);
  assert.equal(e.get('report-rows').rows.length,0);
  assert.equal(e.get('detail-rows').rows.length,0);
  assert.equal(e.get('report-certification').hidden,true);
  assert.equal(e.get('report-reference').textContent,'');
});
test('non-admin cannot view or change registry',async()=>{
  const {elements:e,calls}=setup(false);
  await tick();
  assert.equal(e.get('admin-content').hidden,true);
  await e.get('close-all').onclick();await tick();
  assert.deepEqual(calls.map(c=>c[0]),['family_is_admin']);
});

test('registration accepts four or more parts, keeps ID to 9 digits, and has three password toggles',()=>{
 const source=read('families/registry-identity.js'), form=read('families/index.html');
 assert.match(source,/p_name\.split\(' '\)\.length<4/);
 assert.match(source,/goodId=s=>\/\^\\d\{9\}\$\//);
 for(const id of ['register-password','register-confirm','verify-password'])assert.ok(form.includes('aria-controls="'+id+'"'));
 assert.match(read('database/family_identity_upgrade_v2.sql'),/\{3,\}/);
});


test('external draft excludes family names, identity, phones and statistics',async()=>{
 const {elements:e,summary}=setup();
 await tick();
 e.get('org-name').value='Test organization';
 await e.get('draft-en').onclick();await tick();
 assert.doesNotMatch(e.get('outreach-message').value,/Verified households:/);
 assert.doesNotMatch(e.get('outreach-message').value,/0123|4567|اسم تجريبي/);
 summary.verified=1;summary.pending=6;
 await e.get('draft-en').onclick();await tick();
 assert.doesNotMatch(e.get('outreach-message').value,/Verified households:/);
});

test('institution registry replaces aggregate sharing, name field is blank and detailed export requires selected recipient',async()=>{
 const form=read('families/index.html');
 assert.doesNotMatch(form.match(/<input id="register-name"[^>]*>/)[0],/placeholder=|value=/);
 assert.doesNotMatch(html,/share-aggregate|تنزيل ملخص آمن للمشاركة/);
 assert.match(html,/id="share-detailed"/);
 const {elements:e,calls}=setup();await tick();
 e.get('share-detailed').onclick();await tick();
 assert.ok(!calls.some(([n])=>n==='family_identity_admin_institution_report'));
 await e.get('load-institution-list').onclick();await tick();
 e.get('institution-select').value='example-org';e.get('institution-select').onchange();
 await e.get('share-detailed').onclick();await tick();
 assert.ok(calls.some(([n,a])=>n==='family_identity_admin_institution_report'&&a.p_institution==='example-org'&&a.p_confirm===true));
 assert.match(e.get('admin-message').textContent,/لا توجد أسر وافقت/);
});

test('complete private Excel and recipient Excel preserve identifiers and have styled print-ready registry',()=>{
 const report=require('../families/admin/report-xlsx.js');
 const data=[[1,'اسم تجريبي','001230123','0590004567','منطقة اختبار',8,'1 ديسمبر 2026','1 ديسمبر 2026','الغذاء','معتمدة']];
 const bytes=Buffer.from(report.buildDetailed(data,1,8,'1 ديسمبر 2026',[['الأسر المسجلة',1]],'AB-REG-DEMO')).toString('utf8');
 for(const pattern of [/001230123/,/0590004567/,/رقم الهوية الكامل/,/رقم الجوال الكامل/,/showGridLines="0"/,/rightToLeft="1"/,/xl\/media\/emblem.png/,/xl\/media\/seal.png/,/AB-REG-DEMO/,/اعتماد وتوقيع المسؤول المخوّل/,/orientation="landscape"/,/fitToWidth="1"/,/سجل الأسر/,/الإحصاءات/])assert.match(bytes,pattern);
 assert.doesNotMatch(bytes,/آخر ٤|محجوبان|<pane /);
 const institution=Buffer.from(report.buildInstitution([data[0].concat('1 ديسمبر 2026')],1,8,'1 ديسمبر 2026',{name:'Test org',email:'org@example.invalid'})).toString('utf8');
 assert.match(institution,/تاريخ الموافقة/);
 assert.match(institution,/xl\/media\/seal.png/);
 assert.match(html,/report-seal\.svg/);
 assert.match(institution,/org@example.invalid/);
});


test('Gmail outreach stays inside authenticated administrative area and requires explicit confirmation',()=>{
 for(const id of ['gmail-status','gmail-connect','gmail-recipients','gmail-files','gmail-confirm','gmail-send','gmail-results'])assert.ok(html.includes('id="'+id+'"'));
 assert.match(script,/ids\.length>100/);assert.match(script,/generalOnly:true/);assert.match(script,/mailHandle/);
 assert.match(script,/functions\.invoke\('relief-gmail'/);
 assert.doesNotMatch(script,/RELIEF_GMAIL_CLIENT_SECRET|RELIEF_GMAIL_TOKEN_KEY/);
 const gateway=read('supabase/functions/relief-gmail/index.ts');
 assert.match(gateway,/claims\.aal!=="aal2"/);assert.match(gateway,/family_identity_admin_institutions/);assert.match(gateway,/g\.email!==SENDER/);assert.match(gateway,/https:\/\/www\.googleapis\.com\/auth\/gmail\.send/);assert.match(gateway,/generalOnly!==true/);assert.match(gateway,/p\.ids\.length>4/);
});

test('stale MFA requires a fresh challenge before any detailed report request',async()=>{
  const {elements:e,calls,challenges}=setup(true,{stale:true});
  await tick();await e.get('load-detail').onclick();await tick();
  assert.equal(challenges(),1);
  assert.ok(calls.some(([name])=>name==='family_identity_admin_private_report'));
});
test('canceled or rejected MFA never requests or downloads the private report',async()=>{
  for(const options of [{stale:true,cancel:true},{stale:true,fail:true}]){
    const {elements:e,calls,downloads}=setup(true,options);
    await tick();await e.get('xlsx').onclick();await tick();
    assert.equal(downloads.length,0);
    assert.ok(!calls.some(([name])=>name==='family_identity_admin_private_report'));
    assert.equal(e.get('admin-content').hidden,false);
  }
});

test('wrong or canceled export PIN prevents report, PDF, Excel and aggregate downloads',async()=>{
 const {elements:e,calls,downloads}=setup(true,{pinDenied:true});
 await tick();
 for(const id of ['xlsx','pdf','summary-xlsx']){
  await e.get(id).onclick();await tick();
 }
 assert.equal(downloads.length,0);
 assert.ok(!calls.some(([name])=>name==='family_identity_admin_private_report'||name==='family_identity_admin_export_event'));
 assert.equal(calls.filter(([name])=>name==='family_admin_export_authorize').length,3);
});


test('unmasked IDs expire after a minute and inactive report data is removed',async()=>{
 const x=setup(), e=x.elements;
 await tick();
 e.get('load-detail').onclick();await tick();
 e.get('toggle-identifiers').onclick();
 assert.equal(e.get('detail-rows').rows[0][2].textContent,'001230123');
 const initial=[...x.timers.keys()];
 x.events.keydown({isTrusted:false});
 assert.deepEqual([...x.timers.keys()],initial);
 x.events.keydown({isTrusted:true});
 assert.notDeepEqual([...x.timers.keys()],initial);
 x.expire(60000);
 assert.equal(e.get('detail-rows').rows[0][2].textContent,'•••••0123');
 assert.equal(e.get('detail-rows').rows[0][3].textContent,'•••••4567');
 e.get('registry-search').value='synthetic';
 x.expire(300000);
 assert.equal(e.get('details').hidden,true);
 assert.equal(e.get('detail-rows').rows.length,0);
 assert.equal(e.get('registry-search').value,'');
 assert.equal(e.get('report-reference').textContent,'');
 assert.equal(x.timers.size,0);
});
test('visibility and history discard data and obtain fresh authorization before repaint',async()=>{
 let admin=true;
 const x=setup(true,{isAdmin:()=>admin}), e=x.elements;
 await tick();e.get('load-detail').onclick();await tick();
 e.get('gmail-subject').value='synthetic';x.visibility(true);
 assert.equal(e.get('admin-content').hidden,true);
 assert.equal(e.get('registered').textContent,'—');
 assert.equal(e.get('gmail-subject').value,'');
 assert.equal(e.get('detail-rows').rows.length,0);
 x.visibility(false);
 assert.equal(e.get('admin-content').hidden,true);
 await tick();assert.equal(e.get('admin-content').hidden,false);
 assert.equal(e.get('details').hidden,true);
 admin=false;
 x.events.pagehide();x.events.pageshow({persisted:true});
 await tick();
 assert.equal(x.calls.filter(c=>c[0]==='family_is_admin').length,3);
 assert.equal(e.get('admin-content').hidden,true);
 assert.equal(x.calls.at(-1)[0],'family_is_admin');
});
test('account switch invalidates an outstanding report even if the request succeeds',async()=>{
 let resume;
 const delay=new Promise(r=>{resume=r;});
 const x=setup(true,{delay}),e=x.elements;
 x.authCallback('INITIAL_SESSION',{user:{id:'fixture-a'}});
 await tick();e.get('load-detail').onclick();await tick();
 assert.equal(x.calls.at(-1)[0],'family_identity_admin_private_report');
 x.authCallback('TOKEN_REFRESHED',{user:{id:'fixture-a'}});
 assert.equal(e.get('admin-content').hidden,false);
 x.authCallback('SIGNED_IN',{user:{id:'fixture-b'}});
 resume();await tick();
 assert.equal(e.get('admin-content').hidden,true);
 assert.equal(e.get('detail-rows').rows.length,0);
 assert.equal(x.timers.size,0);
});

test('camp intake requires the private report, masks identifiers and clears on hide',async()=>{
 const {elements:e,calls,visibility}=setup();
 await tick();
 e.get('camp-load').onclick();await tick();
 assert.ok(!calls.some(([n])=>n==='family_identity_admin_camp_view'));
 e.get('load-detail').onclick();await tick();
 assert.equal(e.get('camp-panel').hidden,false);
 assert.equal(e.get('intake-count').textContent,'١');
 const body=e.get('camp-body');
 assert.equal(body.rows.length,1);
 assert.equal(body.rows[0][2].textContent,'•••••0123');
 assert.match(body.rows[0][4].textContent,/مكررة/);
 e.get('camp-filter').value='match';e.get('camp-filter').onchange();
 assert.equal(body.rows.length,0);
 e.get('camp-filter').value='';e.get('camp-search').value='٠١٢٣';e.get('camp-search').oninput();
 assert.equal(body.rows.length,1);
 visibility(true);
 assert.equal(e.get('camp-panel').hidden,true);
 assert.equal(body.rows.length,0);
 assert.equal(e.get('camp-search').value,'');
});

test('private exports separate camp rows and repeat signature fields on each PDF page',async()=>{
 const camp=Array.from({length:31},(_,i)=>[i+1,'اختبار','012345678','0591234567','للمراجعة']);
 const source=read('families/admin/report-xlsx.js');
 const window={},pages=[];
 let lines=[];
 class Image{set src(v){this.onload();}}
 const ctx={fillText(t){lines.push(t);},drawImage(){},fillRect(){},measureText(t){return {width:t.length*10};}};
 const document={createElement(){return {getContext:()=>ctx,toDataURL(){pages.push(lines);lines=[];return 'data:image/jpeg;base64,AA==';}};}};
 vm.runInNewContext(source,{window,document,Image,atob,TextEncoder,Blob,setTimeout});
 const api=window.ReliefReport;
 const xlsx=Buffer.from(api.buildDetailed([],0,0,'test',[['الأسر المسجلة',0]],'ref',camp)).toString();
 assert.match(xlsx,/sheet name="مخيم"/);
 assert.match(xlsx,/xl\/drawings\/drawing3.xml/);
 assert.equal(xlsx.split('0591234567').length-1,31);
 const pdf=await api.buildPdf([],0,0,'test','ref',()=>true,camp);
 assert.equal(pdf.type,'application/pdf');
 assert.ok(pages.length>=3);
 assert.ok(pages.slice(1).every(page=>page.some(t=>t.includes('ملحق مخيم'))));
 assert.ok(pages.every(page=>page.some(t=>t.includes('التوقيع:'))));
 assert.equal(pages.flat().filter(t=>t==='0591234567').length,31);
 assert.ok(!pages[0].includes('0591234567'));
});
