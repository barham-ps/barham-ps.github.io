(()=>{const menu=document.querySelector('.region-nav');const nav=[...menu.querySelectorAll('[data-region]')];const panels=[...document.querySelectorAll('[data-panel]')];let active='gaza';function valid(id){return panels.some(p=>p.id===id)}function select(id,scroll=false){if(!valid(id))return;active=id;panels.forEach(p=>p.hidden=p.id!==id);nav.forEach(a=>{if(a.dataset.region===id)a.setAttribute('aria-current','true');else a.removeAttribute('aria-current')});if(scroll){const rect=menu.getBoundingClientRect();if(rect.top<8||rect.bottom>window.innerHeight)menu.scrollIntoView({block:'start',behavior:'auto'});}}function sync(scroll=false){const id=location.hash.slice(1);if(valid(id))select(id,scroll);else if(!id)select('gaza',false);}select(valid(location.hash.slice(1))?location.hash.slice(1):'gaza');nav.forEach(a=>a.addEventListener('click',e=>{if(e.ctrlKey||e.metaKey||e.shiftKey||e.altKey||e.button!==0)return;e.preventDefault();const id=a.dataset.region;if(location.hash!=='#'+id)history.pushState(null,'','#'+id);select(id,true);}));window.addEventListener('hashchange',()=>sync(true));window.addEventListener('popstate',()=>sync(true));let opened=[];window.addEventListener('beforeprint',()=>{opened=[...document.querySelectorAll('.sources')].filter(d=>!d.open);opened.forEach(d=>d.open=true)});window.addEventListener('afterprint',()=>opened.forEach(d=>d.open=false));})();
(async()=>{
 const el=(t,p,s,c)=>{const n=document.createElement(t);if(c)n.className=c;if(s!==undefined)n.textContent=s;p.append(n);return n;};
 const regions=['gaza','westbank'];
 const search=document.getElementById('memorial-search'),searchStatus=document.getElementById('memorial-search-status');
 const normalize=v=>String(v||'').normalize('NFKC').replace(/[\u064b-\u065f\u0670\u0640]/g,'').replace(/[أإآٱ]/g,'ا').replace(/ى/g,'ي').trim().toLowerCase();
 function filter(){const query=normalize(search.value),terms=query.split(/\s+/).filter(Boolean);let count=0;for(const article of document.querySelectorAll('.honor-record')){const match=terms.every(t=>normalize(article.dataset.search).includes(t));article.hidden=!match;if(match)count++;}searchStatus.textContent=query?'النتائج في غزة والضفة: '+new Intl.NumberFormat('ar').format(count):'';}
 search.addEventListener('input',filter);
 function showPhoto(url,caption){const d=el('dialog',document.body,undefined,'memorial-photo-dialog');const close=el('button',d,'إغلاق ×');close.type='button';close.onclick=()=>d.close();const im=el('img',d);im.src=url;im.alt=caption;el('p',d,caption);d.addEventListener('close',()=>d.remove(),{once:true});d.showModal();close.focus();}
 try{
 const c=window.supabase.createClient('https://vfxxghfmkmgdqrczeowx.supabase.co','sb_publishable_-LW-iVjvk4hmvdzcR9jgYw_my4buOkw',{global:{fetch:window.FAMILY_SECURITY_CONFIG.apiFetch},auth:{persistSession:false,autoRefreshToken:false,detectSessionInUrl:false,storageKey:'memorial-public-only'}});
 const r=await c.from('family_martyrs').select('id,region,full_name,date_label,place,age_label,narrative,featured_caption,sort_order,sources').eq('published',true).order('sort_order').order('id');if(r.error)throw r.error;
 for(const region of regions){const section=document.getElementById(region),list=section.querySelector('.honor-list'),rows=r.data.filter(x=>x.region===region);list.replaceChildren();section.querySelector('.section-count').textContent=new Intl.NumberFormat('ar').format(rows.length)+' في السجل';if(!rows.length)el('p',list,'لا توجد أسماء منشورة.');
 for(const [i,row] of rows.entries()){
 const article=el('article',list,undefined,'honor-record'+(row.featured_caption?' featured':''));article.dataset.search=[row.full_name,row.place,row.date_label].join(' ');el('div',article,new Intl.NumberFormat('ar',{minimumIntegerDigits:2}).format(i+1),'record-index').setAttribute('aria-hidden','true');const body=el('div',article,undefined,'record-content'),title=el('div',body,undefined,'record-title');
 if(row.featured_caption)el('span',title,row.featured_caption,'featured-caption');el('h3',title,row.full_name);if(row.date_label)el('time',title,row.date_label);const meta=el('div',body,undefined,'record-meta');if(row.place)el('span',meta,row.place);if(row.age_label)el('span',meta,row.age_label);if(row.narrative)el('p',body,row.narrative);if(row.sources){const d=el('details',body,undefined,'sources');el('summary',d,'المصادر والملاحظات');el('p',d,row.sources);}
 const d=el('details',body,undefined,'martyr-gallery');el('summary',d,'معرض الصور');const grid=el('div',d,undefined,'martyr-photos');let loadedUntil=0,loading=false;
 d.addEventListener('toggle',async()=>{if(!d.open||loading||Date.now()<loadedUntil)return;loading=true;grid.replaceChildren();el('p',grid,'جارٍ التحميل…');try{
 const p=await c.from('family_martyr_photos').select('object_path,caption,position').eq('martyr_id',row.id).eq('published',true).order('position').limit(30);if(p.error)throw p.error;grid.replaceChildren();if(!p.data.length){el('p',grid,'لا توجد صور منشورة.');loadedUntil=Date.now()+30000;return;}
 const bucket=c.storage.from('family-martyr-photos'), signed=await bucket.createSignedUrls(p.data.map(x=>x.object_path),300);if(signed.error)throw signed.error;
 for(const [index,photo] of p.data.entries()){const url=signed.data.find(x=>x.path===photo.object_path)?.signedUrl;if(!url)continue;const fig=el('figure',grid,undefined,index===0?'gallery-cover':undefined),a=el('a',fig);a.href=url;a.target='_blank';a.rel='noopener noreferrer';a.addEventListener('click',async e=>{if(e.ctrlKey||e.metaKey||e.shiftKey||e.altKey)return;e.preventDefault();const fresh=await bucket.createSignedUrl(photo.object_path,120);if(!fresh.error)showPhoto(fresh.data.signedUrl,photo.caption||row.full_name);else{grid.replaceChildren();el('p',grid,'الصورة غير متاحة. أعد فتح المعرض.');loadedUntil=0;}});const im=el('img',a);im.alt=photo.caption||('صورة '+row.full_name);im.loading='lazy';im.decoding='async';im.src=url;if(photo.caption)el('figcaption',fig,photo.caption);}
 loadedUntil=Date.now()+240000;
 }catch{grid.replaceChildren();el('p',grid,'تعذر تحميل الصور. أعد فتح المعرض.');loadedUntil=0;}finally{loading=false;}});
 }
 }
 filter();
 }catch{for(const region of regions){const s=document.getElementById(region);s.querySelector('.section-count').textContent='غير متاح';const list=s.querySelector('.honor-list');list.replaceChildren();el('p',list,'تعذر تحميل السجل الحالي.');const retry=el('button',list,'إعادة المحاولة','mem-retry');retry.type='button';retry.onclick=()=>location.reload();}}
})();

/* The public memorial keeps its anonymous data client. Only this separate
   session client checks the portal's existing authenticated admin role. */
(()=>{
 const actions=document.getElementById('memorial-admin-actions');
 if(!actions||!window.supabase)return;
 let revision=0;
 function hide(){actions.hidden=true;actions.replaceChildren();}
 hide();
 try{
  const auth=window.supabase.createClient('https://vfxxghfmkmgdqrczeowx.supabase.co','sb_publishable_-LW-iVjvk4hmvdzcR9jgYw_my4buOkw',{global:{fetch:window.FAMILY_SECURITY_CONFIG.apiFetch},auth:{persistSession:true,autoRefreshToken:true,detectSessionInUrl:false}});
  async function verify(){
   const token=++revision;hide();
   try{
    const session=await auth.auth.getSession();
    if(session.error||!session.data.session||token!==revision)return;
    const result=await auth.rpc('family_is_admin');
    if(token!==revision||result.error||result.data!==true)return;
    const link=document.createElement('a');
    link.href='../#martyrs-admin';
    link.textContent='إدارة السجل والصور';
    actions.replaceChildren(link);actions.hidden=false;
   }catch{if(token===revision)hide();}
  }
  auth.auth.onAuthStateChange((event,session)=>{
   ++revision;hide();
   if(session)setTimeout(verify,0);
  });
  window.addEventListener('pageshow',verify);
  document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible')verify();else{++revision;hide();}});
  verify();
 }catch{hide();}
})();
