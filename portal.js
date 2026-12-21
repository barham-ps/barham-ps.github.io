(function() {
  document.documentElement.setAttribute('dir', 'rtl');
  document.documentElement.setAttribute('lang', 'ar');
  var SERV = [
    ['الهوية والملف', 'البطاقة والشهادة والملف الشخصي.'],
    ['العائلة والكفاءات', 'سجل القرابات ودليل المهن الاختياري.'],
    ['الإشعارات والمحتوى', 'الرسائل الخاصة والأرشيف والمناسبات المنشورة.'],
    ['الطلبات والتكافل', 'المبادرات والمقترحات وطلبات التكافل الخاصة.']
  ];
  var $ = function(s, r) {
    return (r || document).querySelector(s)
  };
  var nav = $('#nav');
  var skip = $('.skip-link');
  if (skip) skip.addEventListener('click', e => {
    e.preventDefault();
    var main = $('#main-content');
    if (main) {
      main.focus();
      main.scrollIntoView({
        block: 'start'
      });
    }
  });
  const servicesRoot = $('#services');
  if (servicesRoot) SERV.forEach(function(s) {
    const card = make('div', servicesRoot);
    card.className = 'card';
    make('span', card, 'للأعضاء المعتمدين').className = 'chip c-ok';
    make('h3', card, s[0]);
    make('p', card, s[1]);
  });

  // Palestinian civil time; only the greeting is displayed.
  function familyGreeting(now) {
    var hour = Number(new Intl.DateTimeFormat('en-GB', {
      timeZone: 'Asia/Gaza', hour: '2-digit', hourCycle: 'h23'
    }).format(now));
    return (hour >= 5 && hour < 12 ? 'صباح الخير' :
      hour >= 12 && hour < 17 ? 'نهارك سعيد' : 'مساء الخير');
  }
  function updateFamilyGreeting() {
    var greet = document.getElementById('greet');
    if (!greet) return;
    try {
      var message = familyGreeting(new Date());
      if (greet.textContent !== message) greet.textContent = message;
    } catch (error) {
      greet.textContent = 'مرحبًا';
    }
  }
  updateFamilyGreeting();
  window.setInterval(updateFamilyGreeting, 15000);
  window.addEventListener('pageshow', updateFamilyGreeting);
  document.addEventListener('visibilitychange', function() {
    if (!document.hidden) updateFamilyGreeting();
  });
  var views = [].slice.call(document.querySelectorAll('.view'));
  var hdr = $('#hdr'),
    btn = $('#menuBtn');

  const publicHomeTitle=document.title;
  // Do not retain passwords in inactive forms on shared devices.
  function clearEntryPasswords(routeHash) {
    const ids = routeHash === '#login' ? ['l-pw'] :
      routeHash === '#register' ? ['r-pw', 'r-pw2'] : [];
    for (const id of ids) {
      const field = document.getElementById(id);
      if (field) field.value = '';
    }
  }
  window.addEventListener('pagehide', () => {
    clearEntryPasswords('#login');
    clearEntryPasswords('#register');
  });
  let lastRenderedHash;
  function route() {
    const requestedHash=location.hash||'#home';
    const changed=lastRenderedHash!==requestedHash;
    if (changed) clearEntryPasswords(lastRenderedHash);
    lastRenderedHash=requestedHash;
    var r = (location.hash || '#home').slice(1) || 'home';
    if (r.startsWith('verify/')) r = 'verify';
    if (r.startsWith('news/')) r = 'news';
    var el = document.getElementById('v-' + r) || document.getElementById('v-notfound');
    document.documentElement.dataset.homeRoute=String(r==='home');
    views.forEach(function(v) {
      v.hidden = v !== el
    });
    document.title = r==='home' ? publicHomeTitle : (el.dataset.title ? el.dataset.title + ' | ' : '') + 'آل برهم';
    [].forEach.call(nav.children, function(a) {
      if (a.dataset.r === r || (a.dataset.r === 'news' && r === 'events') || (a.dataset.r === 'heritage' && ['history', 'archive', 'tree', 'stories'].includes(
          r)) || (a.dataset.r === 'community' && ['initiatives', 'contact'].includes(r)) || (a.dataset
          .r === 'membership' && ['verify', 'certificate', 'card', 'verify-demo'].includes(r))) a.setAttribute(
        'aria-current', 'page');
      else a.removeAttribute('aria-current')
    });
    hdr.classList.remove('open');
    btn.setAttribute('aria-expanded', 'false');
    if(changed) window.scrollTo({
      top: 0,
      behavior: 'instant'
    });
  }
  // Explicit entry via query string works even in browsers that strip URL fragments.
  var requestedPage = new URLSearchParams(location.search).get('page');
  if (['register', 'certificate', 'login', 'account', 'admin', 'member-hub', 'member-services-admin', 'reset',
      'news-admin', 'martyrs-admin', 'mfa', 'security', 'correspondence', 'correspondence-admin', 'verify', 'news'
    ].includes(requestedPage) && !/access_token=|error=|code=/.test(location.hash)) {
    var entry = new URL(location.href);
    entry.searchParams.delete('page');
    entry.hash = requestedPage;
    history.replaceState(null, '', entry.toString());
  }
  window.addEventListener('hashchange', route);
  route();
  btn.addEventListener('click', function() {
    var o = hdr.classList.toggle('open');
    btn.setAttribute('aria-expanded', String(o));
  });
  function closeMenu(returnFocus=false){
    if(!hdr.classList.contains('open'))return;
    hdr.classList.remove('open');btn.setAttribute('aria-expanded','false');
    if(returnFocus)btn.focus();
  }
  document.addEventListener('keydown',e=>{if(e.key==='Escape')closeMenu(true);});
  document.addEventListener('click',e=>{if(!hdr.contains(e.target)||e.target.closest?.('nav.main a'))closeMenu();});

  var same = $('#r-same');

  function syncWa() {
    $('#r-wa').disabled = same.checked;
    $('#r-wcc').disabled = same.checked;
  }
  same.addEventListener('change', syncWa);
  syncWa();

  function show(id, t, err) {
    var m = $(id);
    m.hidden = false;
    m.className = 'msg' + (err ? ' err' : '');
    m.textContent = t;
  }
  var authClient;

  function passkeysForOrigin(config=window.FAMILY_SECURITY_CONFIG,origin=location.origin){return config?.passkeysEnabled===true&&origin==='https://barham-ps.github.io';}
  function client() {
    if (!window.supabase) throw Error('تعذر تحميل مكتبة الاتصال؛ افتح الموقع في متصفح Chrome');
    return authClient || (authClient = window.supabase.createClient('https://vfxxghfmkmgdqrczeowx.supabase.co',
      'sb_publishable_-LW-iVjvk4hmvdzcR9jgYw_my4buOkw', {global:{fetch:window.FAMILY_SECURITY_CONFIG.apiFetch},
        auth: {
          experimental: {passkey: passkeysForOrigin()},
          persistSession: true,
          autoRefreshToken: true,
          detectSessionInUrl: true
        }
      }));
  }

  function phone(cc, v) {
    v = String(v || '').trim().replace(/[٠-٩]/g, x => String('٠١٢٣٤٥٦٧٨٩'.indexOf(x))).replace(/[۰-۹]/g, x => String('۰۱۲۳۴۵۶۷۸۹'.indexOf(x))).replace(/[\s()-]/g, '');
    if (v.startsWith('00')) v = '+' + v.slice(2);
    return v.startsWith('+') ? v : cc + v.replace(/^0+/, '');
  }
  function formatPortalTime(value){
    const d=new Date(value);if(!value||!Number.isFinite(d.getTime()))return 'غير متاح';
    return new Intl.DateTimeFormat('ar-PS',{year:'numeric',month:'long',day:'numeric',hour:'2-digit',minute:'2-digit',hour12:true,timeZone:'Asia/Gaza'}).format(d)+' — توقيت غزة';
  }
  var statusLabels = {
    pending_email: 'بانتظار تأكيد البريد',
    under_review: 'قيد المراجعة',
    more_info: 'مطلوب استكمال معلومات',
    approved: 'معتمدة',
    rejected: 'مرفوضة',
    suspended: 'موقوفة',
    revoked: 'ملغاة'
  };
  var panel = document.createElement('section');
  panel.className = 'view';
  panel.id = 'v-account';
  panel.hidden = true;
  panel.dataset.title = 'حسابي';
  panel.append(document.getElementById('tpl-account-shell').content.cloneNode(true));
  document.querySelector('main').appendChild(panel);
  views.push(panel);
  async function account() {
    var session = await client().auth.getSession();
    if (session.error) {
      $('#account-status').textContent = 'تعذر استعادة الجلسة. تحقق من الاتصال ثم أعد المحاولة.';
      return;
    }
    if (!session.data.session) {
      location.hash = 'login';
      return;
    }
    var s = await client().auth.getUser();
    if (s.error || !s.data.user) {
      $('#account-status').textContent = 'تعذر التحقق من الحساب. أعد المحاولة عند استقرار الاتصال.';
      return;
    }
    var u = s.data.user;
    if(location.hash!=='#account'||recoveredSession?.user.id!==u.id)return;
    memberQuick.hidden=hubLink.hidden=mailShortcut.hidden=certShortcut.hidden=adminShortcut.hidden=true;
    $('#member-welcome').textContent = 'العضو: ' + (u.user_metadata?.full_name || u.email);
    $('#member-email').textContent = u.email;
    const adminCheck=client().rpc('family_is_admin');
    Promise.resolve(adminCheck).then(adm=>{if(location.hash==='#account'&&recoveredSession?.user.id===u.id)adminShortcut.hidden=adm.error||adm.data!==true;}).catch(()=>{});
    var q = await client().from('member_applications').select('full_name,status,membership_number,submitted_at').eq(
      'auth_user_id', u.id).maybeSingle();
    if(location.hash!=='#account'||recoveredSession?.user.id!==u.id)return;
    if (q.error) {
      $('#account-status').textContent = 'تعذر قراءة حالة الطلب.';
      return;
    }
    $('#account-status').dataset.state = q.data?.status || 'incomplete';
    $('#account-status').textContent = q.data ? 'حالة العضوية: ' + (statusLabels[q.data.status] || 'قيد المراجعة') +
      (q.data.membership_number ? ' | رقم العضوية: ' + q.data.membership_number : '') :
      'أكمل طلب عضويتك بعد تأكيد البريد.';
    $('#completeForm').hidden = !!q.data;
    $('#member-number').textContent = q.data?.membership_number || 'لم يصدر بعد';
    $('#member-certificate').hidden = q.data?.status !== 'approved';
    hubLink.hidden = q.data?.status !== 'approved';
    mailShortcut.hidden = q.data?.status !== 'approved';
    memberQuick.hidden = q.data?.status !== 'approved';
    if(q.data?.full_name)$('#member-welcome').textContent='العضو: '+q.data.full_name;
    if (q.data?.status === 'approved') {
      hubLink.textContent='خدمات الأعضاء';
      mailShortcut.textContent='مراسلاتي';
      Promise.resolve(client().from('family_correspondence').select('id',{count:'exact',head:true}).eq('user_id',u.id).not('reply','is',null)).then(result=>{
        if(location.hash==='#account'&&recoveredSession?.user.id===u.id&&!result.error&&result.count)
          mailShortcut.textContent='مراسلاتي ('+result.count+' رد)';
      }).catch(()=>{});
      Promise.resolve(client().from('family_member_notices').select('id',{count:'exact',head:true}).eq('user_id',u.id).is('read_at',null)).then(notice=>{if(location.hash==='#account'&&recoveredSession?.user.id===u.id)hubLink.textContent='خدمات الأعضاء'+(!notice.error&&notice.count?' ('+notice.count+' إشعارات جديدة)':'');}).catch(()=>{});
    }
    var m = u.user_metadata || {};
    $('#c-name').value = m.full_name || '';
    $('#c-phone').value = m.phone || '';
    $('#c-wa').value = m.whatsapp || '';
  }
  async function submitApplication(name, p, w) {
    var z = await client().rpc('submit_family_application', {
      p_name: name,
      p_phone: p,
      p_whatsapp: w,
      p_consent: true
    });
    if (z.error) throw Error('تعذر تقديم الطلب. تحقق من تأكيد البريد وصحة الأرقام.');
  }

  function validNewPassword(value) {
    const length = Array.from(value).length;
    return length >= 15 && length <= 128;
  }

  // Only the first five SHA-1 hex characters leave this browser, and only on submission.
  const authMailMaintenance = 'خدمة إرسال البريد متوقفة مؤقتًا للصيانة. لا تطلب رمزًا جديدًا الآن؛ حاول لاحقًا.';
  const mailCheckFailed = 'تعذر التحقق من خدمة البريد. تحقق من اتصالك بالإنترنت ثم حاول مجددًا.';
  async function authEmailAvailable() {
    if(navigator.onLine===false)return null;
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 8000);
      try {
        const result = await client().rpc('family_auth_mail_available').abortSignal(controller.signal);
        return result.error || typeof result.data !== 'boolean' ? null : result.data;
      } finally { clearTimeout(timer); }
    } catch (_) { return null; }
  }

  async function passwordLeakState(password, fetcher = fetch, cryptoApi = crypto) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    try {
      const digest = await cryptoApi.subtle.digest('SHA-1', new TextEncoder().encode(password));
      const hash = Array.from(new Uint8Array(digest), x => x.toString(16).padStart(2,'0')).join('').toUpperCase();
      const response = await fetcher('https://api.pwnedpasswords.com/range/' + hash.slice(0,5), {
        headers: {'Add-Padding':'true'}, credentials:'omit', cache:'no-store', referrerPolicy:'no-referrer', redirect:'error', signal:controller.signal
      });
      if (!response.ok || !response.body || Number(response.headers.get('Content-Length')) > 262144) return 'unavailable';
      const reader=response.body.getReader(),decoder=new TextDecoder('utf-8',{fatal:true});
      let raw='',size=0;
      for (;;) {
        const {value,done}=await reader.read();if(done)break;
        size+=value.byteLength;if(size>262144){await reader.cancel();return 'unavailable';}
        raw+=decoder.decode(value,{stream:true});
      }
      const lines = (raw+decoder.decode()).trim().split(/\r?\n/);
      if (!lines.length || !lines.every(x => /^[A-F0-9]{35}:[0-9]{1,12}$/i.test(x))) return 'unavailable';
      return lines.some(x => x.slice(0,35).toUpperCase() === hash.slice(5) && Number(x.slice(36)) > 0) ? 'leaked' : 'not-found';
    } catch (_) { return 'unavailable'; }
    finally { clearTimeout(timer); }
  }

  async function requirePasswordScreen(password) {
    const result = await passwordLeakState(password);
    if (result === 'leaked') return 'كلمة المرور ظهرت في تسريبات سابقة. اختر كلمة مرور مختلفة.';
    if (result === 'unavailable') return 'تعذر فحص كلمة المرور المسربة. تحقق من الاتصال ثم أعد المحاولة.';
    return '';
  }

  for (const form of [$('#regForm')]) {
    make('p', form, 'تُفحص كلمة المرور الجديدة عند الإرسال عبر HIBP باستخدام خمسة محارف من بصمتها فقط؛ لا تُرسل كلمة المرور أو بصمتها الكاملة للخدمة.');
  }

  function authError(err) {
    var code = err.code || err.error_code || '';
    var messages = {
      email_address_not_authorized: 'خدمة البريد الحالية لا تسمح بهذا العنوان. يجب تفعيل SMTP في Supabase.',
      over_email_send_rate_limit: 'تم تجاوز حد إرسال رسائل التأكيد. حاول لاحقًا.',
      signup_disabled: 'إنشاء الحسابات معطل في إعدادات Supabase.',
      email_provider_disabled: 'مزود البريد غير مفعّل.',
      weak_password: 'كلمة المرور لا تحقق شروط الأمان.',
      email_exists: 'تم استلام الطلب. تحقق من البريد الوارد أو غير المرغوب فيه، ثم سجّل الدخول.',
      user_already_exists: 'تم استلام الطلب. تحقق من البريد الوارد أو غير المرغوب فيه، ثم سجّل الدخول.',
      captcha_failed: 'يلزم التحقق الأمني قبل التسجيل.',
      validation_failed: 'تحقق من صحة البريد والبيانات.'
    };
    return Object.prototype.hasOwnProperty.call(messages, code) ? messages[code] :
      'تعذر التسجيل. تحقق من الاتصال بالإنترنت وخدمة المصادقة.';
  }
  $('#regForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    var b = this.querySelector('button[type=submit]');
    if (b.disabled) return;
    var name = $('#r-name').value.trim(),
      email = $('#r-mail').value.trim(),
      pw = $('#r-pw').value,
      p = phone($('#r-cc').value, $('#r-phone').value),
      w = same.checked ? p : phone($('#r-wcc').value, $('#r-wa').value);
    if (name.length < 4 || name.length > 200) return show('#r-msg', 'أدخل الاسم الكامل.', 1);
    if (!/^\+[1-9][0-9]{6,14}$/.test(p)) return show('#r-msg', 'أدخل رقم الهاتف الصحيح واختر مفتاح الدولة.', 1);
    if (!/^\+[1-9][0-9]{6,14}$/.test(w)) return show('#r-msg', 'تحقق من رقم واتساب.', 1);
    if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return show('#r-msg', 'أدخل بريدًا إلكترونيًا صحيحًا.', 1);
    if (!validNewPassword(pw)) return show('#r-msg', 'اختر كلمة مرور من ١٥ إلى ١٢٨ حرفًا.', 1);
    if (pw !== $('#r-pw2').value) return show('#r-msg', 'كلمتا المرور غير متطابقتين.', 1);
    if (!$('#r-ok').checked) return show('#r-msg', 'وافق على سياسة الخصوصية أولًا.', 1);
    b.disabled = true;
    show('#r-msg', 'جارٍ الاتصال بخدمة التسجيل...', 0);
    try {
      const mailReady=await authEmailAvailable();
      if (!mailReady) return show('#r-msg', mailReady===false ? authMailMaintenance : mailCheckFailed, 1);
      const leakMessage = await requirePasswordScreen(pw);
      if (leakMessage) return show('#r-msg', leakMessage, 1);
      // One SDK path for all signups, with the same CAPTCHA integration.
      const captchaToken = await window.familyCaptcha.token(this);
      const signup = await client().auth.signUp({
        email, password: pw,
        options: {emailRedirectTo: location.origin + location.pathname,
          data: {full_name: name, phone: p, whatsapp: w}, captchaToken}
      });
      if (signup.error) return show('#r-msg', authError(signup.error), 1);
      if (signup.data.session) { this.reset(); syncWa(); location.hash = 'account'; await account(); return; }
      show('#r-msg', 'تم استلام الطلب. تحقق من البريد الوارد أو غير المرغوب فيه، ثم سجّل الدخول.', 0);
      this.reset();
      syncWa();
    } catch (err) {
      show('#r-msg', 'تعذر الاتصال بخادم التسجيل. أعد المحاولة.', 1);
    } finally {
      window.familyCaptcha.reset(this);
      b.disabled = false;
    }
  });
  $('#logForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    var b = this.querySelector('button[type=submit]');
    if (b.disabled) return;
    b.disabled = true;
    try {
      var z = await client().auth.signInWithPassword({
        email: $('#l-mail').value.trim(),
        password: $('#l-pw').value,
        options: {captchaToken: await window.familyCaptcha.token(this)}
      });
      if (z.error) throw Error('بيانات الدخول غير صحيحة');
      var next = sessionStorage.getItem('family_after_login');
      sessionStorage.removeItem('family_after_login');
      location.hash = ['certificate', 'admin', 'member-hub', 'member-services-admin', 'news-admin', 'martyrs-admin', 'mfa',
        'security', 'correspondence', 'correspondence-admin'
      ].includes(next) ? next : 'account';
    } catch (err) {
      show('#l-msg', 'بيانات الدخول غير صحيحة أو تعذر التحقق منها. تحقق من الاتصال وحاول مجددًا.', 1);
    } finally {
      $('#l-pw').value = '';
      window.familyCaptcha.reset(this);
      b.disabled = false;
    }
  });
  $('#completeForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    var b = this.querySelector('button');
    b.disabled = true;
    try {
      await submitApplication($('#c-name').value.trim(), $('#c-phone').value.trim(), $('#c-wa').value.trim());
      $('#account-note').textContent = 'تم إرسال طلب العضوية للمراجعة.';
      await account();
    } catch (err) {
      $('#account-note').textContent = 'تعذر تقديم الطلب. تحقق من تأكيد البريد وصحة الأرقام والاتصال.';
    } finally {
      b.disabled = false;
    }
  });
  $('#logout').addEventListener('click', async function() {
    if (!confirm('هل تريد تسجيل الخروج من هذا الجهاز؟')) return;
    var z = await client().auth.signOut({
      scope: 'local'
    });
    if (z.error) {
      alert('تعذر تسجيل الخروج. حاول مجددًا.');
      return;
    }
    location.hash = 'home';
  });

  function make(tag, parent, t) {
    var e = document.createElement(tag);
    if (t !== undefined) e.textContent = t;
    parent.appendChild(e);
    return e;
  }

  function action(parent, label, fn) {
    var b = make('button', parent, label);
    b.className = 'btn btn-dark sm';
    b.type = 'button';
    b.onclick = fn;
    return b;
  }

  function newView(id, title) {
    var s = document.createElement('section');
    s.className = 'view';
    s.id = 'v-' + id;
    s.dataset.title = title;
    s.hidden = true;
    var c = make('div', s);
    c.className = 'wrap sec';
    make('h1', c, title);
    document.querySelector('main').appendChild(s);
    views.push(s);
    return c;
  }
  var admin = newView('admin', 'مركز إدارة العائلة'),
    adminMsg = make('p', admin),
    adminRows = make('div', admin);
  var adminRefresh=action(admin,'تحديث بيانات العضويات',()=>guardPrivate(loadAdmin));
  adminRefresh.hidden=true;
  adminRows.className = 'admin-members';
  var adminNavigation=make('div',admin);adminNavigation.className='dashboard-grid admin-navigation';adminNavigation.hidden=true;
  admin.insertBefore(adminNavigation,adminMsg);
  adminMsg.setAttribute('role','status');
  var activeAdminPanel='overview';
  let adminCMSTask=null, adminCMSIndex=0, adminEpoch=0;
  const adminNavTop=make('div',admin);adminNavTop.className='dashboard-subnav';adminNavTop.hidden=true;
  admin.insertBefore(adminNavTop,adminNavigation);
  var adminDirectory=make('div',admin);adminDirectory.className='card member-directory';adminDirectory.hidden=true;
  var directoryEpoch=0;
  var adminReports=make('div',admin);adminReports.className='card';adminReports.hidden=true;
  var adminIntro=make('p',admin,'لوحة الإدارة. استخدم صلاحياتك المعتمدة وحافظ على سرية السجلات والملفات.');adminIntro.className='admin-guide';adminIntro.hidden=true;
  admin.insertBefore(adminIntro,adminNavigation);admin.insertBefore(adminMsg,adminIntro);adminMsg.className='admin-status';

  var cms = make('div', admin); cms.className='card'; cms.hidden=true;
  var sectionsCMS={history:'تاريخ العائلة',tree:'شجرة العائلة',archive:'الأرشيف والحكايات'};
  // Bound public content requests and batch short-lived image URLs.
  const publicCMSPageSize=24;
  let publicCMSEpoch=0;
  async function renderPublicCMS(){
    const epoch=++publicCMSEpoch, key=location.hash.slice(1);
    if(!Object.prototype.hasOwnProperty.call(sectionsCMS,key))return;
    const host=document.querySelector('#v-'+key+' .sec .wrap'); if(!host)return;
    let panel=host.querySelector('.public-cms'); if(!panel){panel=make('div',host);panel.className='public-cms grid';}
    const current=()=>epoch===publicCMSEpoch&&location.hash==='#'+key;
    panel.replaceChildren();
    let offset=0, busy=false;
    const status=make('p',panel,'جارٍ تحميل المحتوى…'); status.setAttribute('role','status');
    const more=action(panel,'عرض المزيد',loadPage);more.hidden=true;
    async function loadPage(){
      if(busy||!current())return;
      busy=true;more.disabled=true;status.textContent='جارٍ تحميل المحتوى…';
      try{
        const q=await client().from('family_public_content').select('id,title,body,image_path,created_at')
          .eq('section',key).eq('published',true).order('created_at',{ascending:false}).order('id',{ascending:false})
          .range(offset,offset+publicCMSPageSize-1);
        if(!current())return;
        if(q.error)throw q.error;
        const rows=q.data||[], images=[];
        for(const item of rows){
          const card=make('article',panel);card.className='card';panel.insertBefore(card,status);
          make('h3',card,item.title);const p=make('p',card,item.body);p.classList.add('csp-pre-wrap');
          if(item.created_at)make('time',card,formatPortalTime(item.created_at)).dateTime=item.created_at;
          if(item.image_path)images.push({card,path:item.image_path,title:item.title});
        }
        offset+=rows.length;more.hidden=rows.length<publicCMSPageSize;more.textContent='عرض المزيد';
        status.textContent=offset===0?'لا يوجد محتوى منشور حاليًا.':'';
        if(images.length){
          try{
            const signed=await client().storage.from('family-public-content').createSignedUrls([...new Set(images.map(i=>i.path))],300);
            if(!current())return;
            if(signed.error)throw signed.error;
            const urls=new Map((signed.data||[]).filter(i=>i.signedUrl).map(i=>[i.path,i.signedUrl]));
            for(const i of images){const url=urls.get(i.path);if(!url)continue;const im=make('img',i.card);im.src=url;im.alt=i.title;im.loading='lazy';im.decoding='async';im.classList.add('csp-image-width');}
          }catch{if(current())status.textContent='تعذر تحميل بعض الصور. المحتوى النصي متاح.';}
        }
      }catch{if(current()){status.textContent='تعذر تحميل المحتوى المنشور.';more.hidden=false;more.textContent='إعادة المحاولة';}}
      finally{if(current()){busy=false;more.disabled=false;}}
    }
    await loadPage();
  }
  // Load the administrative editor only after the server-side authorization check.
  let memorialModule;
  async function loadMemorialModule(){
    if(!memorialModule)memorialModule=new Promise((resolve,reject)=>{
      const script = document.createElement('script');
      script.src = './martyrs/admin.js?v=3';
      script.integrity = 'sha384-srOBdD0uxnb5FFYV8ehIqHC7MzXF1qkes6qa04aJtQvEpMWk+DOCpx0Xu2sdykWr';
      script.crossOrigin = 'anonymous';
      script.type = 'module';
      const fail = () => { script.remove(); memorialModule=null; reject(Error('Editor unavailable')); };
      script.onload = () => typeof window.mountMemorialAdmin==='function' ? resolve() : fail();
      script.onerror = fail;
      document.head.appendChild(script);
    });
    await memorialModule;
  }
  async function loadPublicCMS(){
    cms.hidden=activeAdminPanel!=='content';cms.replaceChildren();make('p',cms,'جارٍ تحميل إدارة المحتوى…');
    const actor=recoveredSession?.user.id, index=adminCMSIndex;
    const currentCMS=()=>!!actor&&recoveredSession?.user.id===actor&&location.hash==='#admin'&&index===adminCMSIndex;
    const auth=await client().rpc('family_is_admin');if(!currentCMS())return;
    if(auth.error||auth.data!==true)throw Error('Forbidden');
    cms.replaceChildren();cms.hidden=activeAdminPanel!=='content';make('h2',cms,'إدارة المحتوى');
    const contentLinks=make('div',cms);contentLinks.className='row dashboard-content-links';
    dashboardLink(contentLinks,'#news-admin','الأخبار والإعلانات','تحرير ونشر الأخبار','news');
    dashboardLink(contentLinks,'#martyrs-admin','سجل الشهداء والصور','إدارة الأسماء والمعارض','heart');
    const privateLink=dashboardLink(contentLinks,'#member-services-admin','الأرشيف والمناسبات الخاصة','مواد مخصصة للأعضاء','archive');privateLink.dataset.adminService='content';
    make('p',cms,'لا تنشر بيانات أو صورًا شخصية دون موافقة أصحابها.');
    const msg=make('p',cms);msg.setAttribute('role','status');const sectionLabel=make('label',cms,'القسم المراد تحريره');sectionLabel.className='f';const section=make('select',sectionLabel);
    for(const [key,label] of Object.entries(sectionsCMS)){const o=make('option',section,label);o.value=key;}
    const title=field(cms,'عنوان المحتوى','cms-title','text',200);
    const body=field(cms,'النص','cms-body','textarea',30000);
    const file=field(cms,'إضافة صورة (اختياري)','cms-file','file');file.accept='image/jpeg,image/png,image/webp';
    const label=make('label',cms,' نشر للعامة ');const pub=make('input',label);pub.type='checkbox';
    let current=null;
    action(cms,'حفظ المحتوى / المسودة',async function(){
      if(!title.value.trim()){msg.textContent='أدخل العنوان';return;}
      if(pub.checked&&!confirm('تأكيد النشر العام؟'))return;
      this.disabled=true;let uploaded=null,saved=false;
      try{
        if(file.files[0]){const f=file.files[0];const ext={'image/jpeg':'jpg','image/png':'png','image/webp':'webp'}[f.type];if(!ext||f.size>5242880){msg.textContent='صورة غير مدعومة أو أكبر من 5 ميجابايت';return;}uploaded=crypto.randomUUID()+'.'+ext;const u=await client().storage.from('family-public-content').upload(uploaded,f);if(u.error){uploaded=null;throw u.error;}}
        const row={section:section.value,title:title.value.trim(),body:body.value,published:pub.checked,image_path:uploaded||current?.image_path||null};
        const q=await (current?client().from('family_public_content').update(row).eq('id',current.id):client().from('family_public_content').insert(row)).select('id').single();if(q.error)throw q.error;saved=true;
        if(uploaded&&current?.image_path)await client().storage.from('family-public-content').remove([current.image_path]);
        await loadPublicCMS();await renderPublicCMS();
      }catch(e){if(uploaded&&!saved)await client().storage.from('family-public-content').remove([uploaded]);msg.textContent=saved?'تم الحفظ، لكن تعذر تحديث العرض. حدّث الصفحة.':'تعذر الحفظ. تحقق من الاتصال والصلاحيات وحاول مجددًا.';}finally{this.disabled=false;}
    });
    action(cms,'محتوى جديد',()=>loadPublicCMS());
    const q=await client().from('family_public_content').select('*').order('created_at',{ascending:false});if(!currentCMS())return;if(q.error){msg.textContent='تعذر تحميل المحتوى';return;}
    make('h3',cms,'المواد المحفوظة');const cmsRecords=[];
    for(const item of q.data){const record=make('details',cms);record.className='card dashboard-record';make('summary',record,sectionsCMS[item.section]+' — '+item.title+' — '+(item.published?'منشور':'مسودة'));const c=make('div',record);c.className='dashboard-record-body';cmsRecords.push({el:record,text:[sectionsCMS[item.section],item.title,item.body,item.published?'منشور':'مسودة'].join(' ')});
      action(c,'تعديل',()=>{current=item;section.value=item.section;title.value=item.title;body.value=item.body;pub.checked=item.published;file.value='';msg.textContent='تعديل: '+item.title;title.focus();});
      action(c,'حذف',async()=>{if(!confirm('حذف المحتوى نهائيًا؟'))return;const d=await client().from('family_public_content').delete().eq('id',item.id).select('id').single();if(d.error){msg.textContent='تعذر الحذف';return;}if(item.image_path)await client().storage.from('family-public-content').remove([item.image_path]);await loadPublicCMS();await renderPublicCMS();});
    }
    if(cmsRecords.length){const filter=make('div',cms);cms.insertBefore(filter,cmsRecords[0].el);attachSearch(filter,'بحث في المحتوى المحفوظ',cmsRecords);}
  }
  renderPublicCMS().catch(()=>{});

  function switchAdminPanel(key){
    activeAdminPanel=key;
    adminDirectory.hidden=key!=='directory';
    if(key!=='directory'){directoryEpoch++;adminDirectory.replaceChildren();clearMemberPrint();}
    adminRows.hidden=key!=='members';adminRefresh.hidden=key!=='members';cms.hidden=key!=='content';adminReports.hidden=key!=='reports';adminIntro.hidden=key!=='overview';
    adminNavigation.hidden=key!=='overview';
    adminNavTop.hidden=key==='overview';
    if(key!=='overview')adminNavTop.scrollIntoView({block:'start'});
    adminNavTop.querySelector('strong').textContent=({members:'طلبات العضوية',directory:'سجل الأعضاء',content:'المحتوى والتراث',reports:'تقارير العضويات'})[key]||'';
    adminNavigation.querySelectorAll('[data-admin-panel]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.adminPanel===key)));
    if(key==='content'&&!adminCMSTask){
      const index=++adminCMSIndex;
      adminCMSTask=loadPublicCMS().catch(()=>{
        if(index!==adminCMSIndex)return;
        cms.replaceChildren();make('p',cms,'تعذر تحميل إدارة المحتوى.');
        action(cms,'إعادة المحاولة',()=>{adminCMSTask=null;switchAdminPanel('content');});
      });
    }
  }
  function mountAdminNavigation(members){
    adminNavTop.replaceChildren();
    action(adminNavTop,'لوحة الإدارة الرئيسية',()=>{switchAdminPanel('overview');adminNavigation.scrollIntoView({block:'start'});}).className='btn btn-ghost';
    make('strong',adminNavTop);
    adminNavigation.replaceChildren();
    const summary=make('div',adminNavigation);summary.className='admin-overview-stats';
    const pending=members.filter(m=>['under_review','more_info'].includes(m.status)).length;
    const approved=members.filter(m=>m.status==='approved').length;
    for(const [label,n] of [['الطلبات المعروضة',members.length],['معتمدة',approved],['قيد المراجعة أو الاستكمال',pending]]){
      const stat=make('div',summary);stat.className='admin-overview-stat';make('strong',stat,new Intl.NumberFormat('ar-EG').format(n));make('span',stat,label);
    }
    const searchArea=make('div',adminNavigation);searchArea.className='admin-quick-search';
    const searchLabel=make('label',searchArea,'ابحث عن مهمة أو قسم');searchLabel.htmlFor='admin-task-search';
    const search=make('input',searchArea);search.id='admin-task-search';search.type='search';search.placeholder='مثال: الأسر، الشهادات، الأخبار، الأمان';search.autocomplete='off';
    const result=make('p',searchArea);result.setAttribute('role','status');result.hidden=true;
    const groups=[];
    const records=[];
    function group(title){
      const area=make('section',adminNavigation);area.className='admin-nav-group';
      make('h2',area,title);const grid=make('div',area);grid.className='dashboard-grid';groups.push(area);return grid;
    }
    function register(el,keywords){
      records.push({el,text:el.textContent+' '+keywords});return el;
    }
    function tile(parent,key,title,description,icon,keywords=''){
      const button=make('button',parent);button.type='button';button.className='dashboard-tile';button.dataset.adminPanel=key;
      dashboardIcon(button,icon);const text=make('span',button);make('strong',text,title);make('small',text,description);
      button.onclick=()=>{if(key==='directory')guardPrivate(loadMemberDirectory);else switchAdminPanel(key);};
      return register(button,keywords);
    }
    function link(parent,href,title,description,icon,keywords=''){
      return register(dashboardLink(parent,href,title,description,icon),keywords);
    }
    const daily=group('١. الإدارة اليومية');
    tile(daily,'members','طلبات العضوية','قبول الطلبات ومراجعتها والشهادات','users','أعضاء عضويات طلبات اعتماد رفض شهادة');
    tile(daily,'directory','سجل الأعضاء','بحث وعرض وطباعة سجل الأعضاء','directory','كشف أسماء عضوية رقم هاتف pdf');
    link(daily,'./families/admin/identity.html','التكافل والاستجابة الإنسانية','إحصاء الأسر والاحتياجات وفتح الخدمة والتقارير','users','إحصاء أسرة تسجيل تحديث بيانات excel pdf');
    const communication=group('٢. التواصل والطلبات');
    const inbox=link(communication,'#member-services-admin','طلبات الأعضاء','الشكاوى والمساهمات والمقترحات','inbox','خدمات أعضاء شكاوى مقترح');inbox.dataset.adminService='requests';
    const mail=link(communication,'#correspondence-admin','المراسلات','الوارد والردود وحالة الرسائل','bell','رسائل بريد ردود');
    const actor=recoveredSession?.user.id, epoch=adminEpoch;
    Promise.resolve(client().from('family_correspondence').select('id',{count:'exact',head:true}).eq('status','new')).then(q=>{
      if(!q.error&&q.count&&actor===recoveredSession?.user.id&&epoch===adminEpoch&&location.hash==='#admin')
        mail.querySelector('small').textContent='رسائل جديدة: '+q.count;
    }).catch(()=>{});
    const publishing=group('٣. الأخبار والمحتوى');
    link(publishing,'#news-admin','الأخبار والإعلانات','كتابة ونشر وتعديل الأخبار','news','صور منشورات إعلان');
    tile(publishing,'content','المحتوى والتراث','التاريخ وشجرة العائلة والأرشيف','archive','حكايات وثائق مناسبات');
    link(publishing,'#martyrs-admin','سجل الشهداء','إدارة الأسماء ومعارض الصور','heart','شهيد شهداء صور');
    const ops=group('٤. التقارير والأمان');
    tile(ops,'reports','تقارير العضويات','ملخص حالات العضوية وتصدير CSV','chart','احصائيات إحصائيات تقارير اكسل excel');
    link(ops,'#security','الأمان والإعدادات','التحقق الثنائي وسجل العمليات','shield','حماية مصادقة صلاحيات');
    link(ops,'#account','حسابي','إعدادات الحساب الشخصي','user','حساب ملف شخصي كلمة المرور');
    function filterTasks(){
      const terms=normalizeSearch(search.value).split(/\s+/).filter(Boolean);let count=0;
      for(const item of records){
        item.el.hidden=!terms.every(t=>normalizeSearch(item.text).includes(t));
        if(!item.el.hidden)count++;
      }
      for(const g of groups)g.hidden=!Array.from(g.querySelectorAll('.dashboard-tile')).some(el=>!el.hidden);
      result.hidden=!terms.length;
      result.textContent=count?'عدد المهام المطابقة: '+new Intl.NumberFormat('ar-EG').format(count):'لا توجد مهام مطابقة. جرّب كلمة أخرى.';
    }
    search.addEventListener('input',filterTasks);
  }
  function mountAdminReports(members){
    adminReports.replaceChildren();make('h2',adminReports,'تقارير العضوية');
    make('p',adminReports,'ملخص إجمالي من سجل العضويات المتاح للإدارة، دون تصدير الأسماء أو بيانات الاتصال.');
    make('p',adminReports,'تاريخ ووقت إعداد التقرير: '+formatPortalTime(new Date()));
    const report=[['إجمالي العضويات',members.length],...Object.entries(statusLabels).map(([key,label])=>[label,members.filter(m=>m.status===key).length])];
    const table=make('table',adminReports);const header=make('tr',table);make('th',header,'المؤشر');make('th',header,'العدد');
    for(const [label,n] of report){const row=make('tr',table);make('td',row,label);make('td',row,new Intl.NumberFormat('ar-EG').format(n));}
    action(adminReports,'تصدير تقرير CSV (Excel)',async()=>{const csv='\ufeffالمؤشر,العدد\r\n'+report.map(([label,n])=>label+','+n).join('\r\n')+'\r\n\r\nتاريخ ووقت الإصدار,"'+formatPortalTime(new Date()).replace(/"/g,'""')+'"\r\nالجهة المصدرة,إدارة آل برهم';try{await saveDownload(new Blob([csv],{type:'text/csv;charset=utf-8'}),'albarham-membership-report.csv',adminReports);}catch(e){alert('تعذر تأكيد التصدير.');}});
  }
  // Private roster: use the existing MFA-protected administrative RPC, never public tables.
  async function readMemberDirectory(){
    if(ok(await client().rpc('family_is_admin'))!==true)throw Error('Forbidden');
    const records=[],size=500;
    for(let start=0;;start+=size){
      const rows=ok(await client().rpc('family_admin_list').order('submitted_at',{ascending:false}).order('id',{ascending:true}).range(start,start+size-1));
      records.push(...rows);
      if(rows.length<size)break;
    }
    return records;
  }
  const directoryFields=[['full_name','الاسم الكامل'],['membership_number','رقم العضوية'],['email','البريد الإلكتروني'],['phone','رقم الجوال'],['status','حالة العضوية']];
  function sortedMemberDirectory(rows,query,status,sort){
    const terms=normalizeSearch(query).replace(/[٠-٩]/g,d=>String('٠١٢٣٤٥٦٧٨٩'.indexOf(d))).split(/\s+/).filter(Boolean);
    const list=rows.filter(r=>(status==='all'||r.status===status)&&terms.every(t=>normalizeSearch([r.full_name,r.membership_number,r.email,r.phone].filter(Boolean).join(' ')).replace(/[٠-٩]/g,d=>String('٠١٢٣٤٥٦٧٨٩'.indexOf(d))).includes(t)));
    const collator=new Intl.Collator('ar',{numeric:true,sensitivity:'base'});
    return list.sort((a,b)=>sort==='number'?collator.compare(a.membership_number||'\uffff',b.membership_number||'\uffff'):sort==='recent'?String(b.submitted_at||'').localeCompare(String(a.submitted_at||'')):collator.compare(a.full_name||'',b.full_name||''));
  }
  function memberDirectoryTable(parent,rows){
    const table=make('table',parent);table.className='member-directory-table';table.dir='rtl';
    const cols=make('colgroup',table);for(const k of ['seq',...directoryFields.map(x=>x[0])])make('col',cols).className='member-col-'+k;
    const head=make('thead',table),header=make('tr',head);
    for(const label of ['م',...directoryFields.map(x=>x[1])]){const th=make('th',header,label);th.scope='col';}
    const body=make('tbody',table);
    rows.forEach((r,i)=>{
      const tr=make('tr',body);make('td',tr,new Intl.NumberFormat('ar-EG').format(i+1));
      for(const [key] of directoryFields){
        const value=key==='status'?(statusLabels[r.status]||r.status):r[key];
        const cell=make('td',tr,value||'—');
        if(['membership_number','email','phone'].includes(key))cell.dir='ltr';
      }
    });
    return table;
  }
  function clearMemberPrint(){
    document.body.classList.remove('printing-member-directory');
    document.getElementById('member-directory-print')?.remove();
  }
  window.addEventListener('afterprint',clearMemberPrint);
  window.addEventListener('hashchange',()=>{
    clearMemberPrint();
    if(location.hash!=='#admin'){
      adminEpoch++;adminCMSIndex++;adminCMSTask=null;
      directoryEpoch++;adminDirectory.replaceChildren();adminDirectory.hidden=true;
      activeAdminPanel='overview';
    }
  });
  async function loadMemberDirectory(){
    switchAdminPanel('directory');
    const epoch=++directoryEpoch;
    adminDirectory.replaceChildren();
    const heading=make('div',adminDirectory);heading.className='directory-heading';
    make('span',heading,'آل برهم · الإدارة').className='eyebrow';
    make('h2',heading,'سجل جميع الأعضاء');
    make('p',heading,'سجل إداري خاص، يشمل طلبات العضوية المسجلة بجميع حالاتها. الأرقام غير الصادرة والبيانات غير المسجلة تظهر بشرطة.');
    action(adminDirectory,'العودة إلى إدارة الأعضاء',()=>switchAdminPanel('members')).className='btn btn-ghost';
    const msg=make('p',adminDirectory,'جارٍ تحميل السجل…');msg.setAttribute('role','status');
    try{
      const records=await readMemberDirectory();
      if(epoch!==directoryEpoch||activeAdminPanel!=='directory'||location.hash!=='#admin')return;
      const tools=make('div',adminDirectory);tools.className='dashboard-filter';
      const query=field(tools,'البحث بالاسم أو رقم العضوية أو البريد أو الجوال','directory-search','search',150);
      const status=selectField(tools,'حالة العضوية','directory-status',{all:'جميع الحالات',...statusLabels});
      const sort=selectField(tools,'ترتيب السجل','directory-sort',{name:'الاسم أبجديًا',number:'رقم العضوية',recent:'الأحدث تسجيلًا'});
      const count=make('p',tools);count.setAttribute('aria-live','polite');
      const actions=make('div',adminDirectory);actions.className='row directory-actions';
      const print=action(actions,'تصدير PDF / طباعة',async function(){
        if(this.disabled)return;
        if(!confirm('يتضمن التقرير بيانات اتصال خاصة. احفظه في مكان آمن ولا تشاركه خارج الإدارة. هل تريد المتابعة؟'))return;
        this.disabled=true;
        try{
          if(await confirmExportPin('portal_print',true,()=>epoch===directoryEpoch&&activeAdminPanel==='directory'&&location.hash==='#admin')!=='admin')return;
          // Recheck live admin authorization and refresh data immediately before exporting.
          const fresh=await readMemberDirectory();
          if(epoch!==directoryEpoch||activeAdminPanel!=='directory'||location.hash!=='#admin')return;
          const selected=sortedMemberDirectory(fresh,query.value,status.value,sort.value);
          if(!selected.length){msg.textContent='لا توجد سجلات مطابقة للتصدير.';return;}
          clearMemberPrint();
          const report=make('section',document.body);report.id='member-directory-print';report.dir='rtl';
          const banner=make('header',report);banner.className='directory-print-banner';
          const logo=make('img',banner);logo.src='./barham-emblem.webp';logo.alt='آل برهم';logo.width=48;logo.height=48;
          const brand=make('div',banner);make('strong',brand,'آل برهم');make('p',brand,'البوابة الرسمية');
          make('span',banner,'سري — للاستخدام الإداري').className='directory-confidential';
          make('h1',report,'سجل أعضاء عائلة برهم');
          const meta=make('div',report);meta.className='directory-print-meta';
          make('span',meta,'تاريخ ووقت الإصدار: '+formatPortalTime(new Date()));
          make('span',meta,'عدد السجلات: '+new Intl.NumberFormat('ar-EG').format(selected.length));
          make('span',meta,'النطاق: '+(status.value==='all'?'جميع حالات العضوية':statusLabels[status.value])+(query.value.trim()?' · نتائج البحث':''));
          memberDirectoryTable(report,selected);
          const foot=make('footer',report);foot.className='directory-print-footer';
          make('p',foot,'إدارة البوابة الرقمية لآل برهم — وثيقة داخلية تتضمن بيانات شخصية، يمنع تداولها خارج الإدارة.');
          make('p',foot,'السجل يعكس البيانات المتاحة وقت الإصدار، ولا يعد شهادة عضوية فردية.');
          const signature=make('div',foot);signature.className='directory-signature';make('strong',signature,'إدارة آل برهم');make('small',signature,'توقيع مؤسسي — سجل العضويات');
          document.body.classList.add('printing-member-directory');
          if(document.fonts?.ready)await document.fonts.ready;
          try{await logo.decode();}catch(_){}
          if(epoch!==directoryEpoch||location.hash!=='#admin'){clearMemberPrint();return;}
          window.print();
        }catch(e){clearMemberPrint();msg.textContent='تعذر تجهيز التقرير. تحقق من صلاحية حساب الإدارة والاتصال.';}
        finally{this.disabled=false;}
      });print.className='btn btn-gold';
      action(actions,'تحديث السجل',()=>guardPrivate(loadMemberDirectory)).className='btn btn-ghost';
      const wrap=make('div',adminDirectory);wrap.className='member-directory-tablewrap';wrap.tabIndex=0;wrap.setAttribute('role','region');wrap.setAttribute('aria-label','جدول الأعضاء');
      function draw(){
        const selected=sortedMemberDirectory(records,query.value,status.value,sort.value);
        wrap.replaceChildren();
        if(selected.length)memberDirectoryTable(wrap,selected);else make('p',wrap,'لا توجد سجلات مطابقة.');
        count.textContent='عرض '+new Intl.NumberFormat('ar-EG').format(selected.length)+' من '+new Intl.NumberFormat('ar-EG').format(records.length)+' سجلًا';
        print.disabled=!selected.length;
      }
      query.oninput=status.onchange=sort.onchange=draw;
      msg.textContent='البيانات خاصة بالإدارة. عند التصدير اختر «حفظ بتنسيق PDF» من نافذة الطباعة.';
      draw();
    }catch(e){if(epoch===directoryEpoch){adminDirectory.replaceChildren();make('p',adminDirectory,'تعذر فتح السجل؛ يلزم حساب إدارة مخوّل وتحقق ثنائي نشط.');action(adminDirectory,'العودة',()=>switchAdminPanel('members'));}}
  }
  async function loadAdmin() {
    const epoch=++adminEpoch, actor=recoveredSession?.user.id;
    const current=()=>epoch===adminEpoch&&actor&&actor===recoveredSession?.user.id&&location.hash==='#admin';
    adminNavigation.hidden=true;adminNavTop.hidden=true;adminRefresh.hidden=true;adminRows.hidden=true;
    adminCMSIndex++;adminCMSTask=null;
    cms.hidden=true;cms.replaceChildren();adminReports.hidden=true;adminReports.replaceChildren();adminIntro.hidden=true;
    adminRows.replaceChildren();directoryEpoch++;adminDirectory.replaceChildren();adminDirectory.hidden=true;clearMemberPrint();
    adminMsg.textContent = 'جارٍ التحقق من الصلاحية';
    try {
      var q = await client().rpc('family_admin_list');
      if(!current())return;
      if (q.error) {
        adminMsg.textContent = 'هذه الصفحة مخصصة للمشرف المعتمد. سجل الدخول بحساب الإدارة.';
        return;
      }
      mountAdminNavigation(q.data);
      if(activeAdminPanel==='directory')activeAdminPanel='members';
      switchAdminPanel(activeAdminPanel);
      adminMsg.textContent = 'تم التحقق من صلاحيات الإدارة.';
      const stats = make('div', adminRows); stats.className = 'family-admin-stats';
      for (const [label, n] of [['إجمالي الطلبات', q.data.length], ['معتمدة', q.data.filter(x=>x.status==='approved').length], ['قيد المراجعة', q.data.filter(x=>x.status==='under_review').length], ['تحتاج استكمالًا', q.data.filter(x=>x.status==='more_info').length]]) {
        const stat = make('div', stats); stat.className = 'card'; make('strong', stat, String(n)); make('p', stat, label);
      }
      const registryButton=action(adminRows,'سجل جميع الأعضاء — عرض وتصدير PDF',()=>guardPrivate(loadMemberDirectory));registryButton.className='btn btn-gold member-directory-entry';
      var filterBar = make('div', adminRows);
      filterBar.className = 'card dashboard-filter';
      var search = field(filterBar, 'بحث بالاسم أو رقم العضوية', 'search', 'search', 150),
        filter = selectField(filterBar, 'حالة العضوية', 'status', {
          all: 'الكل',
          ...statusLabels
        });
      var cards = [];
      var filteredCount=make('p',filterBar);filteredCount.setAttribute('role','status');
      var memberList=make('div',adminRows);memberList.className='dashboard-records';
      function applyFilter() {
        const terms=normalizeSearch(search.value).split(/\s+/).filter(Boolean);let count=0;
        cards.forEach(x=>{x.el.hidden=(filter.value!=='all'&&x.status!==filter.value)||!terms.every(t=>normalizeSearch(x.text).includes(t));if(!x.el.hidden)count++;});
        filteredCount.textContent='النتائج: '+new Intl.NumberFormat('ar-EG').format(count)+' من '+new Intl.NumberFormat('ar-EG').format(cards.length);
      }
      search.oninput = filter.onchange = applyFilter;
      for (var item of q.data) {
        let a = item;
        let entry=make('details',memberList);entry.className='card dashboard-record';
        let summary=make('summary',entry);make('strong',summary,a.full_name||'عضو');make('span',summary,statusLabels[a.status]||a.status).className='dashboard-state';
        let c=make('div',entry);c.className='dashboard-record-body';
        cards.push({
          el: entry,
          status: a.status,
          text: [a.full_name, a.email, a.membership_number, a.phone].join(' ').toLowerCase()
        });
        make('h3', c, 'بيانات العضوية');
        make('p', c, a.email + ' | ' + (a.phone || ''));
        make('p', c, (statusLabels[a.status] || a.status) + ' ' + (a.membership_number || ''));
        if (a.status === 'approved') {
          action(c, 'إعداد رسالة الشهادة بالبريد', () => {
            var subject = 'شهادة العضوية | آل برهم';
            var body = 'الأخ/الأخت ' + a.full_name +
              '، تم اعتماد عضويتك في البوابة الرقمية لآل برهم. رقم العضوية: ' + (a.membership_number || '') +
              '\nلعرض شهادتك وطباعتها، سجل الدخول عبر الرابط:\n' + location.origin + location.pathname +
              '?page=certificate\nإدارة البوابة الرقمية لآل برهم';
            location.href = 'mailto:' + encodeURIComponent(a.email) + '?subject=' + encodeURIComponent(
              subject) + '&body=' + encodeURIComponent(body);
          });
        }
        let note = field(c,'ملاحظة المراجعة','review-note','text',1000);
        let choiceLabel=make('label',c,'قرار العضوية');choiceLabel.className='f';
        let choices = make('select', choiceLabel);
        for (let k of ['approved', 'more_info', 'rejected', 'suspended', 'revoked']) {
          let o = make('option', choices, statusLabels[k]);
          o.value = k;
        }
        choices.value = ['approved', 'more_info', 'rejected', 'suspended', 'revoked'].includes(a.status) ? a
          .status : 'more_info';
        action(c, 'حفظ القرار', async function() {
          if (!confirm('تأكيد تغيير حالة العضوية؟')) return;
          this.disabled = true;
          let z = await client().rpc('family_admin_review', {
            p_id: a.id,
            p_action: choices.value,
            p_note: note.value
          });
          if (z.error) {
            adminMsg.textContent = 'تعذر تنفيذ القرار.';
            this.disabled = false;
          } else {
            if (choices.value === 'approved') adminMsg.textContent = 'تم اعتماد العضوية.';
            await loadAdmin();
          }
        });
      }
      applyFilter();
      mountAdminReports(q.data);
      // Content editor is requested only when its section is opened.
    } catch (e) {
      adminMsg.textContent = 'تعذر الاتصال بالخدمة.';
    }
  }
  // Export files locally; retry links expire and never persist in storage.
  const downloadLinks=new Map();
  function clearDownloads(){
    for(const [url,entry] of downloadLinks){clearTimeout(entry.timer);entry.link.remove();URL.revokeObjectURL(url);}
    downloadLinks.clear();
  }
  window.addEventListener('hashchange',clearDownloads);
  async function confirmExportPin(scope,required=false,extra=()=>true){
    const actor=recoveredSession?.user.id,route=location.hash;
    if(!actor)return null;
    return window.AdminExportPin.confirm(client(),scope,()=>recoveredSession?.user.id===actor&&location.hash===route&&!document.hidden&&extra(),required);
  }
  async function saveDownload(blob,name,parent,authorized=null){
    if(authorized===null)authorized=await confirmExportPin('portal_download',location.hash==='#admin',()=>parent.isConnected);
    if(!authorized||document.hidden)return;
    if(!(blob instanceof Blob)||!blob.size||!parent.isConnected)throw Error('File unavailable');
    const url=URL.createObjectURL(blob),link=document.createElement('a');
    link.href=url;link.download=String(name).replace(/[\u0000-\u001f\u007f<>:"/\\|?*\u202a-\u202e\u2066-\u2069]/g,'-').trim()||'albarham-file';
    link.className='btn btn-ghost sm';link.textContent='إعادة محاولة التنزيل';link.rel='noopener';
    parent.appendChild(link);
    // Administrators must explicitly request a fresh PIN for every download, including retries.
    if(authorized==='admin'){
      try{link.click();}finally{link.remove();setTimeout(()=>URL.revokeObjectURL(url),60000);}
      return;
    }
    const timer=setTimeout(()=>{link.remove();URL.revokeObjectURL(url);downloadLinks.delete(url);},120000);
    downloadLinks.set(url,{link,timer});try{link.click();}catch(e){/* retry link remains available */}
  }
  // Create a 60-second server-authorized signed URL only after the member asks to
  // download. Never expose the bearer link in the DOM, storage, logs or to another origin.
  async function downloadPrivateAttachment(bucket,path,storage=client().storage,fetcher=fetch){
    if(!['family-request-files','family-archive'].includes(bucket)||typeof path!=='string'||!path)throw Error('File unavailable');
    const signed=await storage.from(bucket).createSignedUrl(path,60,{download:true});
    if(signed.error||!signed.data?.signedUrl)throw Error('File unavailable');
    const url=new URL(signed.data.signedUrl);
    if(url.origin!=='https://vfxxghfmkmgdqrczeowx.supabase.co'||!url.pathname.startsWith('/storage/v1/object/sign/')||!url.searchParams.get('token'))throw Error('File unavailable');
    // Do not follow redirects, send cookies, or set a referrer. Local Blob retry links
    // remain independent of the signed URL and are cleared when the route/session changes.
    const result=await fetcher(url.href,{method:'GET',cache:'no-store',redirect:'error',credentials:'omit',referrerPolicy:'no-referrer'});
    if(!result.ok)throw Error('File unavailable');
    const size=Number(result.headers.get('content-length')||0);
    if(size>10485760)throw Error('File unavailable');
    const blob=await result.blob();
    if(!blob.size||blob.size>10485760)throw Error('File unavailable');
    return blob;
  }
  function fileExtension(file){
    return ({'application/pdf':'.pdf','image/png':'.png','image/jpeg':'.jpg','image/webp':'.webp','image/gif':'.gif','text/plain':'.txt','text/csv':'.csv','application/zip':'.zip','application/vnd.openxmlformats-officedocument.wordprocessingml.document':'.docx','application/vnd.openxmlformats-officedocument.spreadsheetml.sheet':'.xlsx'})[(file.type||'').split(';')[0].toLowerCase()]||'.bin';
  }
  function canvasBytes(canvas,mime,quality){
    const data=canvas.toDataURL(mime,quality);
    if(!data.startsWith('data:'+mime+';base64,'))throw Error('Image export failed');
    return Uint8Array.from(atob(data.split(',')[1]),c=>c.charCodeAt(0));
  }
  function jpegPdf(jpeg,width,height){
    const encoder=new TextEncoder(),parts=[],offsets=[0];let length=0;
    const add=x=>{const bytes=typeof x==='string'?encoder.encode(x):x;parts.push(bytes);length+=bytes.length;};
    const obj=(i,s)=>{offsets[i]=length;add(i+' 0 obj\n'+s+'\nendobj\n');};
    add('%PDF-1.4\n');
    obj(1,'<< /Type /Catalog /Pages 2 0 R >>');
    obj(2,'<< /Type /Pages /Kids [3 0 R] /Count 1 >>');
    obj(3,'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595.28 841.89] /Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>');
    offsets[4]=length;
    add('4 0 obj\n<< /Type /XObject /Subtype /Image /Width '+width+' /Height '+height+' /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length '+jpeg.length+' >>\nstream\n');add(jpeg);add('\nendstream\nendobj\n');
    const commands='q\n595.28 0 0 841.89 0 0 cm\n/Im0 Do\nQ\n';
    obj(5,'<< /Length '+commands.length+' >>\nstream\n'+commands+'endstream');
    const xref=length;add('xref\n0 6\n0000000000 65535 f \n');
    for(let i=1;i<=5;i++)add(String(offsets[i]).padStart(10,'0')+' 00000 n \n');
    add('trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n'+xref+'\n%%EOF\n');
    return new Blob(parts,{type:'application/pdf'});
  }
  function certificatePdf(box){
    // A4 export of the same glass membership-document design (portal.css).
    const c=document.createElement('canvas');c.width=1240;c.height=1754;
    const ctx=c.getContext('2d');if(!ctx)throw Error('Canvas unavailable');
    const W=c.width,H=c.height,center=W/2,white='#f4f8ff',muted='#d0e0ef',blue='#bcd9ef';
    const bodyFont=getComputedStyle(box).fontFamily,displayFont=getComputedStyle(box.querySelector('.md-name')).fontFamily;
    const read=selector=>box.querySelector(selector)?.textContent.trim()||'';
    function round(x,y,w,h,r,fill,stroke,line=2){
      ctx.beginPath();ctx.moveTo(x+r,y);ctx.arcTo(x+w,y,x+w,y+h,r);ctx.arcTo(x+w,y+h,x,y+h,r);ctx.arcTo(x,y+h,x,y,r);ctx.arcTo(x,y,x+w,y,r);ctx.closePath();
      if(fill){ctx.fillStyle=fill;ctx.fill();}if(stroke){ctx.strokeStyle=stroke;ctx.lineWidth=line;ctx.stroke();}
    }
    function text(value,x,y,size=32,color=white,bold=false,align='right',dir='rtl',max=1080,font=bodyFont){
      ctx.direction=dir;ctx.textAlign=align;ctx.textBaseline='alphabetic';ctx.fillStyle=color;
      ctx.font=(bold?'700 ':'400 ')+size+'px '+font;ctx.fillText(String(value||''),x,y,max);
    }
    function wrapped(value,x,y,size,max,lineHeight,limit,color=muted,bold=false,align='right',dir='rtl'){
      ctx.font=(bold?'700 ':'400 ')+size+'px '+bodyFont;
      const words=String(value||'').split(/\s+/),lines=[];let line='';
      for(const word of words){const next=line?line+' '+word:word;if(line&&ctx.measureText(next).width>max){lines.push(line);line=word;}else line=next;}
      if(line)lines.push(line);
      if(lines.length>limit){lines[limit-1]=lines.slice(limit-1).join(' ');lines.length=limit;}
      lines.forEach((l,i)=>text(l,x,y+i*lineHeight,size,color,bold,align,dir,max));
    }
    function glow(x,y,rx,ry,color,stop){
      ctx.save();ctx.translate(x,y);ctx.scale(rx,ry);
      const g=ctx.createRadialGradient(0,0,0,0,0,1);g.addColorStop(0,color);g.addColorStop(stop,'transparent');g.addColorStop(1,'transparent');
      ctx.fillStyle=g;ctx.fillRect(-2,-2,4,4);ctx.restore();
    }
    ctx.fillStyle='#101e35';ctx.fillRect(0,0,W,H);
    round(22,22,W-44,H-44,34);ctx.save();ctx.clip();
    const bg=ctx.createLinearGradient(0,0,W,H);bg.addColorStop(0,'#101e35');bg.addColorStop(.65,'#263d54');bg.addColorStop(1,'#18283d');
    ctx.fillStyle=bg;ctx.fillRect(0,0,W,H);
    glow(W*.90,H*.80,W*1.30,H*.82,'#655477',.68);
    glow(W*.12,H*.08,W*1.20,H*.70,'#426d83',.65);
    ctx.fillStyle='#dcecff0b';ctx.fillRect(22,22,W-44,196);
    ctx.strokeStyle='#dcecff35';ctx.lineWidth=2;ctx.beginPath();ctx.moveTo(22,218);ctx.lineTo(W-22,218);ctx.stroke();
    const logo=box.querySelector('.md-head img');
    if(!logo||!logo.complete||!logo.naturalWidth)throw Error('Certificate logo not ready');
    const ratio=Math.min(138/logo.naturalWidth,138/logo.naturalHeight);
    const lw=logo.naturalWidth*ratio,lh=logo.naturalHeight*ratio;ctx.drawImage(logo,145-lw/2,120-lh/2,lw,lh);
    text(read('.md-head small'),1150,76,22,blue,false,'right','ltr',910,'Arial');
    text(read('.md-head h3'),1150,139,46,white,true,'right','rtl',910,displayFont);
    text(read('.md-head p'),1150,181,25,muted,false,'right','rtl',910);
    text(read('.md-kicker'),1150,263,20,blue,false,'right','ltr',1060,'Arial');
    text(read('.md-main h1'),1150,332,65,white,true,'right','rtl',1060,displayFont);
    text(read('.md-en'),1150,374,28,blue,false,'right','ltr',1060,'Arial');
    wrapped(read('.md-intro'),1150,434,32,1060,44,2);
    const person=ctx.createLinearGradient(80,500,1160,690);person.addColorStop(0,'#e1f1ff24');person.addColorStop(1,'#e1f1ff09');
    round(80,505,1080,200,24,person,'#d6eaff55',3);
    text(read('.md-person small'),1125,552,27,muted);
    text(read('.md-name'),1125,626,62,white,true,'right','rtl',1010,displayFont);
    text(read('.md-person span'),1125,677,29,muted,false,'right','rtl',1010);
    Array.from(box.querySelectorAll('.md-fields > div')).forEach((field,i)=>{
      const x=i%2===0?630:80,y=730+Math.floor(i/2)*115;
      round(x,y,530,102,17,'#dcecff0d','#dcecff28',2);
      text(field.querySelector('small').textContent,x+505,y+33,24,muted,false,'right','rtl',480);
      wrapped(field.querySelector('strong').textContent,x+505,y+70,30,480,29,2,white,true,'right',i===0?'ltr':'rtl');
    });
    ctx.fillStyle='#a8c9e4';ctx.fillRect(1154,1085,4,110);
    text(read('.md-statement strong'),1134,1119,32,white,true);
    wrapped(read('.md-statement p'),1134,1161,27,1025,36,2);
    round(80,1220,1080,264,24,'#c7dfff0b','#c7dfff30',2);
    const signX=975;
    text(read('.md-signature'),signX,1323,46,'#e0edff',true,'center','rtl',300,displayFont);
    ctx.strokeStyle='#b9d6ed66';ctx.lineWidth=2;ctx.beginPath();ctx.moveTo(830,1342);ctx.lineTo(1120,1342);ctx.stroke();
    text(read('.md-sign strong'),signX,1376,26,white,true,'center','rtl',300);
    text(read('.md-sign small'),signX,1413,23,muted,false,'center','rtl',300);
    ctx.save();ctx.translate(center,1351);ctx.rotate(-9*Math.PI/180);
    const sealFill=ctx.createRadialGradient(0,0,0,0,0,107);sealFill.addColorStop(0,'#c6e3ff20');sealFill.addColorStop(1,'#c6e3ff06');
    ctx.beginPath();ctx.arc(0,0,105,0,Math.PI*2);ctx.fillStyle=sealFill;ctx.fill();ctx.strokeStyle='#c2d9ee';ctx.lineWidth=3;ctx.stroke();
    ctx.beginPath();ctx.arc(0,0,92,0,Math.PI*2);ctx.setLineDash([5,5]);ctx.strokeStyle='#c2d9eea0';ctx.stroke();ctx.setLineDash([]);
    text('AL BARHAM · PORTAL',0,-52,15,blue,false,'center','ltr',166,'Arial');
    text('♔',0,-12,36,blue,false,'center','ltr',160,'Arial');
    text(read('.md-seal strong'),0,24,34,white,true,'center','rtl',160,displayFont);
    text(read('.md-seal small'),0,51,18,blue,false,'center','rtl',160);
    text('VERIFIED',0,76,15,blue,true,'center','ltr',160,'Arial');ctx.restore();
    const verify=box.querySelector('.md-qr a');
    if(!verify||!window.QRCode)throw Error('Certificate QR not ready');
    const qrNode=document.createElement('div');
    new QRCode(qrNode,{text:verify.href,width:196,height:196,correctLevel:QRCode.CorrectLevel.M});
    const qr=qrNode.querySelector('canvas');
    if(!qr||!qr.width)throw Error('Certificate QR unavailable');
    round(149,1233,240,240,9,'#ffffff');ctx.imageSmoothingEnabled=false;ctx.drawImage(qr,173,1257,192,192);ctx.imageSmoothingEnabled=true;
    text('رمز التحقق اليدوي: '+read('.md-manual-code'),center,1522,26,white,true,'center');
    text(verify.href,center,1558,22,blue,false,'center','ltr',1080,'Arial');
    text(read('.certificate-copy-time'),center,1598,23,muted,false,'center','rtl',1080);
    wrapped(read('.md-note'),center,1636,22,1080,28,2,'#c6d8e9',false,'center');
    ctx.fillStyle='#07152840';ctx.fillRect(22,1687,W-44,45);
    ctx.strokeStyle='#dcecff35';ctx.beginPath();ctx.moveTo(22,1687);ctx.lineTo(W-22,1687);ctx.stroke();
    text(read('.md-foot span'),1150,1717,22,'#dcecff',false,'right','rtl',740);
    text('barham-ps.github.io',90,1717,20,'#dcecff',false,'left','ltr',350,'Arial');
    ctx.restore();
    round(22,22,W-44,H-44,34,null,'#a9c7df80',2);
    round(38,38,W-76,H-76,23,null,'#d9eaff35',2);
    return jpegPdf(canvasBytes(c,'image/jpeg',0.96),W,H);
  }
  var cert = newView('certificate', 'شهادة العضوية الرقمية'),
    certBody = make('div', cert);
  certBody.className = 'cert-prev';
  var certControls = make('div', cert);
  certControls.className = 'row';
  var printButton = action(certControls, 'طباعة / حفظ PDF', async () => {try{if(!await confirmExportPin('portal_print',false,()=>location.hash==='#certificate'))return;}catch{alert('تعذر تأكيد الطباعة.');return;}const stamp=certBody.querySelector('.certificate-copy-time');if(stamp)stamp.textContent='تاريخ ووقت إعداد النسخة: '+formatPortalTime(new Date());window.print();});
  var downloadCertificate=action(certControls,'تنزيل الشهادة PDF',async()=>{
    const box=certBody.querySelector('.membership-document');
    if(!box||location.hash!=='#certificate'||!recoveredSession)return;
    const sessionId=recoveredSession.user.id;
    if(downloadCertificate.disabled)return;
    downloadCertificate.disabled=true;
    try{
      const logo=box.querySelector('.md-head img');
      const ready=Promise.all([ensureQR(),document.fonts?.ready,logo?.decode?.()]);
      let timer;try{await Promise.race([ready,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('Assets timed out')),10000);})]);}finally{clearTimeout(timer);}
      if(!box.isConnected||location.hash!=='#certificate'||recoveredSession?.user.id!==sessionId)return;
      box.querySelector('.certificate-copy-time').textContent='تاريخ ووقت إعداد النسخة: '+formatPortalTime(new Date());
      const number=box.querySelector('.md-fields strong').textContent;
      await saveDownload(certificatePdf(box),'albarham-certificate-'+number+'.pdf',certControls);
    }catch(e){alert('تعذر إنشاء ملف PDF أو تحميل عناصر الشهادة. أعد المحاولة أو استخدم الطباعة.');}finally{downloadCertificate.disabled=false;}
  });
  printButton.textContent='طباعة الشهادة';
  printButton.hidden = downloadCertificate.hidden = true;
  var qrLoad = null;
  async function ensureQR() {
    if (window.QRCode) return true;
    if (!qrLoad) qrLoad = new Promise(resolve => {
      var script = document.createElement('script');
      script.src = './lib/qrcode-1.0.0.min.js';
      script.integrity = 'sha384-3zSEDfvllQohrq0PHL1fOXJuC/jSOO34H46t6UQfobFOmxE5BpjjaIJY5F2/bMnU';
      script.crossOrigin = 'anonymous';
      script.onload = () => resolve(!!window.QRCode);
      script.onerror = () => {
        script.remove();
        qrLoad = null;
        resolve(false);
      };
      document.head.appendChild(script);
    });
    return qrLoad;
  }
  async function manualCertificateCode(token) {
    const digest = await crypto.subtle.digest('SHA-256',new TextEncoder().encode(String(token).toLowerCase()+':manual-v1'));
    return Array.from(new Uint8Array(digest).slice(0,8), x=>x.toString(16).padStart(2,'0')).join('').toUpperCase().match(/.{4}/g).join('-');
  }
  async function loadCertificate() {
    certBody.replaceChildren();
    printButton.hidden = downloadCertificate.hidden = true;
    const sessionId=recoveredSession?.user.id;
    try {
      var q = await client().rpc('family_my_certificate');
      if(location.hash!=='#certificate'||recoveredSession?.user.id!==sessionId)return;
      if (q.error) throw q.error;
      if (!q.data.length) {
        var session = await client().auth.getSession();
        if (!session.data.session) {
          sessionStorage.setItem('family_after_login', 'certificate');
          make('p', certBody, 'سجل الدخول أولًا لعرض شهادتك.');
          var l = make('a', certBody, 'تسجيل الدخول');
          l.href = '#login';
          l.className = 'btn btn-dark';
        } else {
          make('p', certBody, 'لا توجد شهادة عضوية سارية لهذا الحساب. تصدر الشهادة بعد اعتماد الطلب.');
          var l = make('a', certBody, 'متابعة حالة العضوية');
          l.href = '#account';
          l.className = 'btn btn-dark';
        }
        return;
      }
      var d = q.data[0];
      const manualCode = await manualCertificateCode(d.verification_token);
      if(location.hash!=='#certificate'||recoveredSession?.user.id!==sessionId)return;
      var box = make('article', certBody);
      box.className = 'membership-document';
      box.append(document.getElementById('tpl-membership-document').content.cloneNode(true));
      box.querySelector('.md-name').textContent = d.full_name;
      var fields = box.querySelector('.md-fields');
      var issued = formatPortalTime(d.issued_at);
      [['رقم العضوية',d.membership_number],['تاريخ ووقت الإصدار',issued],['حالة العضوية','معتمدة وسارية'],['الجهة المصدرة','إدارة بوابة آل برهم'],['نوع الوثيقة','شهادة عضوية رقمية'],['نطاق العضوية','البوابة العائلية']].forEach(([label,value]) => {
        var item = make('div',fields); make('small',item,label); var val=make('strong',item,value); if(label==='رقم العضوية'||label==='مرجع السجل') val.dir='ltr';
      });
      var url = location.origin + location.pathname + '#verify/' + d.verification_token;
      var qr = box.querySelector('.md-qr');
      var link = make('a',qr,'تحقق من صحة الوثيقة'); link.href=url;
      make('small',qr,'امسح رمز QR أو تحقّق يدويًا برقم العضوية والرمز:');
      const proof=make('strong',qr,manualCode);proof.className='md-manual-code';proof.dir='ltr';
      const copyStamp=make('p',box.querySelector('.md-main'),'تاريخ ووقت إعداد النسخة: '+formatPortalTime(new Date()));copyStamp.className='certificate-copy-time';
      printButton.hidden = downloadCertificate.hidden = false;
      const renderQR=()=>{if(box.isConnected&&location.hash==='#certificate'&&recoveredSession?.user.id===sessionId){try{const qrBox=make('div',qr);qr.prepend(qrBox);new QRCode(qrBox,{text:url,width:112,height:112,correctLevel:QRCode.CorrectLevel.M});}catch(e){}}};
      if(window.QRCode)renderQR();else ensureQR().then(ready=>{if(ready)renderQR();});
    } catch (e) {
      make('p', certBody, 'تعذر تحميل الشهادة.');
    }
  }
  var verify = newView('verify', 'التحقق من العضوية'),
    verifyBody = make('div', verify);
  verifyBody.className = 'card verify-result';
  const verifyForm=make('div',verify);verifyForm.className='verify-form';
  verify.insertBefore(verifyForm,verifyBody);
  make('h2',verifyForm,'التحقق من الشهادة');
  make('p',verifyForm,'امسح رمز QR الموجود على الشهادة، أو أدخل رقم العضوية ثم رمز التحقق اليدوي في الحقل نفسه. لحماية خصوصية الأعضاء، لا يكفي رقم العضوية وحده.');
  const verifyRow=make('div',verifyForm);verifyRow.className='verify-row';
  var tokenInput = make('input', verifyRow);
  tokenInput.type = 'text';
  tokenInput.placeholder = 'AB-2026-000001  ABCD-EF12-3456-7890';
  tokenInput.dir = 'ltr';
  tokenInput.maxLength=80;tokenInput.autocomplete='off';tokenInput.spellcheck=false;tokenInput.autocapitalize='off';tokenInput.setAttribute('aria-label','رقم العضوية ورمز التحقق أو رمز QR الكامل');
  make('p',verifyForm,'الشهادات القديمة: استخدم QR الموجود عليها، أو نزّل نسخة حديثة لإظهار رمز التحقق اليدوي. لا تعرض نتيجة التحقق اسم العضو أو بيانات الاتصال.').className='hint';
  verifyBody.setAttribute('aria-live','polite');
  let verificationEpoch=0;
  const verifyButton=action(verifyRow, 'التحقق من الشهادة', () => verifyToken(tokenInput.value.trim()));
  tokenInput.addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();verifyToken(tokenInput.value.trim());}});
  window.addEventListener('hashchange',()=>{verificationEpoch++;verifyBody.removeAttribute('aria-busy');verifyButton.disabled=false;});
  async function verifyToken(token) {
    const epoch=++verificationEpoch, requestedHash=location.hash;
    const current=()=>epoch===verificationEpoch&&location.hash===requestedHash;
    verifyBody.replaceChildren();verifyBody.removeAttribute('aria-busy');verifyButton.disabled=false;
    token = String(token || '').trim().replace(/[٠-٩]/g, c => String('٠١٢٣٤٥٦٧٨٩'.indexOf(c))).replace(/[۰-۹]/g, c => String('۰۱۲۳۴۵۶۷۸۹'.indexOf(c)));
    const manual = token.match(/^(AB-\d{4}-\d{6})\s+([0-9a-f]{16}|[0-9a-f]{4}(?:[- ]?[0-9a-f]{4}){3})$/i);
    if (!manual && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(token)) {
      make('p', verifyBody, 'أدخل رقم العضوية متبوعًا برمز التحقق اليدوي، أو امسح QR من الشهادة.');
      return;
    }
    verifyBody.setAttribute('aria-busy','true');verifyButton.disabled=true;
    make('p',verifyBody,'جارٍ التحقق…');
    try {
      let q = manual ? await client().rpc('family_verify_membership_number', {p_number: manual[1].toUpperCase(),p_code:manual[2].replace(/[- ]/g,'').toUpperCase()}) : await client().rpc('family_verify_certificate', {p_token: token.toLowerCase()});
      if(!current())return;
      verifyBody.replaceChildren();
      if (q.error) {
        make('p', verifyBody, q.error.code==='PT429'||q.status===429?'تم تجاوز حد التحقق مؤقتًا. أعد المحاولة بعد دقيقة.':'تعذر التحقق الآن.');
        return;
      }
      if (!q.data.length) {
        make('h2', verifyBody, 'لم يتم العثور على عضوية بهذا الرقم أو الرمز');
        return;
      }
      let d = q.data[0];
      make('h2', verifyBody, d.valid ? 'عضوية سارية ومعتمدة' : 'عضوية غير سارية').className=d.valid?'verify-valid':'verify-invalid';
      make('p', verifyBody, 'رقم العضوية: ' + d.membership_number);
      make('p', verifyBody, 'تاريخ الإصدار: ' + formatPortalTime(d.issued_at));
    } catch (e) {
      if(current()){verifyBody.replaceChildren();make('p',verifyBody,'تعذر الاتصال.');}
    } finally {
      if(current()){verifyBody.removeAttribute('aria-busy');verifyButton.disabled=false;}
    }
  }
  var memberBox = make('div', panel.querySelector('.wrap'));
  memberBox.className = 'card account-summary';
  memberBox.append(document.getElementById('tpl-member-summary').content.cloneNode(true));
  panel.querySelector('.wrap').insertBefore(memberBox, $('#account-status'));
  var accountLinks = make('div', panel.querySelector('.wrap'));
  accountLinks.className = 'row account-actions';
  panel.querySelector('.wrap').insertBefore(accountLinks,$('#completeForm'));
  var certShortcut = make('a', accountLinks, 'شهادتي الرقمية');
  certShortcut.id = 'member-certificate';
  certShortcut.href = '#certificate';
  certShortcut.className = 'btn btn-dark';
  certShortcut.hidden = true;
  const mailShortcut=make('a',accountLinks,'مراسلاتي');mailShortcut.href='#correspondence';mailShortcut.className='btn btn-dark';mailShortcut.hidden=true;
  var adminShortcut = make('a', accountLinks, 'لوحة الإدارة');
  adminShortcut.href = '#admin';
  adminShortcut.className = 'btn btn-dark';
  adminShortcut.hidden = true;
  var pwBox = make('details', panel.querySelector('.wrap'));
  pwBox.className = 'card';
  pwBox.append(document.getElementById('tpl-password-settings').content.cloneNode(true));
  accountLinks.appendChild($('#logout'));
  $('#logout').className='btn btn-ghost';
  $('#change-password').onsubmit = async function(e) {
    e.preventDefault();
    const button=this.querySelector('button'),message=this.querySelector('p');
    if(button.disabled)return;button.disabled=true;
    try{
      const result=await client().auth.getUser();
      if(result.error||!result.data?.user?.email)throw Error();
      if(recoveryBusy)throw Error();
      if(!result.data.user.email_confirmed_at)throw Error();
      discardRecovery();bindRecoveryAccount(result.data.user);recoveryIdentityReady=true;
      setRecoveryStep(1,'أرسل رمز التحقق إلى بريد حسابك لتغيير كلمة المرور.');
      location.hash='reset';
    }catch{message.textContent='تعذر التحقق من الحساب. حاول مرة أخرى.';}finally{button.disabled=false;}
  };

  if (passkeysForOrigin() && window.PublicKeyCredential && window.isSecureContext) {
    const loginPasskey = action($('#logForm'), 'دخول بمفتاح المرور', async () => {
      if (loginPasskey.disabled) return;
      loginPasskey.disabled = true;
      try {
        const auth = client().auth;
        if (typeof auth.signInWithPasskey !== 'function') throw Error('Passkey SDK unavailable');
        const z = await auth.signInWithPasskey();
        if (z.error || !z.data?.session) throw z.error || Error('No verified session');
        location.hash = 'account';
      } catch (_) { show('#l-msg', 'تعذر الدخول بمفتاح المرور. يمكنك الدخول بالطريقة المعتادة.', 1); }
      finally { loginPasskey.disabled = false; }
    });
    loginPasskey.type = 'button';
    const registerPasskey = action(pwBox, 'إضافة مفتاح مرور', async () => {
      if (registerPasskey.disabled) return;
      registerPasskey.disabled = true;
      try {
        const level = ok(await client().auth.mfa.getAuthenticatorAssuranceLevel());
        if (level.nextLevel === 'aal2' && level.currentLevel !== 'aal2') { location.hash = 'mfa'; return; }
        const auth = client().auth;
        const verified = await auth.getUser();
        if (verified.error || !verified.data.user?.email_confirmed_at || verified.data.user.is_anonymous === true) throw Error('Confirmed identity required');
        if (typeof auth.registerPasskey !== 'function') throw Error('Passkey SDK unavailable');
        const z = await auth.registerPasskey();
        if (z.error) throw z.error;
        alert('تم تسجيل مفتاح المرور. احتفظ بطريقة استعادة الحساب.');
      } catch (_) { alert('تعذر تسجيل مفتاح المرور. تحقق من إعدادات المصادقة والجهاز.'); }
      finally { registerPasskey.disabled = false; }
    });
    registerPasskey.type = 'button';
  } else if(window.FAMILY_SECURITY_CONFIG?.passkeysEnabled===true&&!passkeysForOrigin()){
    const canonical=make('a',$('#logForm'),'دخول بمفتاح المرور على النطاق الأساسي');canonical.href='https://barham-ps.github.io/#login';canonical.className='btn btn-ghost';
  }

  var hub = newView('member-hub', 'خدمات الأعضاء'),
    hubBody = make('div', hub),
    hubLink = make('a', accountLinks, 'خدمات العضو');
  hubLink.href = '#member-hub';
  hubLink.className = 'btn btn-gold';accountLinks.prepend(hubLink);
  hubLink.hidden = true;
  var memberQuick = make('div',panel.querySelector('.wrap'));
  memberQuick.className='dashboard-grid account-quick';memberQuick.hidden=true;
  make('h2',memberQuick,'خدماتك الأقرب إليك').className='member-quick-heading';
  panel.querySelector('.wrap').insertBefore(memberQuick,pwBox);
  for(const [key,title,description,icon] of [['membership-group','عضويتي','البطاقة والشهادة والملف الشخصي','shield'],['requests','طلباتي','الشكاوى والمقترحات والمساهمات','inbox'],['family-group','عائلتي','القرابة ودليل الكفاءات','network'],['library-group','المكتبة العائلية','الأرشيف والمناسبات','archive'],['notices','الإشعارات','تنبيهات الإدارة الخاصة','bell']]){
    const l=dashboardLink(memberQuick,'#member-hub',title,description,icon);l.dataset.hubTarget=key;
  }
  hubLink.dataset.hubTarget='overview';
  var adminServices = newView('member-services-admin', 'إدارة خدمات الأعضاء'),
    adminServiceBody = make('div', adminServices);
  var adminServiceLink = make('a', admin, 'إدارة خدمات الأعضاء');
  adminServiceLink.href = '#member-services-admin';
  adminServiceLink.hidden=true;
  adminServiceLink.className = 'btn btn-dark';
  var kinds = {
    initiative: 'مبادرة',
    suggestion: 'مقترح',
    occasion: 'مناسبة أو تهنئة',
    solidarity: 'طلب تكافل خاص',
    archive: 'مساهمة أرشيفية',
    birth: 'طلب إضافة مولود (خاص)',
    correction: 'طلب تصحيح بيانات الشجرة',
    complaint: 'شكوى'
  };

  function field(form, label, name, type, max) {
    var l = make('label', form, label);
    l.className = 'f';
    var e = make(type === 'textarea' ? 'textarea' : 'input', l);
    e.name = name;
    if (type !== 'textarea') e.type = type || 'text';
    if (max) e.maxLength = max;
    return e;
  }

  function selectField(form, label, name, options) {
    var l = make('label', form, label);
    l.className = 'f';
    var e = make('select', l);
    e.name = name;
    Object.entries(options).forEach(([k, v]) => {
      var o = make('option', e, v);
      o.value = k;
    });
    return e;
  }

  function section(parent, title) {
    var c = make('div', parent);
    c.className = 'card';
    c.classList.add('csp-margin-bottom16');
    make('h2', c, title);
    if(parent===hubBody||parent.dataset.hubStage==='true')c.dataset.hubService=hubCardKeys[title]||'overview';
    return c;
  }
  var activeHubGroup = 'overview';
  var hubNavigate = null;
  let nextRequestKind=new URLSearchParams(location.search).get('request')||'';
  if(['birth','correction'].includes(nextRequestKind)){activeHubGroup='requests';const entry=new URL(location.href);entry.searchParams.delete('request');history.replaceState(null,'',entry); }else nextRequestKind='';

  // Explicit service keys prevent a missing or reordered card from changing the navigation.
  const hubGroups=[
    ['membership-group','عضويتي','البطاقة والشهادة والملف الشخصي','user',['identity','profile']],
    ['family-group','عائلتي','سجل القرابة ودليل الكفاءات','network',['lineage','directory']],
    ['requests','طلباتي','الشكاوى والمساهمات والمقترحات','inbox',['requests']],
    ['notices','الإشعارات','رسائل الإدارة الخاصة','bell',['notices']],
    ['library-group','المكتبة العائلية','الأرشيف والوثائق والمناسبات','archive',['archive','occasions']]
  ];
  const hubGroupFor=key=>hubGroups.find(g=>g[0]===key||g[4].includes(key));
  const hubCardKeys = {
    'بطاقة العضوية':'identity','البطاقة الرقمية':'identity',
    'ملفي الشخصي':'profile','الملف الشخصي':'profile',
    'شجرة نسبي الشخصية':'lineage','سجل القرابة':'lineage',
    'دليل المهن والكفاءات':'directory','دليل الكفاءات':'directory',
    'صندوق الإشعارات الخاص':'notices','الإشعارات':'notices',
    'الأرشيف الحصري':'archive','الأرشيف':'archive',
    'المناسبات والتهاني':'occasions','المناسبات':'occasions',
    'الطلبات والمساهمات والشكاوى':'requests','الطلبات':'requests'
  };
  function appendPortalIcon(parent, name, size) {
    // Only local SVG symbol names are permitted. No interpolated markup.
    if (typeof name !== 'string' || !/^[a-z][a-z0-9-]{0,31}$/.test(name)) return;
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns,'svg');
    svg.setAttribute('width',String(size));
    svg.setAttribute('height',String(size));
    svg.setAttribute('aria-hidden','true');
    const use = document.createElementNS(ns,'use');
    use.setAttribute('href','#i-'+name);
    svg.appendChild(use);
    parent.appendChild(svg);
  }
  function dashboardIcon(parent,name){
    const icon=make('span',parent);icon.className='dashboard-icon';
    appendPortalIcon(icon,name,24);
  }
  function dashboardLink(parent,href,title,description,icon){
    const link=make('a',parent);link.className='dashboard-tile';link.href=href;
    dashboardIcon(link,icon);const text=make('span',link);make('strong',text,title);make('small',text,description);
    return link;
  }
  function decorateHub(app, host) {
    const cards=Array.from(host.children).filter(x=>x.classList.contains('card'));
    if(!cards.length)return;
    const shell=make('div',host);shell.className='dashboard-shell';host.prepend(shell);
    const heading=make('div',shell);heading.className='dashboard-heading';
    const intro=make('div',heading);
    make('span',intro,'حساب العضو').className='eyebrow';
    make('h2',intro,'العضو: '+app.full_name);
    make('p',intro,'عضوية معتمدة • '+(app.membership_number||'رقم العضوية غير متاح'));
    const back=make('a',heading,'حسابي');back.href='#account';back.className='btn btn-ghost';
    const menu=make('nav',shell);menu.className='dashboard-tabs';menu.setAttribute('aria-label','خدمات العضو');
    const content=make('div',shell);content.className='dashboard-content';
    const overview=make('div',content);overview.className='dashboard-overview';
    make('h3',overview,'خدمات الأعضاء');
    make('p',overview,'اختر خدمة أو ابحث عنها.').className='member-overview-note';
    const grid=make('div',overview);grid.className='dashboard-grid hub-service-grid';
    const toolbar=make('div',shell);toolbar.className='dashboard-search';
    const search=field(toolbar,'البحث داخل خدماتي','hub-search','search',150);
    search.placeholder='مثال: شكوى، شهادة، وثيقة';
    const result=make('p',toolbar);result.setAttribute('role','status');shell.insertBefore(toolbar,content);
    const backServices=action(menu,'← جميع الخدمات',()=>showGroup('overview'));backServices.className='btn btn-ghost';
    const currentLabel=make('strong',menu);
    function showGroup(key,resetSearch=true){
      const group=hubGroupFor(key);
      if(key!=='overview'&&!group)key='overview';
      activeHubGroup=key;if(resetSearch)search.value='';
      const term=normalizeSearch(search.value);
      overview.hidden=key!=='overview'||!!term;menu.hidden=key==='overview'&&!term;
      currentLabel.textContent=term?'نتائج البحث':group?.[1]||'';
      let count=0;
      cards.forEach(card=>{
        const service=card.dataset.hubService;
        card.hidden=term?!normalizeSearch(card.textContent).includes(term):!(group&&(key===group[0]?group[4].includes(service):service===key));
        if(!card.hidden)count++;
      });
      result.textContent=term?'الأقسام المطابقة: '+new Intl.NumberFormat('ar-EG').format(count):'';
    }
    for(const [key,title,description,icon] of hubGroups){
      const tile=make('button',grid);tile.type='button';tile.className='dashboard-tile';dashboardIcon(tile,icon);
      const text=make('span',tile);make('strong',text,title);make('small',text,description);tile.addEventListener('click',()=>showGroup(key));
    }
    dashboardLink(grid,'#correspondence','المراسلات','إرسال رسالة ومتابعة رد الإدارة','inbox');
    for(const card of cards)content.appendChild(card);
    search.addEventListener('input',()=>showGroup(activeHubGroup,false));
    hubNavigate=showGroup;
    showGroup(activeHubGroup);
  }
  document.addEventListener('click',e=>{
    const serviceLink=e.target.closest?.('[data-admin-service]');if(serviceLink)activeServicePanel=serviceLink.dataset.adminService;
    const adminLink=e.target.closest?.('[data-admin-target]');if(adminLink)activeAdminPanel=adminLink.dataset.adminTarget;
    const link=e.target.closest?.('[data-hub-target]');
    if(!link)return;
    activeHubGroup=link.dataset.hubTarget;
    if(['birth','correction'].includes(link.dataset.requestKind)){
      nextRequestKind=link.dataset.requestKind;
      const field=document.querySelector('#v-member-hub select[name=kind]');
      if(field){field.value=nextRequestKind;nextRequestKind='';}
    }
    if(location.hash==='#member-hub'&&hubNavigate){e.preventDefault();hubNavigate(activeHubGroup);}
  });

  function formAction(f, label, fn) {
    var b = make('button', f, label);
    b.type = 'submit';
    b.className = 'btn btn-dark';
    var msg = make('p', f);
    msg.setAttribute('role', 'status');
    f.onsubmit = async e => {
      e.preventDefault();
      if (b.disabled) return;
      b.disabled = true;
      try {
        await fn();
        msg.textContent = 'تم الحفظ بنجاح.';
      } catch (err) {
        msg.textContent = 'تعذر الحفظ. تحقق من الصلاحية والبيانات.';
      } finally {
        b.disabled = false;
      }
    };
  }

  function ok(q) {
    if (q.error) throw q.error;
    return q.data;
  }
  function normalizeSearch(value) {
    return String(value || '').normalize('NFKC').replace(/[\u064B-\u065F\u0670\u0640]/g, '').replace(/[أإآٱ]/g, 'ا').replace(/ى/g, 'ي').toLocaleLowerCase().trim();
  }

  function attachSearch(parent, label, records) {
    const search = field(parent, label, 'filter', 'search', 150);
    const count = make('p', parent);
    count.setAttribute('aria-live', 'polite');
    const draw = () => {
      const terms = normalizeSearch(search.value).split(/\s+/).filter(Boolean);
      let visible = 0;
      for (const record of records) {
        record.el.hidden = !terms.every(term => normalizeSearch(record.text).includes(term));
        if (!record.el.hidden) visible++;
      }
      count.textContent = 'النتائج: ' + visible + ' من ' + records.length;
    };
    search.addEventListener('input', draw);
    draw();
  }

  function mountEventCalendar(parent, rows) {
    const dated = rows.filter(x => x.event_at && Number.isFinite(Date.parse(x.event_at)))
      .sort((a,b) => Date.parse(a.event_at) - Date.parse(b.event_at));
    const upcoming = dated.filter(x => Date.parse(x.event_at) >= Date.now());
    const card = make('div', parent); card.className = 'family-calendar';
    make('h3', card, 'تقويم المناسبات القادمة');
    if (!upcoming.length) make('p', card, 'لا توجد مناسبات مستقبلية محددة التاريخ.');
    for (const event of upcoming) {
      const row = make('div', card); row.className = 'family-calendar-row';
      const time = make('time', row, new Intl.DateTimeFormat('ar', {dateStyle:'full', timeStyle:'short', timeZone:'Asia/Gaza'}).format(new Date(event.event_at)));
      time.dateTime = new Date(event.event_at).toISOString();
      make('strong', row, event.title);
    }
    make('p', card, 'تُعرض المواعيد بتوقيت غزة. هذه القائمة للأعضاء المعتمدين فقط.');
  }

  const requestFilesBucket='family-request-files';
  async function prepareRequestFile(file){
    if(!file)return null;
    if(!['image/jpeg','image/png','image/webp','application/pdf'].includes(file.type)||file.size>10485760)throw Error('اختر صورة أو PDF بحجم لا يتجاوز ١٠ ميجابايت.');
    return checkArchiveFile(file);
  }
  async function scanRequestFile(row){
    const result=await client().functions.invoke('scan-request-attachment',{body:{request_id:row.id}});
    if(result.error)throw result.error;
    row.attachment_scan_status=result.data.status;row.attachment_scanned_at=result.data.scanned_at;return result.data.status;
  }
  async function uploadRequestFile(row,uid,file){
    const result=ok(await client().storage.from(requestFilesBucket).upload(uid+'/'+row.id,file,{contentType:file.type,upsert:false}));
    try{await scanRequestFile(row);}catch(e){row.attachment_scan_status='pending';}
    return result;
  }
  function requestDownload(parent,row,uid){
    const labels={pending:'بانتظار الفحص',awaiting_scanner:'معزول — محرك الفحص غير متصل',clean:'اجتاز فحص ClamAV',blocked:'محظور — لم يجتز الفحص',error:'معزول — تعذر الفحص'};
    const state=make('p',parent);state.className='attachment-scan-state';
    const refreshState=()=>{state.textContent='حالة المرفق: '+(labels[row.attachment_scan_status]||labels.pending)+(row.attachment_scanned_at?' · '+formatPortalTime(row.attachment_scanned_at):'');download.disabled=row.attachment_scan_status!=='clean';check.hidden=['clean','blocked'].includes(row.attachment_scan_status);};
    const download=action(parent,'تنزيل المرفق',async function(){
      this.disabled=true;
      try{
        const actor=recoveredSession?.user.id;const authorization=await confirmExportPin('portal_attachment',location.hash==='#member-services-admin',()=>parent.isConnected);if(!authorization)return;
        const file=await downloadPrivateAttachment(requestFilesBucket,uid+'/'+row.id);
        if(!parent.isConnected||recoveredSession?.user.id!==actor||!['#member-hub','#member-services-admin'].includes(location.hash))return;
        await saveDownload(file,'albarham-request-'+row.id+fileExtension(file),parent,authorization);
      }catch(e){alert('المرفق غير متاح أو لم يكتمل رفعه. تحقق من صلاحية الوصول.');}
      finally{refreshState();}
    });
    const check=action(parent,'فحص / تحديث حالة المرفق',async function(){this.disabled=true;try{await scanRequestFile(row);refreshState();}catch(e){state.textContent='تعذر تأكيد نتيجة الفحص. يبقى المرفق معزولًا.';}finally{this.disabled=false;}});
    refreshState();
  }
  async function loadHub() {
    hubNavigate=null;
    hubBody.replaceChildren();
    const work=make('div',hubBody);work.dataset.hubStage='true';work.classList.add('hub-loading');
    make('p', work, 'جارٍ تحميل خدمات العضوية…').setAttribute('role','status');
    try {
      var user = ok(await client().auth.getUser()).user;
      if (!user) throw Error();
      var uid = user.id;
      var app = ok(await client().from('member_applications').select('status,membership_number,full_name').eq(
        'auth_user_id', uid).maybeSingle());
      if(!work.isConnected||location.hash!=='#member-hub'||recoveredSession?.user.id!==uid)return;
      work.replaceChildren();
      if (!app || app.status !== 'approved') {
        make('p', work, 'هذه الخدمات مخصصة للأعضاء المعتمدين.');
        var l = make('a', work, 'متابعة حسابي');
        l.href = '#account';
        return;
      }
      if(location.hash!=='#member-hub'||recoveredSession?.user.id!==uid)return;
      const loading=make('div',work);loading.className='row';
      const quickCert=make('a',loading,'عرض الشهادة وتنزيلها');quickCert.href='#certificate';quickCert.className='btn btn-gold';
      make('p',loading,'جارٍ تجهيز بقية الخدمات…').setAttribute('role','status');
      // Start independent reads concurrently after approval; each section handles its own failure.
      const read=query=>Promise.resolve(query).catch(error=>({error}));
      const prefetched={certificate:read(client().rpc('family_my_certificate')),
        profile:read(client().from('family_profiles').select('*').eq('user_id', uid).maybeSingle()),
        lineage:read(client().from('family_lineage').select('*').eq('user_id', uid).order(
          'created_at')),
        directory:read(client().from('family_profiles').select('display_name,profession,city,bio').eq(
            'directory_opt_in', true).order('display_name').limit(100)),
        notices:read(client().from('family_member_notices').select('*').eq('user_id', uid).order(
            'created_at', {
              ascending: false
            }).limit(100)),
        content:read(client().from('family_member_content').select('*').eq('published', true).order(
            'created_at', {
              ascending: false
            }).limit(100))};
      {
        var beforeCount = work.children.length;
        try {
          var card = section(work, 'بطاقة العضوية');
          card.classList.add('csp-member-card');
          make('p', card, 'آل برهم • البوابة الرسمية للعائلة');
          make('h2', card, app.full_name);
          make('p', card, 'رقم العضوية: ' + app.membership_number);
          make('p', card, 'عضوية معتمدة');
          var cq = ok(await prefetched.certificate);
          if(cq.length){
            make('p',card,'تاريخ ووقت اعتماد الشهادة: '+formatPortalTime(cq[0].issued_at));
            const code=await manualCertificateCode(cq[0].verification_token);
            if(!card.isConnected||recoveredSession?.user.id!==uid||location.hash!=='#member-hub')return;
            const label=make('p',card,'رمز التحقق اليدوي: ');make('bdi',label,code).dir='ltr';
            const verifyLink=make('a',card,'تحقق من صلاحية البطاقة');verifyLink.href='#verify/'+encodeURIComponent(cq[0].verification_token);verifyLink.className='btn btn-ghost';
          }
          if (cq.length) await Promise.race([ensureQR(),new Promise(resolve=>setTimeout(resolve,1800))]);
          if(!card.isConnected||recoveredSession?.user.id!==uid||location.hash!=='#member-hub')return;
          if (cq.length && window.QRCode) {
            var qr = make('div', card);
            new QRCode(qr, {
              text: location.origin + location.pathname + '#verify/' + cq[0].verification_token,
              width: 120,
              height: 120
            });
          }
          if (cq.length && window.QRCode) {
            action(card, 'حفظ البطاقة كصورة', async () => {
              var canvas = document.createElement('canvas');
              canvas.width = 1200;
              canvas.height = 720;
              var ctx = canvas.getContext('2d');
              ctx.fillStyle = '#123b30';
              ctx.fillRect(0, 0, 1200, 720);
              ctx.strokeStyle = '#c4a56a';
              ctx.lineWidth = 5;
              ctx.strokeRect(25, 25, 1150, 670);
              ctx.textAlign = 'center';
              ctx.fillStyle = '#e6cc99';
              ctx.font = 'bold 76px Arial';
              ctx.fillText('آل برهم', 600, 130);
              ctx.fillStyle = '#fff';
              ctx.font = 'bold 45px Arial';
              ctx.fillText(app.full_name, 600, 245, 1080);
              ctx.font = '32px Arial';
              ctx.fillText(app.membership_number, 600, 315);
              var qrc = card.querySelector('canvas');
              if (qrc) {
                ctx.fillStyle = '#fff';
                ctx.fillRect(480, 355, 240, 240);
                ctx.drawImage(qrc, 490, 365, 220, 220);
              }
              ctx.fillStyle = '#e6cc99';
              ctx.font = '30px Arial';
              ctx.fillText('إدارة آل برهم — بطاقة عضوية رقمية',600,632,1090);
              ctx.font='23px Arial';ctx.fillText('إعداد النسخة: '+formatPortalTime(new Date()),600,665,1090);
              try{await saveDownload(new Blob([canvasBytes(canvas,'image/png')],{type:'image/png'}),'albarham-membership.png',card);}catch(e){alert('تعذر حفظ البطاقة. أعد المحاولة.');}
            });
          }
          var certA = make('a', card, 'عرض الشهادة وتنزيلها');
          certA.href = '#certificate';
          certA.className = 'btn btn-gold';
        } catch (e) {
          var existing = Array.from(work.children).slice(beforeCount);
          existing.forEach(x => x.remove());
          var unavailable = section(work, 'البطاقة الرقمية');
          make('p', unavailable, 'تعذر تحميل هذا القسم.');
          action(unavailable, 'إعادة المحاولة', loadHub);
        }
      } {
        var beforeCount = work.children.length;
        try {
          var profile = section(work, 'ملفي الشخصي');
          var p = ok(await prefetched.profile) || {};
          var f = make('form', profile),
            dn = field(f, 'الاسم المعروض', 'name', 'text', 150),
            job = field(f, 'المهنة أو التخصص', 'profession', 'text', 150),
            city = field(f, 'المدينة', 'city', 'text', 100),
            bio = field(f, 'نبذة شخصية', 'bio', 'textarea', 1000);
          dn.required = true;
          dn.value = p.display_name || app.full_name;
          job.value = p.profession || '';
          city.value = p.city || '';
          bio.value = p.bio || '';
          var consent = field(f, 'أوافق على عرض جميع حقول هذا الملف للأعضاء في دليل الكفاءات', 'consent',
            'checkbox');
          consent.checked = !!p.directory_opt_in;
          formAction(f, 'حفظ الملف', async () => {
            ok(await client().from('family_profiles').upsert({
              user_id: uid,
              display_name: dn.value.trim(),
              profession: job.value.trim(),
              city: city.value.trim(),
              bio: bio.value.trim(),
              directory_opt_in: consent.checked,
              updated_at: new Date().toISOString()
            }));
          });
        } catch (e) {
          var existing = Array.from(work.children).slice(beforeCount);
          existing.forEach(x => x.remove());
          var unavailable = section(work, 'الملف الشخصي');
          make('p', unavailable, 'تعذر تحميل هذا القسم.');
          action(unavailable, 'إعادة المحاولة', loadHub);
        }
      } {
        var beforeCount = work.children.length;
        try {
          var tree = section(work, 'شجرة نسبي الشخصية');
          make('p', tree, 'سجل خاص بك؛ المعلومات مدخلة ذاتيًا وليست إثباتًا للنسب.');
          var rels = {
            father: 'الأب',
            mother: 'الأم',
            grandfather: 'الجد',
            grandmother: 'الجدة',
            other: 'صلة أخرى'
          };
          var entries = ok(await prefetched.lineage);
          var diagram = make('div', tree);
          diagram.className = 'card';
          make('h3', diagram, app.full_name);
          var branches = make('div', diagram);
          branches.className = 'grid';
          Object.keys(rels).forEach(k => {
            var matches = entries.filter(x => x.relationship === k);
            if (matches.length) {
              var branch = make('details', branches);
              branch.className = 'card family-tree-branch';
              branch.open = true;
              make('summary', branch, rels[k] + ' (' + matches.length + ')');
              matches.forEach(x => make('p', branch, x.relative_name));
            }
          });
          entries.forEach(x => {
            var line = make('div', tree);
            make('p', line, rels[x.relationship] + ' — ' + x.relative_name + ' | ' + x.source_note);
            action(line, 'حذف', async () => {
              if (confirm('حذف هذا السجل؟')) {
                try {
                  ok(await client().from('family_lineage').delete().eq('id', x.id));
                  loadHub();
                } catch (e) {
                  alert('تعذر الحذف');
                }
              }
            });
          });
          var tf = make('form', tree),
            rn = field(tf, 'اسم القريب', 'name', 'text', 150),
            rr = selectField(tf, 'صلة القرابة', 'relationship', rels),
            rs = field(tf, 'المصدر أو الملاحظة', 'source', 'text', 500);
          rn.required = true;
          formAction(tf, 'إضافة قريب', async () => {
            ok(await client().from('family_lineage').insert({
              user_id: uid,
              relative_name: rn.value.trim(),
              relationship: rr.value,
              source_note: rs.value.trim()
            }));
            loadHub();
          });
        } catch (e) {
          var existing = Array.from(work.children).slice(beforeCount);
          existing.forEach(x => x.remove());
          var unavailable = section(work, 'سجل القرابة');
          make('p', unavailable, 'تعذر تحميل هذا القسم.');
          action(unavailable, 'إعادة المحاولة', loadHub);
        }
      } {
        var beforeCount = work.children.length;
        try {
          var dir = section(work, 'دليل المهن والكفاءات');
          make('p', dir, 'يضم فقط الملفات التي وافق أصحابها على المشاركة.');
          var ds = ok(await prefetched.directory);
          if (!ds.length) make('p', dir, 'لا توجد ملفات مشاركة بعد.');
          var search = field(dir, 'بحث في الدليل', 'search', 'search', 150),
            list = make('div', dir);

          function drawDir() {
            list.replaceChildren();
            ds.filter(x => Object.values(x).join(' ').includes(search.value)).forEach(x => {
              var c = section(list, x.display_name);
              make('p', c, [x.profession, x.city, x.bio].filter(Boolean).join(' • '));
            });
          }
          search.oninput = drawDir;
          drawDir();
        } catch (e) {
          var existing = Array.from(work.children).slice(beforeCount);
          existing.forEach(x => x.remove());
          var unavailable = section(work, 'دليل الكفاءات');
          make('p', unavailable, 'تعذر تحميل هذا القسم.');
          action(unavailable, 'إعادة المحاولة', loadHub);
        }
      } {
        var beforeCount = work.children.length;
        try {
          var inbox = section(work, 'صندوق الإشعارات الخاص');
          var ns = ok(await prefetched.notices);
          var unread = ns.filter(x => !x.read_at).length;
          make('p', inbox, 'غير مقروءة: ' + unread);
          if (!ns.length) make('p', inbox, 'لا إشعارات حتى الآن.');
          const noticeFilter = selectField(inbox, 'عرض الإشعارات', 'notice_filter', {all:'الكل',unread:'غير المقروءة فقط',read:'المقروءة فقط'});
          const noticeRows = [];
          noticeFilter.onchange = () => noticeRows.forEach(x => { x.el.hidden = noticeFilter.value !== 'all' && (noticeFilter.value === 'unread' ? x.read : !x.read); });
          ns.forEach(x => {
            var c = section(inbox, x.title);
            noticeRows.push({el:c,read:Boolean(x.read_at)});
            make('time', c, formatPortalTime(x.created_at));
            make('p', c, x.body);
            make('p', c, x.read_at ? 'مقروء' : 'جديد');
            if (!x.read_at) action(c, 'تحديد كمقروء', async () => {
              try {
                ok(await client().from('family_member_notices').update({
                  read_at: new Date().toISOString()
                }).eq('id', x.id));
                loadHub();
              } catch (e) {
                alert('تعذر الحفظ');
              }
            });
          });
        } catch (e) {
          var existing = Array.from(work.children).slice(beforeCount);
          existing.forEach(x => x.remove());
          var unavailable = section(work, 'الإشعارات');
          make('p', unavailable, 'تعذر تحميل هذا القسم.');
          action(unavailable, 'إعادة المحاولة', loadHub);
        }
      } {
        var beforeCount = work.children.length;
        try {
          var content = ok(await prefetched.content);
          for (var k of ['archive', 'occasion']) {
            var c = section(work, k === 'archive' ? 'الأرشيف الحصري' : 'المناسبات والتهاني');
            var rows = content.filter(x => x.kind === k);
            if (k === 'occasion') mountEventCalendar(c, rows);
            if (!rows.length) make('p', c, 'لم تنشر الإدارة مواد بعد.');
            const records = [];
            const list = make('div', c);
            rows.forEach(x => {
              const item = make('article', list);
              item.className = 'family-content-record';
              make('h3', item, x.title);
              make('p', item, x.body);
              if (x.source_note) make('p', item, 'المصدر: ' + x.source_note).className = 'family-source';
              if (x.event_at) make('p', item, 'موعد المناسبة: ' + formatPortalTime(x.event_at));
              records.push({el:item, text:[x.title,x.body,x.source_note].filter(Boolean).join(' ')});
              if (x.attachment_path) action(item, 'تنزيل المرفق', async function() {
                this.disabled = true;
                try {
                  const actor=recoveredSession?.user.id;const authorization=await confirmExportPin('portal_attachment',false,()=>item.isConnected);if(!authorization)return;
                  var file = await downloadPrivateAttachment('family-archive',x.attachment_path);
                  if(!item.isConnected||recoveredSession?.user.id!==actor||location.hash!=='#member-hub')return;
                  await saveDownload(file,x.title+fileExtension(file),item,authorization);
                } catch (e) {
                  alert('تعذر تنزيل المرفق.');
                } finally {
                  this.disabled = false;
                }
              });
            });
            attachSearch(c, k === 'archive' ? 'بحث في الأرشيف والمصادر' : 'بحث في المناسبات', records);
          }
        } catch (e) {
          var existing = Array.from(work.children).slice(beforeCount);
          existing.forEach(x => x.remove());
          for (const name of ['الأرشيف', 'المناسبات']) {
            var unavailable = section(work, name);
            make('p', unavailable, 'تعذر تحميل هذا القسم.');
            action(unavailable, 'إعادة المحاولة', loadHub);
          }
        }
      } {
        var beforeCount = work.children.length;
        try {
          var req = section(work, 'الطلبات والمساهمات والشكاوى');
          make('p', req, 'تُرسل طلباتك إلى الإدارة بسرية. يمكنك إرسال طلبات مستقلة متعددة (حتى ١٠ خلال ٢٤ ساعة). لا تدرج بيانات طبية أو مالية حساسة.');
          var rf = make('form', req),
            rk = selectField(rf, 'نوع الطلب', 'kind', kinds),
            rt = field(rf, 'العنوان', 'title', 'text', 150),
            rb = field(rf, 'التفاصيل', 'body', 'textarea', 3000);
          if(nextRequestKind && Object.hasOwn(kinds,nextRequestKind)){rk.value=nextRequestKind;nextRequestKind='';}
          make('p',rf,'إضافة المواليد وتصحيح الأسماء للمراجعة الخاصة فقط؛ لا تُدخل وثائق هوية أو تواريخ ميلاد كاملة أو معلومات طفل آخر دون تفويض ولي أمره.').className='hint';
          rt.required = rb.required = true;
          rt.minLength = 3; rb.minLength = 5;
          const attachment=field(rf,'مرفق اختياري (صورة أو PDF حتى ١٠ ميجابايت)','request-attachment','file');
          attachment.accept='image/jpeg,image/png,image/webp,application/pdf';
          make('p',rf,'المرفق خاص بصاحب الطلب والإدارة، ولا يُنشر تلقائيًا. تُعاد معالجة الصور لتقليل الحجم. لا تُرسل وثائق حساسة دون ضرورة.').className='hint';
          var send = make('button', rf, 'إرسال طلب جديد');
          send.type = 'submit'; send.className = 'btn btn-gold';
          var requestMsg = make('p', rf); requestMsg.setAttribute('role','status'); requestMsg.setAttribute('aria-live','polite');
          var list = make('div', req); list.className = 'request-history';
          var states = {pending:'قيد المراجعة',accepted:'مقبول',declined:'مرفوض',completed:'مكتمل'};
          var mine = [];
          const uploadedHere=new Set();
          function drawRequests(){
            list.replaceChildren();
            make('h3',list,'سجل طلباتي — '+new Intl.NumberFormat('ar-EG').format(mine.length));
            if(!mine.length)make('p',list,'لم ترسل طلبات بعد.');
            for(const x of mine){
              var card=section(list,(kinds[x.kind]||x.kind)+' — '+x.title);
              make('p',card,'الحالة: '+(states[x.status]||x.status));
              if(x.created_at)make('time',card,formatPortalTime(x.created_at)).dateTime=x.created_at;
              make('p',card,x.body).className='request-body';
              make('p',card,'رد الإدارة: '+(x.reply||'لا رد بعد'));
              if(x.attachment_requested){
                requestDownload(card,x,uid);
                if(x.status==='pending'&&!uploadedHere.has(x.id)){
                  const retry=make('details',card);make('summary',retry,'استكمال رفع المرفق عند الحاجة');const input=field(retry,'اختر الملف','retry-attachment','file');input.accept=attachment.accept;
                  const msg=make('p',retry);msg.setAttribute('role','status');
                  action(retry,'رفع المرفق',async function(){if(!input.files[0]){msg.textContent='اختر الملف أولًا.';return;}this.disabled=true;try{const file=await prepareRequestFile(input.files[0]);await uploadRequestFile(x,uid,file);uploadedHere.add(x.id);drawRequests();requestMsg.textContent='تم رفع المرفق إلى العزل؛ تابع نتيجة الفحص.';}catch(e){msg.textContent='تعذر الرفع أو يوجد مرفق محفوظ مسبقًا. جرّب زر التنزيل للتحقق.';}finally{this.disabled=false;}});
                }
              }
            }
          }
          async function refreshRequests(){
            mine=ok(await client().from('family_member_requests').select('*').eq('user_id',uid).order('created_at',{ascending:false}).limit(100));
            drawRequests();
          }
          var refresh = action(req,'تحديث سجل الطلبات',async()=>{
            refresh.disabled=true;try{await refreshRequests();requestMsg.textContent='تم تحديث السجل.';}catch(e){requestMsg.textContent='تعذر تحديث السجل، حاول مجددًا.';}finally{refresh.disabled=false;}
          });
          rf.onsubmit=async e=>{
            e.preventDefault();
            if(send.disabled)return;
            const title=rt.value.trim(),body=rb.value.trim(),kind=rk.value;
            if(title.length<3||body.length<5){requestMsg.textContent='اكتب عنوانًا من ٣ أحرف على الأقل وتفاصيل من ٥ أحرف على الأقل.';return;}
            send.disabled=true;requestMsg.textContent='جارٍ إرسال طلبك…';
            try{
              let file=null;
              try{file=await prepareRequestFile(attachment.files[0]);}catch(e){requestMsg.textContent=e.message||'ملف غير صالح.';return;}
              const created=ok(await client().from('family_member_requests').insert({user_id:uid,kind,title,body,attachment_requested:!!file}).select('id,kind,title,body,status,reply,created_at,attachment_requested,attachment_scan_status,attachment_scanned_at').single());
              mine=[created,...mine.filter(x=>x.id!==created.id)];
              if(file){
                try{await uploadRequestFile(created,uid,file);uploadedHere.add(created.id);}
                catch(e){drawRequests();rf.reset();requestMsg.textContent='تم حفظ الطلب، لكن لم يتأكد رفع المرفق. استخدم استكمال الرفع في سجل الطلبات دون إعادة إرسال الطلب.';return;}
              }
              drawRequests();rf.reset();
              requestMsg.textContent=file?'تم حفظ الطلب والمرفق. يبقى المرفق معزولًا حتى اجتياز الفحص.':'تم إرسال الطلب.';
            }catch(err){
              const msg=String(err?.message||'');
              requestMsg.textContent=msg.includes('Daily request limit')?'بلغت الحد الوقائي: ١٠ طلبات خلال ٢٤ ساعة. حاول لاحقًا.':err?.code==='42501'?'تعذر الإرسال: تحقق من اعتماد العضوية وصلاحية الجلسة.':err?.code==='23514'?'تعذر الإرسال: تحقق من طول العنوان والتفاصيل ونوع الطلب.':'تعذر تأكيد إرسال الطلب. حدّث السجل أولًا لتجنب التكرار ثم حاول مجددًا.';
            }finally{send.disabled=false;}
          };
          try{await refreshRequests();}catch(e){drawRequests();requestMsg.textContent='تعذر تحميل الطلبات. حدّث السجل.';}
        } catch (e) {
          var existing = Array.from(work.children).slice(beforeCount);
          existing.forEach(x => x.remove());
          var unavailable = section(work, 'الطلبات');
          make('p', unavailable, 'تعذر تحميل هذا القسم.');
          action(unavailable, 'إعادة المحاولة', loadHub);
        }
      }
      loading.remove();
      if(!work.isConnected||location.hash!=='#member-hub'||recoveredSession?.user.id!==uid)return;
      work.classList.remove('hub-loading');
      decorateHub(app,work);
    } catch (e) {
      work.classList.remove('hub-loading');work.replaceChildren();
      make('p', work, 'تعذر تحميل الخدمات؛ سجل الدخول بحساب معتمد ثم حاول مجددًا.');
      var l = make('a', work, 'حسابي');
      l.href = '#account';
    }
  }
  var activeServicePanel='requests';
  async function loadServicesAdmin() {
    adminServiceBody.replaceChildren();
    const nav=make('div',adminServiceBody);nav.className='dashboard-subnav';
    const back=make('a',nav,'العودة إلى لوحة الإدارة');back.href='#admin';back.className='btn btn-ghost';back.dataset.adminTarget='overview';
    try {
      if (ok(await client().rpc('family_is_admin')) !== true) {
        make('p', adminServiceBody, 'هذه الصفحة للإدارة فقط.');
        return;
      }
      var states = {
        pending: 'قيد المراجعة',
        accepted: 'مقبول',
        declined: 'مرفوض',
        completed: 'مكتمل'
      };
      var req = section(adminServiceBody, 'صندوق طلبات الأعضاء');
      var rows = ok(await client().from('family_member_requests').select('*').order('created_at', {
        ascending: false
      }).limit(200));
      if (!rows.length) make('p', req, 'لا طلبات جديدة.');
      const senderMap = new Map();
      if(rows.length){
        const identity=await client().rpc('family_admin_request_senders',{p_request_ids:rows.map(x=>x.id)});
        if(identity.error)make('p',req,'تعذر تحميل بيانات المرسلين. الطلبات محفوظة؛ تحقق من صلاحيات الإدارة ثم أعد التحميل.');
        else for(const person of identity.data||[])senderMap.set(person.request_id,person);
      }
      const stats=make('div',req);stats.className='family-admin-stats';
      for(const [label,n] of [['الطلبات المعروضة',rows.length],['قيد المراجعة',rows.filter(x=>x.status==='pending').length],['الشكاوى',rows.filter(x=>x.kind==='complaint').length],['المساهمات الأرشيفية',rows.filter(x=>x.kind==='archive').length]]){
        const stat=make('div',stats);stat.className='card';make('strong',stat,new Intl.NumberFormat('ar-EG').format(n));make('p',stat,label);
      }
      const filters=make('div',req);filters.className='request-admin-filters dashboard-filter';
      const search=field(filters,'بحث في الاسم أو رقم العضوية أو الطلب','search','search',150);
      const type=selectField(filters,'نوع الطلب','kind',{all:'كل الأنواع',...kinds});
      const state=selectField(filters,'حالة الطلب','status',{all:'كل الحالات',...states});
      const results=make('p',filters);results.setAttribute('role','status');
      const records=[];
      rows.forEach(x => {
        const person=senderMap.get(x.id);
        const entry=make('details',req);entry.className='card dashboard-record';
        const summary=make('summary',entry);make('strong',summary,(kinds[x.kind]||x.kind)+' — '+x.title);make('small',summary,person?.full_name||'مرسل غير متاح');make('span',summary,states[x.status]||x.status).className='dashboard-state';
        var c=make('div',entry);c.className='dashboard-record-body';
        const identityBox=make('div',c);identityBox.className='request-identity';
        make('h3',identityBox,'بيانات المرسل المسجلة');
        const fields=[['الاسم الكامل',person?.full_name],['رقم العضوية',person?.membership_number],['البريد الإلكتروني',person?.email],['الهاتف',person?.phone],['واتساب',person?.whatsapp],['حالة العضوية',statusLabels[person?.member_status]||person?.member_status],['تاريخ التسجيل',person?.submitted_at?formatPortalTime(person.submitted_at):null]];
        const dl=make('dl',identityBox);
        for(const [label,value] of fields){const cell=make('div',dl);make('dt',cell,label);make('dd',cell,value||'غير متاح');}
        if(!person?.full_name)make('p',identityBox,'لم يُعثر على سجل عضوية مرتبط بهذا الطلب.');
        if(x.created_at)make('p',c,'تاريخ الإرسال: '+new Date(x.created_at).toLocaleString('ar-EG',{timeZone:'Asia/Gaza'}));
        const stateText=make('p',c,'الحالة: '+(states[x.status]||x.status));
        make('p', c, x.body).className='request-body';
        if(x.attachment_requested){make('p',c,'مرفق خاص بالطلب؛ لا يمكن تنزيله إلا بعد اجتياز الفحص ولا يُنشر تلقائيًا.');requestDownload(c,x,x.user_id);}
        const record={el:entry,kind:x.kind,status:x.status,text:[x.title,x.body,kinds[x.kind],states[x.status],person?.full_name,person?.membership_number,person?.email,person?.phone,person?.whatsapp].filter(Boolean).join(' ')};records.push(record);
        var f = make('form', c),
          st = selectField(f, 'القرار', 'status', states),
          rp = field(f, 'رد الإدارة', 'reply', 'textarea', 2000);
        st.value = x.status;
        rp.value = x.reply;
        formAction(f, 'حفظ القرار', async () => {
          ok(await client().from('family_member_requests').update({
            status: st.value,
            reply: rp.value
          }).eq('id', x.id).select('id').single());
          record.status=st.value;record.text=[x.title,x.body,kinds[x.kind],states[st.value],person?.full_name,person?.membership_number,person?.email,person?.phone,person?.whatsapp].filter(Boolean).join(' ');summary.querySelector('.dashboard-state').textContent=states[st.value]||st.value;stateText.textContent='الحالة: '+(states[st.value]||st.value);applyRequestFilters();
        });
        var nf = make('form', c),
          nt = field(nf, 'عنوان الإشعار', 'title', 'text', 150),
          nb = field(nf, 'رسالة خاصة للعضو', 'body', 'textarea', 3000);
        nt.required = nb.required = true;
        formAction(nf, 'إرسال إشعار خاص', async () => {
          ok(await client().from('family_member_notices').insert({
            user_id: x.user_id,
            title: nt.value,
            body: nb.value
          }));
          nf.reset();
        });
      });
      function applyRequestFilters(){
        const terms=normalizeSearch(search.value).split(/\s+/).filter(Boolean);let count=0;
        for(const r of records){r.el.hidden=(type.value!=='all'&&r.kind!==type.value)||(state.value!=='all'&&r.status!==state.value)||!terms.every(t=>normalizeSearch(r.text).includes(t));if(!r.el.hidden)count++;}
        results.textContent='النتائج: '+new Intl.NumberFormat('ar-EG').format(count)+' من '+new Intl.NumberFormat('ar-EG').format(records.length);
      }
      search.oninput=type.onchange=state.onchange=applyRequestFilters;applyRequestFilters();
      action(req,'تحديث الطلبات',()=>guardPrivate(loadServicesAdmin));
      var pub = section(adminServiceBody, 'نشر الأرشيف والمناسبات'),
        f = make('form', pub),
        k = selectField(f, 'القسم', 'kind', {
          archive: 'الأرشيف',
          occasion: 'المناسبات'
        }),
        t = field(f, 'العنوان', 'title', 'text', 150),
        b = field(f, 'المحتوى', 'body', 'textarea', 10000);
      t.required = b.required = true;
      const sourceNote = field(f, 'مصدر الوثيقة أو مرجعها (اختياري)', 'source_note', 'text', 500);
      const eventDate = field(f, 'موعد المناسبة (بتوقيت جهازك؛ تأكد من المنطقة الزمنية)', 'event_at', 'datetime-local');
      eventDate.parentNode.hidden = k.value !== 'occasion';
      var file = field(f, 'مرفق اختياري للأرشيف (صورة أو PDF، حتى 10 MB)', 'attachment', 'file');
      file.accept = 'image/jpeg,image/png,image/webp,application/pdf';
      file.hidden = k.value !== 'archive';
      file.parentNode.hidden = file.hidden;
      k.onchange = () => {
        file.hidden = file.parentNode.hidden = k.value !== 'archive';
        eventDate.parentNode.hidden = k.value !== 'occasion';
        if (eventDate.parentNode.hidden) eventDate.value = '';
        if (file.hidden) file.value = '';
      };
      formAction(f, 'نشر للأعضاء', async () => {
        var path = null;
        var selected = file.files[0];
        if (selected && k.value === 'archive') {
          selected = await checkArchiveFile(selected);
          path = crypto.randomUUID() + '.' + ({
            'image/jpeg': 'jpg',
            'image/png': 'png',
            'image/webp': 'webp',
            'application/pdf': 'pdf'
          } [selected.type]);
          ok(await client().storage.from('family-archive').upload(path, selected, {
            contentType: selected.type,
            upsert: false
          }));
        }
        try {
          ok(await client().from('family_member_content').insert({
            kind: k.value,
            title: t.value,
            body: b.value,
            published: true,
            source_note: sourceNote.value.trim() || null,
            event_at: k.value === 'occasion' && eventDate.value ? new Date(eventDate.value).toISOString() : null,
            attachment_path: path
          }));
        } catch (e) {
          if (path) await client().storage.from('family-archive').remove([path]);
          throw e;
        }
        loadServicesAdmin();
      });
      const serviceTabs=make('div',nav);serviceTabs.className='dashboard-tabs';
      const requestsButton=action(serviceTabs,'طلبات الأعضاء',()=>showServices('requests'));
      const contentButton=action(serviceTabs,'الأرشيف والمناسبات',()=>showServices('content'));
      function showServices(key){activeServicePanel=key;req.hidden=key!=='requests';pub.hidden=key!=='content';requestsButton.setAttribute('aria-pressed',String(key==='requests'));contentButton.setAttribute('aria-pressed',String(key==='content'));}
      showServices(activeServicePanel);
      var items = ok(await client().from('family_member_content').select('*').order('created_at', {
        ascending: false
      }).limit(100));
      items.forEach(x => {
        var c = section(pub, x.title);
        make('p', c, x.published ? 'منشور' : 'غير منشور');
        if (x.event_at) make('p', c, 'الموعد: ' + formatPortalTime(x.event_at));
        if (x.source_note) make('p', c, 'المصدر: ' + x.source_note);
        action(c, x.published ? 'إخفاء' : 'إعادة نشر', async () => {
          try {
            ok(await client().from('family_member_content').update({
              published: !x.published
            }).eq('id', x.id));
            loadServicesAdmin();
          } catch (e) {
            alert('تعذر الحفظ');
          }
        });
      });
    } catch (e) {
      make('p', adminServiceBody, 'تعذر تحميل خدمات الإدارة.');
    }
  }

  var heritage = newView('heritage', 'العائلة والتراث'),
    community = newView('community', 'المجتمع العائلي');

  function collection(parent, items) {
    var g = make('div', parent);
    g.className = 'grid';
    items.forEach(function(x) {
      var l = make('a', g);
      l.className = 'card';
      l.href = x[0]==='families'?'./families/':'#'+x[0];
      var ic = make('div', l);
      ic.className = 'ic';
      appendPortalIcon(ic,x[2],26);
      make('h3', l, x[1]);
      make('p', l, x[3]);
    });
  }
  collection(heritage, [
    ['history', 'تاريخ العائلة', 'landmark', 'اقرأ ما وثّقته العائلة واطّلع على المصادر التاريخية.'],
    ['tree', 'شجرة العائلة', 'network', 'تعرّف إلى مصادر السجل وطريقة طلب الإضافة أو التصحيح.'],
    ['archive', 'الأرشيف والحكايات', 'archive', 'تعرّف إلى الأرشيف وكيفية إيداع صورة أو وثيقة أو رواية.']
  ]);
  collection(community, [
    ['families', 'التكافل والاستجابة الإنسانية', 'heart', 'سجّل أسرتك في بني سهيلا أو حدّث بياناتها واحتياجاتها.'],
    ['initiatives', 'المبادرات', 'heart', 'قدّم مقترحًا أو مبادرة لخدمة أبناء العائلة.'],
    ['contact', 'تواصل معنا', 'users', 'راسل الإدارة للاستفسار أو تقديم مقترح أو طلب تصحيح.']
  ]);

  var publicSearch = newView('search','البحث في الموقع');
  const searchForm=make('form',publicSearch);searchForm.className='card';
  make('p',searchForm,'ابحث في أقسام البوابة وأحدث الأخبار والمواد العامة المنشورة. لا يشمل البحث بيانات العضوية أو المراسلات أو أسماء الأفراد في الشجرة.');
  const publicQuery=field(searchForm,'كلمة البحث أو اسم القسم','public-query','search',120);publicQuery.required=true;publicQuery.minLength=2;
  const searchSubmit=make('button',searchForm,'بحث');searchSubmit.type='submit';searchSubmit.className='btn btn-gold';
  const searchStatus=make('p',searchForm);searchStatus.setAttribute('role','status');
  const searchResults=make('div',publicSearch);searchResults.className='public-search-results';
  const publicRoutes=[
    ['تاريخ العائلة','التاريخ والتوثيق والتاريخ والروايات','history'],
    ['شجرة العائلة','الأنساب والأجيال والفروع','tree'],
    ['الأرشيف والحكايات','الوثائق والصور والروايات','archive'],
    ['أخبار العائلة','الأخبار والإعلانات والتهاني والمناسبات','news'],
    ['سجل الشهداء','الشهداء والصور والسجل','martyrs'],
    ['التكافل والاستجابة الإنسانية','تسجيل إحصاء الأسر والاحتياجات العامة في بني سهيلا','families'],
    ['المبادرات','التكافل والتعاون والمقترحات','initiatives'],
    ['العضوية','التسجيل والتحقق من الشهادات','membership'],
    ['التواصل','مراسلة الإدارة وتصحيح المعلومات','contact'],
    ['الخصوصية','حماية البيانات والمعلومات','privacy']
  ];
  const publicSearchType=selectField(searchForm,'نوع المحتوى','public-search-type',{all:'كل المحتوى',sections:'أقسام البوابة',news:'الأخبار والإعلانات',heritage:'التاريخ والأرشيف'});
  const publicSearchSort=selectField(searchForm,'ترتيب النتائج','public-search-sort',{relevance:'الأكثر صلة',newest:'الأحدث أولًا'});
  const publicSearchLimit=500, publicSearchPageSize=50;
  async function scanPublishedSearch(table,fields,signal){
    if(!['family_news','family_public_content'].includes(table))throw Error('Unsupported search source');
    const rows=[];
    for(let offset=0;offset<publicSearchLimit;offset+=publicSearchPageSize){
      const q=await client().from(table).select(fields).eq('published',true)
        .order('created_at',{ascending:false}).order('id',{ascending:false})
        .range(offset,offset+publicSearchPageSize-1).abortSignal(signal);
      if(q.error)throw q.error;
      rows.push(...(q.data||[]));
      if((q.data||[]).length<publicSearchPageSize)return {rows,capped:false};
    }
    return {rows,capped:true};
  }
  searchForm.onsubmit=async e=>{
    e.preventDefault();if(searchSubmit.disabled)return;
    const terms=[...new Set(normalizeSearch(publicQuery.value).split(/\s+/).filter(Boolean))];if(!terms.length)return;
    const type=publicSearchType.value,sort=publicSearchSort.value;
    const route=location.hash, controller=new AbortController();
    const timer=setTimeout(()=>controller.abort(),15000);
    const cancel=()=>controller.abort();window.addEventListener('hashchange',cancel,{once:true});
    searchSubmit.disabled=true;searchStatus.textContent='جارٍ البحث…';searchResults.replaceChildren();searchResults.setAttribute('aria-busy','true');
    try{
      const matching=(v)=>terms.every(t=>normalizeSearch(v).includes(t));
      const found=type==='all'||type==='sections'?publicRoutes.filter(x=>matching(x[0]+' '+x[1]))
        .map(x=>({title:x[0],desc:x[1],url:x[2]==='martyrs'?'./martyrs/':x[2]==='families'?'./families/':'#'+x[2],date:''})):[];
      const requests=[];
      if(type==='all'||type==='news')requests.push(['news','family_news','id,title,body,category,created_at']);
      if(type==='all'||type==='heritage')requests.push(['heritage','family_public_content','id,section,title,body,created_at']);
      const settled=await Promise.allSettled(requests.map(([,table,fields])=>scanPublishedSearch(table,fields,controller.signal)));
      if(location.hash!==route)return;
      let partial=false,capped=false;
      settled.forEach((r,i)=>{
        if(r.status!=='fulfilled'){partial=true;return;}
        capped=capped||r.value.capped;
        for(const item of r.value.rows){
          if(!matching([item.title,item.body,item.category,sectionsCMS[item.section]].filter(Boolean).join(' ')))continue;
          const desc=String(item.body||'').slice(0,180),date=item.created_at||'';
          if(requests[i][0]==='news'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(item.id))found.push({title:item.title,desc,url:'#news/'+item.id,date});
          if(requests[i][0]==='heritage'&&Object.hasOwn(sectionsCMS,item.section))found.push({title:item.title,desc,url:'#'+item.section,date});
        }
      });
      const rank=item=>terms.reduce((n,t)=>n+(normalizeSearch(item.title).includes(t)?3:0),0);
      found.sort((a,b)=>sort==='newest'?b.date.localeCompare(a.date)||rank(b)-rank(a):rank(b)-rank(a)||b.date.localeCompare(a.date));
      const visible=found.slice(0,100);
      for(const item of visible){const card=make('article',searchResults);card.className='card';make('h3',card,item.title);make('p',card,item.desc);const link=make('a',card,'فتح القسم أو الخبر');link.href=item.url;link.className='btn btn-ghost';}
      if(!found.length)make('p',searchResults,'لا توجد نتائج مطابقة في المحتوى الذي تم فحصه. جرّب عبارة أخرى.');
      searchStatus.textContent='النتائج: '+new Intl.NumberFormat('ar-EG').format(found.length)+(found.length>100?' (أول ١٠٠ نتيجة معروضة)':'')+(partial?' — تعذر تحميل بعض المحتوى، والنتائج جزئية.':'')+(capped?' — البحث محدود بأحدث ٥٠٠ مادة لكل مصدر.':'');
    }catch(err){searchStatus.textContent='تعذر إكمال البحث. حاول مجددًا.';}finally{clearTimeout(timer);window.removeEventListener('hashchange',cancel);searchSubmit.disabled=false;searchResults.removeAttribute('aria-busy');}
  };
  const memorialEditor=newView('martyrs-admin','إدارة سجل الشهداء والصور');
  const memorialBack=make('a',memorialEditor,'العودة إلى مركز الإدارة');memorialBack.href='#admin';memorialBack.className='btn btn-ghost';
  const memorialEditorBody=make('div',memorialEditor);let memorialEditorEpoch=0;
  async function loadMemorialEditor(){
    const token=++memorialEditorEpoch;memorialEditorBody.replaceChildren();
    const status=make('p',memorialEditorBody,'جارٍ التحقق من الصلاحية…');status.setAttribute('role','status');
    try{
      const q=await client().rpc('family_is_admin');
      if(token!==memorialEditorEpoch||location.hash!=='#martyrs-admin')return;
      if(q.error||q.data!==true){status.textContent='هذه الصفحة للإدارة المعتمدة بعد التحقق الثنائي.';return;}
      await loadMemorialModule();
      if(token!==memorialEditorEpoch||location.hash!=='#martyrs-admin')return;
      memorialEditorBody.replaceChildren();window.mountMemorialAdmin(memorialEditorBody,client,true);
    }catch{if(token===memorialEditorEpoch&&location.hash==='#martyrs-admin')status.textContent='تعذر الاتصال بالخدمة. حدّث الصفحة.';}
  }
  var newsEditor = newView('news-admin', 'إدارة الأخبار'),
    newsEditorBody = make('div', newsEditor);
  const newsBack=make('a',newsEditor,'العودة إلى لوحة الإدارة');newsBack.href='#admin';newsBack.className='btn btn-ghost';newsBack.dataset.adminTarget='overview';newsEditor.insertBefore(newsBack,newsEditorBody);
  var newsLink = make('a', admin, 'إدارة الأخبار والمناسبات');
  newsLink.href = '#news-admin';
  newsLink.hidden=true;
  newsLink.className = 'btn btn-gold';
  var newsLabels = {
    news: 'خبر عائلي',
    occasion: 'مناسبة',
    announcement: 'إعلان عائلي'
  };
  var newsEpoch = 0;

  function newsPhotos(row) {
    return [...new Set([...(Array.isArray(row.image_paths) ? row.image_paths : []), row.image_path]
      .filter(p => typeof p === 'string' && p.length > 0))];
  }

  function newsCover(row) {
    const photos = newsPhotos(row);
    const covers = [...new Set(Array.isArray(row.cover_paths) ? row.cover_paths : [])]
      .filter(p => photos.includes(p)).slice(0, 3);
    return covers.length ? covers : photos.slice(0, 1);
  }

  // Only published news reaches this helper. Preserve the private bucket and its RLS.
  const photoCache = new Map();
  const signedPhotoLifetime = 900;
  async function photoURLs(paths, refresh = false) {
    const now = Date.now();
    for (const [key, entry] of photoCache) if (entry.until <= now) photoCache.delete(key);
    const unique = [...new Set(paths)];
    if (refresh) unique.forEach(path => photoCache.delete(path));
    const missing = unique.filter(path => !photoCache.has(path));
    if (missing.length) {
      const bucket = client().storage.from('family-news');
      function remember(path, url) {
        if (typeof url !== 'string' || !url) return;
        photoCache.set(path, {url, until: Date.now() + (signedPhotoLifetime - 120) * 1000});
      }
      try {
        const batch = await bucket.createSignedUrls(missing, signedPhotoLifetime);
        if (!batch.error) for (const item of batch.data || []) {
          if (missing.includes(item.path)) remember(item.path, item.signedUrl);
        }
      } catch (_) { /* Individual retry below. */ }
      // A partially failed batch must not silently discard a valid image.
      await Promise.all(missing.filter(path => !photoCache.has(path)).map(async path => {
        try {
          const single = await bucket.createSignedUrl(path, signedPhotoLifetime);
          if (!single.error) remember(path, single.data?.signedUrl);
        } catch (_) { /* Keep a visible retry control. */ }
      }));
    }
    return paths.map(path => {
      const entry = photoCache.get(path);
      return entry && entry.until > Date.now() ? entry.url : null;
    });
  }

  function showPhotoGallery(paths, title, index) {
    if (!paths.length) return;
    const d = make('dialog', document.body);
    d.className = 'photo-dialog';
    d.setAttribute('aria-label', 'معرض الصور');
    const close = make('button', d, 'إغلاق ×');
    close.className = 'btn btn-ghost';
    close.onclick = () => d.close();
    const img = make('img', d);
    img.alt = title;
    const status = make('p', d); status.setAttribute('role', 'status');
    const retry = action(d, 'إعادة تحميل الصورة', () => draw(true)); retry.hidden = true;
    const controls = make('div', d); controls.className = 'photo-controls';
    const prev = make('button', controls, 'السابق'), count = make('span', controls), next = make('button', controls, 'التالي');
    prev.className = next.className = 'btn btn-ghost';
    let request = 0;
    async function draw(refresh = false) {
      const version = ++request, path = paths[index];
      img.hidden = true; img.removeAttribute('src'); retry.hidden = true;
      status.textContent = 'جارٍ تحميل الصورة…';
      count.textContent = arabicNumber(index + 1) + ' / ' + arabicNumber(paths.length);
      prev.disabled = index === 0; next.disabled = index === paths.length - 1;
      const unavailable = () => {
        if (version !== request || !d.isConnected) return;
        img.hidden = true; retry.hidden = false; status.textContent = 'تعذر تحميل الصورة.';
      };
      img.onload = () => { if (version === request && d.isConnected) { img.hidden = false; status.textContent = ''; } };
      img.onerror = unavailable;
      try {
        const [url] = await photoURLs([path], refresh);
        if (version !== request || !d.isConnected) return;
        if (url) img.src = url; else unavailable();
      } catch (_) { unavailable(); }
    }
    prev.onclick = () => { if (index > 0) { index--; draw(); } };
    next.onclick = () => { if (index < paths.length - 1) { index++; draw(); } };
    d.addEventListener('keydown',e=>{
      if(e.key==='ArrowLeft'&&index<paths.length-1){e.preventDefault();index++;draw();}
      if(e.key==='ArrowRight'&&index>0){e.preventDefault();index--;draw();}
    });
    let x = 0;
    img.addEventListener('touchstart', e => { x = e.changedTouches[0].clientX; }, {passive:true});
    img.addEventListener('touchend', e => {
      const delta = e.changedTouches[0].clientX - x;
      if (Math.abs(delta) > 45) { index = Math.max(0, Math.min(paths.length - 1, index + (delta > 0 ? 1 : -1))); draw(); }
    }, {passive:true});
    const closeOnRoute = () => { if (d.open) d.close(); };
    window.addEventListener('hashchange', closeOnRoute);
    d.addEventListener('close', () => { request++; window.removeEventListener('hashchange', closeOnRoute); d.remove(); });
    d.showModal();
    draw();
  }

  // One eager cover per post even on slow connections; remaining photos are on demand.
  function newsGallery(parent, paths, title, cover, allPaths = paths, featured = false) {
    if (!paths.length) return;
    const g = make('div', parent); g.className = 'news-gallery' + (cover ? ' news-cover' : '');
    const primary = cover ? paths.slice(0, 1) : paths;
    const galleryPaths = allPaths;
    const items = primary.map((path, i) => {
      const tile = make('div', g); tile.className = 'news-media';
      const a = make('button', tile); a.type = 'button'; a.className = 'news-gallery-item';
      a.setAttribute('aria-label', 'فتح الصورة ' + (i + 1));
      const im = make('img', a); im.alt = title + ' — صورة ' + (i + 1);
      im.loading = 'eager'; im.fetchPriority = featured ? 'high' : cover ? 'auto' : 'low'; im.decoding = 'async'; im.hidden = true;
      a.hidden = true;
      const state = make('div', tile, 'جارٍ تحميل الصورة…'); state.className = 'news-image-state'; state.setAttribute('role', 'status');
      const retry = action(tile, 'إعادة تحميل الصورة', () => load([i], true)); retry.hidden = true;
      const item={a,im,state,retry,path,version:0,loaded:false,alternateTried:false};
      a.onclick=()=>showPhotoGallery(galleryPaths,title,galleryPaths.indexOf(item.path));
      return item;
    });
    async function load(indices, refresh = false) {
      if (!g.isConnected) return;
      const active = indices.map(i => {
        const item = items[i]; item.version++; item.retry.hidden = true; item.state.hidden = false;
        item.state.textContent = 'جارٍ تحميل الصورة…'; item.a.hidden = true; item.im.hidden = true;
        item.im.removeAttribute('src'); return {item, version:item.version};
      });
      let urls;
      try { urls = await photoURLs(active.map(x=>x.item.path), refresh); }
      catch (_) { urls = []; }
      active.forEach(({item,version},i) => {
        if (!g.isConnected || version !== item.version) return;
        const error = () => {
          if (!g.isConnected || version !== item.version) return;
          if (!refresh && urls[i]) { load([indices[i]], true); return; }
          if(cover&&!item.loaded&&!item.alternateTried){
            const alternate=galleryPaths.find(path=>path!==item.path);
            if(alternate){
              item.alternateTried=true;item.path=alternate;
              load([indices[i]],false);return;
            }
          }
          item.a.hidden = true; item.state.hidden = false; item.state.textContent = 'الصورة غير متاحة الآن.'; item.retry.hidden = false;
        };
        item.im.onload = () => {
          if (!g.isConnected || version !== item.version) return;
          item.loaded=true;item.a.hidden = false; item.im.hidden = false; item.state.hidden = true; item.retry.hidden = true;
        };
        item.im.onerror = error;
        // Do not assign a lazy image inside a hidden button: it may never request.
        item.im.loading = 'eager';
        if (urls[i]) { item.a.hidden = false; item.im.hidden = false; item.im.src = urls[i]; }
        else error();
      });
    }
    if (cover) {
      if(featured)load([0]);
      else if (typeof IntersectionObserver === 'function') {
        const requestRoute=location.hash;
        const observer=new IntersectionObserver(entries=>{
          if(entries.some(e=>e.isIntersecting)){
            observer.disconnect();window.removeEventListener('hashchange',cleanup);
            if(g.isConnected&&location.hash===requestRoute)load([0]);
          }
        },{rootMargin:'300px 0px'});
        const cleanup=()=>{observer.disconnect();};
        window.addEventListener('hashchange',cleanup,{once:true});
        observer.observe(g);
      } else load([0]);
      if (allPaths.length > 1) action(parent, 'عرض جميع الصور ('+allPaths.length+')', () => showPhotoGallery(allPaths,title,allPaths.indexOf(paths[0]))).className='btn btn-ghost sm gallery-open';
    } else {
      const button=action(parent,'عرض صور الإعلان ('+paths.length+')',()=>{g.hidden=false;button.hidden=true;load(items.map((_,i)=>i));});
      button.className='btn btn-ghost sm gallery-open';g.hidden=true;
    }
  }

  const newsPageSize = 12;
  const arabicNumber = n => new Intl.NumberFormat('ar-PS').format(n);
  const newsFields = 'id,title,body,category,image_path,image_paths,cover_paths,created_at';
  function publicNewsQuery(){
    return client().from('family_news').select(newsFields).eq('published',true);
  }
  async function fetchPublicNews(query){
    const controller=new AbortController();
    const timer=setTimeout(()=>controller.abort(),12000);
    try{return ok(await query.abortSignal(controller.signal))||[];}finally{clearTimeout(timer);}
  }
  function newsExcerpt(body, maxLength){
    const text=String(body||'').split(/\n/).map(t=>t.trim()).filter(t=>t&&!t.startsWith('بسم الله')&&!t.startsWith('﴿')).join(' ');
    const content=text||String(body||'').trim();
    if(content.length<=maxLength)return content;
    const end=content.lastIndexOf(' ',maxLength);
    return content.slice(0,end>maxLength*.7?end:maxLength).trim()+'…';
  }
  function newsTimestamp(parent,row){
    const time=make('time',parent,formatPortalTime(row.created_at));
    time.className='news-date';
    if(row.created_at&&Number.isFinite(Date.parse(row.created_at)))time.dateTime=row.created_at;
    return time;
  }
  function newsTeaser(parent,row,home){
    const teaser=make('article',parent);
    teaser.className=home?'home-news-card news-feature':'card news-feed-card';
    const copy=make('div',teaser);copy.className='news-teaser-copy';
    make('span',copy,newsLabels[row.category]||'خبر عائلي').className=home?'home-news-label':'lux-badge';
    make(home?'h3':'h2',copy,row.title);
    newsTimestamp(copy,row);
    make('p',copy,newsExcerpt(row.body,home?170:220));
    const read=make('a',copy,'قراءة '+(row.category==='announcement'?'الإعلان':'الخبر')+' كاملًا');
    read.href='#news/'+row.id;read.className='btn btn-gold';
    const photos=newsPhotos(row);
    if(photos.length){
      teaser.classList.add('has-news-media');
      const media=make('div',teaser);media.className='news-teaser-media';
      newsGallery(media,newsCover(row),row.title,true,photos,home);
    }
    return teaser;
  }
  function renderNewsDetail(feed,x){
    const back=make('a',feed,'العودة إلى جميع الأخبار');back.href='#news';back.className='btn btn-ghost news-back';
    const c=make('article',feed);c.className='card lux-news-card news-detail';
    make('span',c,newsLabels[x.category]||'خبر').className='lux-badge';
    make('h2',c,x.title).className='lux-title';
    newsTimestamp(c,x);
    const words=String(x.body||'').trim().split(/\s+/).filter(Boolean).length;
    if(words>180){
      const minutes=Math.ceil(words/180);
      const duration=minutes===2?'دقيقتان':arabicNumber(minutes)+(minutes<=10?' دقائق':' دقيقة');
      make('span',c,'مدة القراءة التقريبية · '+duration).className='news-duration';
    }
    const photos=newsPhotos(x),covers=newsCover(x);
    newsGallery(c,covers,x.title,true,photos);
    const blocks=String(x.body||'').split(/\n\s*\n/).filter(t=>t.trim());
    for(const block of blocks){
      if(block.startsWith('بسم الله الرحمن الرحيم')&&block.includes('﴿')){
        const verse=make('div',c);verse.className='lux-verse-box';
        make('p',verse,'بسم الله الرحمن الرحيم').className='lux-bismillah';
        make('blockquote',verse,block.split('\n').slice(1).join('\n')).className='lux-verse';
      }else if(block.startsWith('أعضاء المجلس\n')){
        make('h3',c,'أعضاء المجلس').className='lux-section-title';
        const ol=make('ol',c);ol.className='lux-members';
        block.split('\n').slice(1).filter(Boolean).forEach(n=>make('li',ol,n));
      }else{
        const para=make('p',c,block);para.classList.add('csp-pre-line');
      }
    }
    // Every photo is accessible, including secondary images marked as covers.
    const rest=photos.filter(path=>path!==covers[0]);
    if(rest.length){
      make('h3',c,'صور إضافية').className='lux-section-title';
      newsGallery(c,rest,x.title,false,photos);
    }
    const actions=make('div',c);actions.className='news-share-actions';
    const share=make('a',actions,'مشاركة عبر واتساب');share.className='btn btn-gold';
    share.target='_blank';share.rel='noopener noreferrer';
    // Share a public permalink only. Never include entry tokens or query parameters.
    const permalink=location.origin+location.pathname+'#news/'+x.id;
    share.href='https://wa.me/?text='+encodeURIComponent(x.title+'\n'+permalink);
    const feedback=make('p',c);feedback.className='copy-feedback';feedback.setAttribute('role','status');
    const manual=make('input',c);
    manual.type='text';manual.readOnly=true;manual.hidden=true;
    manual.dir='ltr';manual.value=permalink;manual.className='news-permalink';
    manual.setAttribute('aria-label','رابط الخبر للنسخ اليدوي');
    action(actions,'نسخ رابط الخبر',async()=>{
      try{
        await navigator.clipboard.writeText(permalink);
        feedback.textContent='تم نسخ رابط الخبر.';
        manual.hidden=true;
      }catch{
        if(!manual.isConnected)return;
        feedback.textContent='لم يسمح المتصفح بالنسخ التلقائي. انسخ الرابط المحدد أدناه.';
        manual.hidden=false;
        manual.focus();
        manual.select();
      }
    }).className='btn btn-ghost';

  }
  async function renderNewsArchive(feed,current){
    const toolbar=make('div',feed);toolbar.className='card news-archive-tools';
    mountAnnouncementAlerts(feed);
    const category=selectField(toolbar,'التصنيف','news-category',{all:'كل الأخبار',...newsLabels});
    const search=field(toolbar,'البحث في الأخبار المعروضة','news-search','search',150);search.placeholder='عنوان الخبر أو كلمة من النص';
    const reset=action(toolbar,'إعادة ضبط البحث',()=>{search.value='';if(category.value!=='all'){category.value='all';loadPage(true);}else filterCards();});
    reset.className='btn btn-ghost';
    const results=make('p',toolbar);results.setAttribute('role','status');
    const list=make('div',feed);list.className='news-archive-grid';
    const empty=make('p',feed);empty.className='news-empty';empty.hidden=true;
    const footer=make('div',feed);footer.className='news-archive-footer';
    const state=make('p',footer);state.setAttribute('role','status');
    const more=action(footer,'عرض أخبار أقدم',()=>loadPage(false));more.className='btn btn-gold';more.hidden=true;
    let offset=0,request=0,busy=false,hasMore=false,records=[],seen=new Set();
    function filterCards(){
      const terms=normalizeSearch(search.value).split(/\s+/).filter(Boolean);
      let visible=0;
      for(const record of records){
        record.el.hidden=!terms.every(term=>record.text.includes(term));
        if(!record.el.hidden)visible++;
      }
      results.textContent='المعروضة: '+arabicNumber(visible)+' من '+arabicNumber(records.length)+(hasMore?' · توجد أخبار أقدم':'');
      empty.hidden=busy||visible!==0;
      empty.textContent=records.length?'لا توجد نتائج مطابقة في الأخبار المحمّلة. غيّر البحث أو حمّل أخبارًا أقدم.':'لا توجد أخبار منشورة بهذا التصنيف.';
    }
    async function loadPage(resetList){
      if(!current()||(!resetList&&busy))return;
      if(resetList){offset=0;records=[];seen.clear();list.replaceChildren();hasMore=false;}
      const version=++request,active=()=>current()&&version===request;
      busy=true;more.disabled=true;empty.hidden=true;list.setAttribute('aria-busy','true');
      state.textContent='جارٍ تحميل الأخبار…';filterCards();
      try{
        let query=publicNewsQuery();
        if(category.value!=='all')query=query.eq('category',category.value);
        const rows=await fetchPublicNews(query.order('created_at',{ascending:false}).order('id',{ascending:false}).range(offset,offset+newsPageSize));
        if(!active())return;
        hasMore=rows.length>newsPageSize;
        const page=rows.slice(0,newsPageSize);
        for(const row of page){
          if(seen.has(row.id))continue;
          seen.add(row.id);
          const el=newsTeaser(list,row,false);
          records.push({el,text:normalizeSearch([row.title,row.body,newsLabels[row.category]].join(' '))});
        }
        offset+=page.length;
        more.hidden=!hasMore;more.textContent='عرض أخبار أقدم';
        state.textContent=hasMore?'يمكنك متابعة تصفح الأخبار الأقدم.':(records.length?'وصلت إلى نهاية الأرشيف.':'');
        delete feed.dataset.newsFailed;
      }catch{
        if(!active())return;
        feed.dataset.newsFailed='true';
        more.hidden=false;more.textContent='إعادة المحاولة';
        state.textContent='تعذر تحميل الأخبار. تحقق من الاتصال ثم أعد المحاولة.';
      }finally{
        if(active()){
          busy=false;more.disabled=false;list.removeAttribute('aria-busy');filterCards();
          if(feed.dataset.newsFailed==='true'&&!records.length)empty.hidden=true;
        }
      }
    }
    search.addEventListener('input',filterCards);
    category.addEventListener('change',()=>loadPage(true));
    await loadPage(true);
  }

  async function loadPublicNews() {
    const epoch=++newsEpoch,feed=$('#public-news-list'),home=$('#home-latest-news');
    const hash=location.hash||'#home',isHome=hash==='#home',selected=hash.startsWith('#news/')?hash.slice(6):'';
    if(!isHome&&hash!=='#news'&&!hash.startsWith('#news/'))return;
    const target=isHome?home:feed,current=()=>epoch===newsEpoch&&(location.hash||'#home')===hash;
    target.replaceChildren();target.setAttribute('aria-busy','true');delete target.dataset.newsFailed;
    try{
      if(!isHome&&hash==='#news'){await renderNewsArchive(feed,current);return;}
      if(hash.startsWith('#news/')&&!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(selected)){
        make('p',target,'رابط الخبر غير صالح.');
        const a=make('a',target,'جميع الأخبار');a.href='#news';a.className='btn btn-ghost';return;
      }
      make('p',target,'جارٍ تحميل الخبر…').className='portal-loading';
      const query=publicNewsQuery();
      const rows=await fetchPublicNews(selected?query.eq('id',selected):query.order('created_at',{ascending:false}).order('id',{ascending:false}).limit(1));
      if(!current())return;
      target.replaceChildren();
      if(!rows.length){
        make('p',target,selected?'الخبر غير متاح.':'لا أخبار منشورة حاليًا.').className='news-empty';
        if(selected){const a=make('a',target,'جميع الأخبار');a.href='#news';a.className='btn btn-ghost';}
        return;
      }
      if(isHome){
        const featured=make('div',home);featured.className='home-news-grid';
        newsTeaser(featured,rows[0],true);
      }else renderNewsDetail(feed,rows[0]);
    }catch{
      if(!current())return;
      target.replaceChildren();target.dataset.newsFailed='true';
      make('p',target,'تعذّر تحميل الأخبار. تحقّق من اتصالك بالإنترنت ثم أعد المحاولة.').className='news-empty';
      action(target,'إعادة المحاولة',loadPublicNews).className='btn btn-ghost';
    }finally{
      if(epoch===newsEpoch)target.removeAttribute('aria-busy');
    }
  }
  window.addEventListener('online',()=>{
    const hash=location.hash||'#home';
    const target=hash==='#home'?$('#home-latest-news'):hash.startsWith('#news/')?$('#public-news-list'):null;
    if(target?.dataset.newsFailed==='true')loadPublicNews();
  });

  // Public announcements only. No push subscription, member ID or private content.
  // Alerts run while the installed app or browser page is open and visible.
  const announcementAlertKey='barham-public-announcement-alert-v1';
  let alertPolling=false,alertLast='',alertTimer=null,alertBusy=false;
  try{const saved=JSON.parse(localStorage.getItem(announcementAlertKey)||'null');alertPolling=saved?.enabled===true;alertLast=typeof saved?.last==='string'?saved.last:'';}catch{}
  function saveAnnouncementPreference(){try{localStorage.setItem(announcementAlertKey,JSON.stringify({enabled:alertPolling,last:alertLast}));}catch{}}
  async function pollPublicAnnouncement(){
    if(!alertPolling||alertBusy||document.hidden||navigator.onLine===false)return;
    alertBusy=true;
    try{
      const rows=await fetchPublicNews(client().from('family_news').select('id').eq('published',true).eq('category','announcement').order('created_at',{ascending:false}).order('id',{ascending:false}).limit(1));
      const id=rows[0]?.id;
      if(!alertPolling||typeof id!=='string'||!/^[0-9a-f-]{36}$/i.test(id)||id===alertLast)return;
      const previous=alertLast;alertLast=id;saveAnnouncementPreference();
      if(!previous)return;
      document.querySelectorAll('[data-announcement-alert-status]').forEach(el=>{el.textContent='نُشر إعلان عائلي جديد. افتح الأخبار للاطلاع عليه.';});
      if('Notification' in window&&Notification.permission==='granted'&&navigator.serviceWorker){
        const registration=await navigator.serviceWorker.getRegistration();
        if(registration&&alertPolling)await registration.showNotification('آل برهم — إعلان جديد',{body:'افتح البوابة لقراءة الإعلان المنشور.',icon:'./app-icon-192.png',tag:'barham-public-announcement'});
      }
    }catch{}finally{alertBusy=false;}
  }
  function configureAnnouncementPolling(){
    clearInterval(alertTimer);alertTimer=null;
    if(alertPolling){pollPublicAnnouncement();alertTimer=setInterval(pollPublicAnnouncement,120000);}
  }
  document.addEventListener('visibilitychange',()=>{if(!document.hidden)pollPublicAnnouncement();});
  window.addEventListener('online',pollPublicAnnouncement);
  configureAnnouncementPolling();
  function mountAnnouncementAlerts(parent){
    const panel=make('div',parent);panel.className='card public-announcement-alerts';
    make('h3',panel,'تنبيهات الإعلانات العائلية');
    make('p',panel,'اختياري: إشعار عند نشر إعلان جديد أثناء فتح البوابة. لا تُرسل بيانات حسابك، ولا يعمل التنبيه عند إغلاق التطبيق.');
    const status=make('p',panel);status.setAttribute('role','status');status.dataset.announcementAlertStatus='';
    const button=action(panel,'',async()=>{
      if(alertPolling){alertPolling=false;alertLast='';saveAnnouncementPreference();configureAnnouncementPolling();draw();return;}
      alertPolling=true;alertLast='';saveAnnouncementPreference();
      try{if('Notification' in window&&Notification.permission==='default')await Notification.requestPermission();}catch{}
      configureAnnouncementPolling();draw();
    });button.className='btn btn-ghost';
    function draw(){button.textContent=alertPolling?'إيقاف التنبيهات':'تفعيل التنبيهات';button.setAttribute('aria-pressed',String(alertPolling));status.textContent=alertPolling?('Notification' in window&&Notification.permission==='granted'?'التنبيهات مفعّلة أثناء فتح البوابة.':'التنبيهات داخل البوابة فقط؛ إذن إشعارات الجهاز غير مفعّل.'):'التنبيهات غير مفعّلة.';}
    draw();
  }



  async function loadNewsEditor() {
    newsEditorBody.replaceChildren();
    try {
      if (ok(await client().rpc('family_is_admin')) !== true) {
        make('p', newsEditorBody, 'هذه الصفحة للإدارة فقط.');
        return;
      }
      const actor=recoveredSession?.user.id;
      var list = ok(await client().from('family_news').select('*').order('created_at', {
        ascending: false
      }).limit(100));
      if(location.hash!=='#news-admin'||recoveredSession?.user.id!==actor)return;

      function editor(parent, item) {
        var d = make('details', parent);
        d.className = 'card';
        d.open = !item;
        make('summary', d, item ? (item.published ? 'منشور: ' : 'مسودة: ') + item.title : 'نشر خبر جديد');
        let mounted=false;
        function mount(){
        if(mounted)return;mounted=true;
        var f = make('form', d),
          t = field(f, 'العنوان', 'title', 'text', 180),
          b = field(f, 'النص', 'body', 'textarea', 12000),
          k = selectField(f, 'التصنيف', 'kind', newsLabels),
          im = field(f, 'اختيار الصور', 'image', 'file'),
          p = field(f, 'إظهار الخبر للعامة', 'published', 'checkbox');
        im.accept = 'image/*';
        im.multiple = true;
        im.parentNode.hidden = true;
        t.required = b.required = true;
        t.value = item?.title || '';
        b.value = item?.body || '';
        k.value = item?.category || 'announcement';
        p.checked = item ? item.published : false;
        var original = item ? newsPhotos(item) : [],
          entries = original.map(path => ({
            path,
            cover: (Array.isArray(item?.cover_paths)?item.cover_paths:[]).includes(path)
          }));
        var panel = make('div', f);
        make('p', panel, 'حدد حتى ثلاث صور للواجهة. باقي الصور تظهر داخل الخبر.').className = 'note';
        var controls = make('div', panel);
        controls.className = 'row';
        var coverBtn = make('button', controls, 'إضافة صور للواجهة');
        coverBtn.type = 'button';
        coverBtn.className = 'btn btn-gold';
        var insideBtn = make('button', controls, 'إضافة صور داخل الإعلان');
        insideBtn.type = 'button';
        insideBtn.className = 'btn btn-dark';
        var mode = 'cover';
        coverBtn.onclick = () => {
          mode = 'cover';
          im.click();
        };
        insideBtn.onclick = () => {
          mode = 'inside';
          im.click();
        };
        make('p', panel, 'يمكنك الضغط على زر الإضافة مرة أخرى لاختيار صورة جديدة دون فقد الصور السابقة.')
          .className = 'note';
        var status = make('p', panel),
          grid = make('div', panel);
        grid.className = 'news-edit-grid';
        var saving = false;

        function draw() {
          grid.replaceChildren();
          status.textContent = 'الصور: ' + entries.length + ' / 20 — الواجهة: ' + entries.filter(e => e.cover)
            .length + ' / 3';
          entries.forEach((entry, i) => {
            var c = make('div', grid);
            c.className = 'news-edit-photo';
            var img = make('img', c);
            img.alt = 'صورة ' + (i + 1);
            img.loading = 'lazy';
            img.decoding = 'async';
            if (entry.file) img.src = entry.preview;
            else if (d.open) {
              const retry=action(c,'تحميل الصورة مجددًا',preview);retry.hidden=true;
              function preview(){
                retry.hidden=true;
                client().storage.from('family-news').createSignedUrl(entry.path, 900).then(z => {
                  if(!img.isConnected)return;
                  if(z.error||!z.data?.signedUrl){retry.hidden=false;return;}
                  img.onerror=()=>{retry.hidden=false;};img.src=z.data.signedUrl;
                }).catch(()=>{if(img.isConnected)retry.hidden=false;});
              }
              preview();
            }
            var l = make('label', c),
              check = make('input', l);
            check.type = 'checkbox';
            check.checked = entry.cover;
            make('span', l, ' عرض في الواجهة');
            check.onchange = () => {
              if (saving) {
                check.checked = entry.cover;
                return;
              }
              if (check.checked && entries.filter(e => e.cover).length >= 3) {
                check.checked = false;
                alert('يمكن اختيار ثلاث صور للواجهة كحد أقصى.');
                return;
              }
              entry.cover = check.checked;
              status.textContent = 'الصور: ' + entries.length + ' / 20 — الواجهة: ' + entries.filter(e => e
                .cover).length + ' / 3';
            };
            var del = make('button', c, 'إزالة');
            del.type = 'button';
            del.className = 'btn btn-ghost';
            del.onclick = () => {
              if (saving) return;
              if (entry.preview) URL.revokeObjectURL(entry.preview);
              entries = entries.filter(e => e !== entry);
              draw();
            };
          });
        }
        im.onchange = async () => {
          var files = Array.from(im.files),
            target = mode;
          im.value = '';
          if (saving || !files.length) return;
          coverBtn.disabled = insideBtn.disabled = true;
          try {
            for (const file of files) {
              if (entries.length >= 20) {
                alert('وصلت إلى الحد الأقصى: 20 صورة.');
                break;
              }
              if (target === 'cover' && entries.filter(e => e.cover).length >= 3) {
                alert('اكتملت صور الواجهة؛ استخدم زر إضافة صور داخل الإعلان.');
                break;
              }
              var prepared;
              try {
                prepared = await cleanImage(file, 5242880);
              } catch (e) {
                alert('تعذر قراءة الصورة: ' + file.name);
                continue;
              }
              entries.push({
                file: prepared,
                preview: URL.createObjectURL(prepared),
                cover: target === 'cover'
              });
              draw();
            }
          } finally {
            coverBtn.disabled = insideBtn.disabled = false;
          }
        };
        draw();
        formAction(f, 'حفظ الخبر', async () => {
          if (saving || coverBtn.disabled) throw Error('انتظر تجهيز الصور');
          saving = true;
          im.disabled = coverBtn.disabled = insideBtn.disabled = true;
          var uploaded = [];
          try {
            var paths = [],
              covers = [],
              total = entries.filter(e => e.file).length;
            status.textContent = 'جارٍ رفع ' + total + ' صور…';
            for (const entry of entries) {
              var path = entry.path;
              if (entry.file) {
                path = crypto.randomUUID() + '.' + ({
                  'image/jpeg': 'jpg',
                  'image/png': 'png',
                  'image/webp': 'webp'
                } [entry.file.type]);
                ok(await client().storage.from('family-news').upload(path, entry.file, {
                  contentType: entry.file.type,
                  upsert: false
                }));
                uploaded.push(path);
                status.textContent = 'تم رفع ' + uploaded.length + ' من ' + total + ' صور';
              }
              paths.push(path);
              if (entry.cover) covers.push(path);
            }
            var data = {
              title: t.value.trim(),
              body: b.value.trim(),
              category: k.value,
              image_path: paths[0] || null,
              image_paths: paths,
              cover_paths: covers,
              published: p.checked
            };
            if (item) ok(await client().from('family_news').update({
              ...data,
              updated_at: new Date().toISOString()
            }).eq('id', item.id).select('id').single());
            else ok(await client().from('family_news').insert(data).select('id').single());
          } catch (e) {
            if (uploaded.length) await client().storage.from('family-news').remove(uploaded);
            throw e;
          } finally {
            saving = false;
            im.disabled = coverBtn.disabled = insideBtn.disabled = false;
          }
          entries.forEach(e => {
            if (e.preview) URL.revokeObjectURL(e.preview);
          });
          await loadNewsEditor();
          loadPublicNews();
        });
        }
        if(d.open)mount();
        d.addEventListener('toggle',()=>{if(d.open)mount();});
      }
      editor(newsEditorBody, null);
      const heading=make('h2',newsEditorBody,'الأخبار والإعلانات المحفوظة');
      const filter=make('div',newsEditorBody);filter.className='card news-editor-filter';
      const records=[];
      list.forEach(x => {
        editor(newsEditorBody, x);
        records.push({el:newsEditorBody.lastElementChild,text:[x.title,newsLabels[x.category],x.published?'منشور':'مسودة'].join(' ')});
      });
      attachSearch(filter,'بحث في الإعلانات المحفوظة',records);
      if(!list.length)make('p',newsEditorBody,'لا توجد أخبار محفوظة بعد.');
    } catch (e) {
      make('p', newsEditorBody, 'تعذر تحميل إدارة الأخبار. تحقق من الاتصال والصلاحية.');
    }
  }


  // Private correspondence: uses the existing verified session, MFA and RLS.
  const mailDepartments = {info:'الاستفسارات العامة',admin:'إدارة الموقع',contact:'التواصل والمقترحات',support:'الدعم الفني'};
  const mailStatuses = {new:'جديدة',read:'مقروءة',answered:'تم الرد',closed:'مغلقة'};
  const mailMember = newView('correspondence','مركز المراسلات');
  const mailAdmin = newView('correspondence-admin','إدارة المراسلات');
  let mailEpoch = 0;
  function clearMail(){
    mailEpoch++;
    for(const host of [mailMember,mailAdmin]){
      host.querySelectorAll('.mail-private').forEach(el=>el.remove());
    }
  }
  window.addEventListener('hashchange',clearMail);
  async function loadMail(isAdmin){
    clearMail();
    const routeName=isAdmin?'#correspondence-admin':'#correspondence';
    const actor=recoveredSession?.user.id, epoch=mailEpoch;
    const current=()=>location.hash===routeName && mailEpoch===epoch && !!actor && recoveredSession?.user.id===actor;
    if(!current())return;
    const root=make('div',isAdmin?mailAdmin:mailMember);
    root.className='mail-private';
    const back=make('a',root,isAdmin?'العودة إلى لوحة الإدارة':'العودة إلى حسابي');
    back.href=isAdmin?'#admin':'#account';back.className='btn btn-ghost';if(isAdmin)back.dataset.adminTarget='overview';
    const notice=make('p',root,'جارٍ التحقق من الصلاحية…');notice.setAttribute('role','status');
    try{
      if(isAdmin){
        const allowed=ok(await client().rpc('family_is_admin'));
        if(!current())return;
        if(allowed!==true){notice.textContent='هذه الصفحة للمشرف المخوّل بعد التحقق الثنائي فقط.';return;}
      }else{
        const membership=ok(await client().from('member_applications').select('status').eq('auth_user_id',actor).maybeSingle());
        if(!current())return;
        if(membership?.status!=='approved'){notice.textContent='إرسال المراسلات متاح للأعضاء المعتمدين فقط.';return;}
      }
      notice.textContent=isAdmin?'الرسائل الواردة من الأعضاء. اختر القسم والحالة لمتابعة المراسلات.':'راسل الأقسام الأربعة وتابع الردود هنا. هذه مراسلات داخل الموقع وليست بريدًا إلكترونيًا خارجيًا.';
      let folder='all';
      if(!isAdmin){
        const card=make('details',root);card.className='card mail-compose';
        make('summary',card,'＋ إنشاء رسالة جديدة');
        const f=make('form',card);
        const dep=selectField(f,'القسم','department',mailDepartments);
        const subj=field(f,'الموضوع','subject','text',150);subj.required=true;subj.minLength=3;
        const body=field(f,'نص الرسالة','body','textarea',4000);body.required=true;body.minLength=10;body.rows=5;
        make('p',f,'ستُحفظ الرسالة لدى الإدارة. الحد الوقائي: ٣ رسائل في الدقيقة و١٠ رسائل خلال ٢٤ ساعة. لا ترسل كلمات المرور أو البيانات المالية.');
        const send=make('button',f,'إرسال الرسالة');send.type='submit';send.className='btn btn-gold';
        const msg=make('p',f);msg.setAttribute('role','status');
        f.addEventListener('submit',async e=>{
          e.preventDefault();
          if(!current()||send.disabled)return;
          const subject=subj.value.trim(),message=body.value.trim();
          if(subject.length<3||message.length<10){msg.textContent='أدخل موضوعًا من ٣ أحرف ورسالة من ١٠ أحرف على الأقل.';return;}
          send.disabled=true;msg.textContent='جارٍ الإرسال…';
          try{
            ok(await client().from('family_correspondence').insert({department:dep.value,subject,body:message}));
            if(current()){f.reset();msg.textContent='تم إرسال الرسالة بنجاح. تابع الرد في الصادر.';folder='all';status.value='all';department.value='all';search.value='';markFolder();await refresh(true);}
          }catch(err){if(current())msg.textContent=err?.code==='PT429'?'وصلت للحد الوقائي للمراسلات. أعد المحاولة لاحقًا.':'تعذر الإرسال. تحقق من الاتصال وصلاحية العضوية.';}
          finally{if(current())send.disabled=false;}
        });
      }
      const inbox=make('div',root);inbox.className='card';
      make('h2',inbox,isAdmin?'صناديق الإدارة':'صناديق المراسلات');
      const folders=make('div',inbox);folders.className='mail-folders';folders.setAttribute('role','group');folders.setAttribute('aria-label','صندوق المراسلات');
      const folderDefs=isAdmin?[['all','كل الوارد'],['new','الجديدة'],['read','قيد المتابعة'],['answered','الردود المرسلة'],['closed','المغلقة']]:[['all','الصادر'],['replies','ردود الإدارة'],['waiting','بانتظار الرد'],['closed','المغلقة']];
      const folderButtons=new Map();
      function markFolder(){for(const [k,b] of folderButtons)b.setAttribute('aria-pressed',String(k===folder));}
      for(const [key,label] of folderDefs){
        const b=action(folders,label,()=>{folder=key;status.value='all';markFolder();refresh(true);});b.className='btn btn-ghost sm';folderButtons.set(key,b);
      }
      markFolder();
      const filters=make('div',inbox);filters.className='dashboard-filter';
      const department=selectField(filters,'القسم','mail-filter',{all:'كل الأقسام',...mailDepartments});
      const status=selectField(filters,'الحالة','mail-status',{all:'كل الحالات',...mailStatuses});
      const search=field(filters,'بحث في الصفحة الحالية','mail-search','search',150);
      search.placeholder='الموضوع أو نص الرسالة';
      const clearFilter=action(filters,'إعادة ضبط البحث',()=>{
        search.value='';department.value=status.value='all';folder='all';markFolder();refresh(true);
      });clearFilter.className='btn btn-ghost';
      const list=make('div',inbox);list.className='mail-records';
      const filtered=make('p',inbox);filtered.className='mail-filter-result';filtered.setAttribute('role','status');
      search.oninput=()=>{
        const terms=normalizeSearch(search.value).split(/\s+/).filter(Boolean);let count=0;
        for(const row of list.children){row.hidden=!terms.every(term=>normalizeSearch(row.dataset.search||'').includes(term));if(!row.hidden)count++;}
        filtered.textContent=terms.length?(count?'نتائج البحث في هذه الصفحة: '+arabicNumber(count):'لا توجد نتائج مطابقة في الصفحة الحالية. جرّب مسح التصفية أو الصفحة التالية.'):'';
      };
      const state=make('p',inbox);state.setAttribute('role','status');
      const operation=make('p',inbox);operation.setAttribute('role','status');operation.className='mail-operation';
      const actions=make('div',inbox);actions.className='row';
      const refreshButton=action(actions,'تحديث الرسائل',()=>refresh(true));
      const prev=action(actions,'السابق',()=>{if(offset>=20){offset-=20;refresh(false);}});
      const next=action(actions,'التالي',()=>{offset+=20;refresh(false);});
      let offset=0,seq=0;
      department.onchange=()=>refresh(true);
      status.onchange=()=>{folder='all';markFolder();refresh(true);};
      async function refresh(reset){
        if(!current())return;
        if(reset)offset=0;
        const version=++seq, active=()=>current()&&version===seq;
        list.replaceChildren();filtered.textContent='';state.textContent='جارٍ تحميل المراسلات…';
        list.setAttribute('aria-busy','true');prev.disabled=next.disabled=refreshButton.disabled=true;
        try{
          let q=client().from('family_correspondence').select('id,department,subject,body,reply,status,created_at',{count:'exact'});
          if(!isAdmin)q=q.eq('user_id',actor);
          if(department.value!=='all')q=q.eq('department',department.value);
          if(folder==='replies')q=q.not('reply','is',null);
          else if(folder==='waiting')q=q.is('reply',null).neq('status','closed');
          else if(folder==='answered')q=q.not('reply','is',null);
          else if(folder!=='all')q=q.eq('status',folder);
          if(status.value!=='all')q=q.eq('status',status.value);
          const result=await q.order('created_at',{ascending:false}).order('id',{ascending:false}).range(offset,offset+19);
          const rows=ok(result)||[];
          if(!active())return;
          state.textContent=rows.length?'عرض '+arabicNumber(offset+1)+'–'+arabicNumber(offset+rows.length)+' من '+arabicNumber(result.count??rows.length):'لا توجد مراسلات مطابقة.';
          prev.disabled=offset===0;next.disabled=result.count===null?rows.length<20:offset+rows.length>=result.count;
          for(const item of rows){
            const entry=make('details',list);entry.className='card dashboard-record mail-record';
            entry.dataset.search=[item.subject,item.body,item.reply,mailDepartments[item.department],mailStatuses[item.status]].filter(Boolean).join(' ');
            const summary=make('summary',entry);
            const summaryCopy=make('span',summary);summaryCopy.className='mail-summary-copy';
            make('strong',summaryCopy,item.subject);
            make('small',summaryCopy,mailDepartments[item.department]||'قسم غير محدد');
            const badge=make('span',summary,mailStatuses[item.status]||'—');badge.className='dashboard-state';badge.dataset.mailStatus=item.status;
            const article=make('div',entry);article.className='dashboard-record-body';
            make('span',article,mailDepartments[item.department]||'قسم غير محدد').className='eyebrow';
            make('p',article,formatPortalTime(item.created_at));
            const body=make('p',article,item.body);body.classList.add('csp-pre-wrap','csp-wrap-anywhere');
            if(!isAdmin){
              make('h4',article,'رد الإدارة');
              const reply=make('p',article,item.reply||'بانتظار الرد');reply.classList.add('csp-pre-wrap','csp-wrap-anywhere');
              continue;
            }
            const form=make('form',article);
            const reply=field(form,'رد الإدارة','reply','textarea',4000);reply.value=item.reply||'';reply.rows=4;
            const statusEdit=selectField(form,'تغيير الحالة','status',mailStatuses);statusEdit.value=item.status;
            const save=make('button',form,'حفظ الرد والحالة');save.type='submit';save.className='btn btn-gold';
            const feedback=make('p',form);feedback.setAttribute('role','status');
            form.addEventListener('submit',async e=>{
              e.preventDefault();if(!active()||save.disabled)return;
              const answer=reply.value.trim();
              if(statusEdit.value==='answered'&&!answer){feedback.textContent='اكتب الرد قبل تحديد حالة تم الرد.';return;}
              save.disabled=true;
              try{
                const updated=ok(await client().from('family_correspondence').update({reply:answer||null,status:answer&&['new','read'].includes(statusEdit.value)?'answered':statusEdit.value}).eq('id',item.id).select('id').single());
                if(!updated?.id)throw Error('Update rejected');
                if(active()){operation.textContent='تم حفظ الرد والحالة بنجاح.';await refresh(false);}
              }catch{if(active())feedback.textContent='تعذر الحفظ. تحقق من الاتصال وصلاحية الإدارة.';}
              finally{if(active())save.disabled=false;}
            });
          }
          search.oninput();
        }catch{if(active())state.textContent='تعذر تحميل المراسلات. أعد المحاولة.';}
        finally{if(active()){refreshButton.disabled=false;list.removeAttribute('aria-busy');}}
      }
      await refresh(true);
    }catch{if(current()){notice.textContent='تعذر التحقق من الصلاحية أو الاتصال.';action(root,'إعادة المحاولة',()=>guardPrivate(()=>loadMail(isAdmin))).className='btn btn-ghost';}}
  }

  function extraRoute() {
    var nh = location.hash;
    if (['#correspondence','#correspondence-admin'].includes(nh)) {
      if(authReady) guardPrivate(()=>loadMail(nh==='#correspondence-admin'));
      return;
    }
    if (['#account', '#admin', '#member-hub', '#member-services-admin', '#news-admin', '#martyrs-admin', '#certificate', '#mfa',
        '#security'
      ].includes(nh) && !authReady) return;
    if (nh === '#mfa') {
      loadMfa();
      return;
    }
    if (nh === '#security') {
      guardPrivate(loadSecurity);
      return;
    }
    if (nh === '' || nh === '#home' || nh === '#news' || nh.startsWith('#news/')) loadPublicNews();
    if (nh === '#news-admin') guardPrivate(loadNewsEditor);
    if (nh === '#martyrs-admin') guardPrivate(loadMemorialEditor);
    if (['#history','#tree','#archive'].includes(nh))renderPublicCMS().catch(()=>{});
    if (location.hash === '#reset') showReset();
    var hash = location.hash.slice(1);
    if (hash === 'admin') guardPrivate(loadAdmin);
    if (hash === 'member-hub') guardPrivate(loadHub);
    if (hash === 'member-services-admin') guardPrivate(loadServicesAdmin);
    if (hash === 'certificate') guardPrivate(loadCertificate);
    if (hash === 'verify' || hash.startsWith('verify/')) {
      if (hash.startsWith('verify/')) {
        tokenInput.value = hash.slice(7);
        verifyToken(tokenInput.value);
      } else verifyBody.textContent = 'امسح رمز QR أو أدخل رمز التحقق.';
    }
  }
  window.addEventListener('hashchange', extraRoute);
  // Only provider-verified recovery sessions can update a password. OTP sessions stay in memory.
  function createPasswordRecovery(auth, screen, valid) {
    let verifiedId = null, verifiedUntil = 0, expectedAccount = null, revision = 0;
    function normalizeCode(value) {
      return String(value).trim().replace(/[٠-٩۰-۹]/g,c=>String(c.charCodeAt(0)-(c.charCodeAt(0)>=0x6f0?0x6f0:0x660)));
    }
    function failure(message){throw Error(message);}
    function check(result,message){if(result.error)failure(message);return result.data;}
    const canonicalEmail=value=>String(value||'').trim().toLowerCase();
    function resetProof(){verifiedId=null;verifiedUntil=0;revision++;}
    function enforceEmail(email){if(expectedAccount&&canonicalEmail(email)!==expectedAccount.email)failure('يجب استخدام البريد المسجل في حساب عضويتك.');}
    function requireCurrent(version){if(version!==revision)failure('انتهت عملية الاستعادة. ابدأ من جديد.');}
    return Object.freeze({
      bindAccount(account){resetProof();expectedAccount=account?{id:account.id,email:canonicalEmail(account.email)}:null;},
      async request(email,options) {
        resetProof();enforceEmail(email);
        const version=revision;
        check(await auth.resetPasswordForEmail(email,options),'تعذر إرسال رسالة الاستعادة. تحقق من الاتصال أو حاول لاحقًا.');
        requireCurrent(version);
      },
      async verify(email,value) {
        resetProof();enforceEmail(email);
        const version=revision;
        const token=normalizeCode(value);
        if(!/^\d{6,8}$/.test(token))failure('أدخل الرمز الرقمي كما ورد في رسالة البريد.');
        const data=check(await auth.verifyOtp({email,token,type:'recovery'}),'الرمز غير صحيح أو انتهت صلاحيته. اطلب رمزًا جديدًا عند الحاجة.');
        const user=data?.user||data?.session?.user;
        requireCurrent(version);
        if(!user?.id||data?.session?.user?.id!==user.id||canonicalEmail(user.email)!==canonicalEmail(email)|| (expectedAccount&&user.id!==expectedAccount.id))failure('تعذر التحقق من الحساب.');
        verifiedId=user.id;verifiedUntil=Date.now()+600000;
      },
      acceptLink(session) {
        resetProof();
        const user=session?.user;
        if(!user?.id||(expectedAccount&&(user.id!==expectedAccount.id||canonicalEmail(user.email)!==expectedAccount.email)))return false;
        verifiedId=user.id;verifiedUntil=Date.now()+600000;
        return true;
      },
      clear(){resetProof();},
      async save(password,confirmation) {
        const uid=verifiedId,version=revision;
        if(!uid)failure('تحقق من رمز البريد أولًا.');
        if(Date.now()>=verifiedUntil){resetProof();failure('انتهت مهلة تغيير كلمة المرور. اطلب رمزًا جديدًا.');}
        if(!valid(password))failure('اختر كلمة مرور من ١٥ إلى ١٢٨ حرفًا.');
        if(password!==confirmation)failure('كلمتا المرور غير متطابقتين.');
        const leak=await screen(password);if(leak)failure(leak);
        const session=check(await auth.getSession(),'انتهت جلسة الاستعادة. اطلب رمزًا جديدًا.')?.session;
        const user=check(await auth.getUser(),'تعذر التحقق من جلسة الاستعادة.')?.user;
        requireCurrent(version);
        if(verifiedId!==uid||Date.now()>=verifiedUntil||session?.user?.id!==uid||user?.id!==uid||(expectedAccount&&canonicalEmail(user.email)!==expectedAccount.email))failure('انتهت جلسة الاستعادة. اطلب رمزًا جديدًا.');
        const result=await auth.updateUser({password});
        if(result.error)failure('تعذر تغيير كلمة المرور. قد يلزم رمز جديد أو تحقق إضافي.');
        resetProof();
        return uid;
      }
    });
  }

  var reset = newView('reset', 'استعادة كلمة المرور'),
    resetBox = make('div', reset);
  resetBox.className = 'card recovery-panel';
  const resetSteps=make('ol',resetBox);resetSteps.className='recovery-steps';
  const stepLabels=['البريد الإلكتروني','رمز التحقق','كلمة المرور الجديدة'];
  stepLabels.forEach((label,i)=>{const li=make('li',resetSteps);make('b',li,String(i+1).replace(/[1-3]/g,n=>'١٢٣'[Number(n)-1]));make('span',li,label);});
  var resetMsg = make('p', resetBox);
  resetMsg.setAttribute('role','status');resetMsg.setAttribute('aria-live','polite');resetMsg.className='recovery-message';
  var resetForm = make('form', resetBox),
    resetInput = field(resetForm, 'البريد الإلكتروني المسجل في العضوية', 'email', 'email', 254);
  resetForm.id='recovery-email-form';resetInput.required=true;resetInput.autocomplete='email';resetInput.dir='ltr';
  const sendCode=make('button',resetForm,'إرسال رمز الاستعادة');sendCode.type='submit';sendCode.className='btn btn-gold';
  const haveCode=action(resetForm,'لدي رمز بالفعل',()=>{if(recoveryBusy||recoveryIdentityPending||!recoveryIdentityReady||!resetInput.reportValidity())return;startCode();});
  haveCode.className='btn btn-ghost';
  var codeForm=make('form',resetBox);codeForm.id='recovery-code-form';
  const codeEmail=make('p',codeForm);codeEmail.className='recovery-email-label';
  const codeInput=field(codeForm,'رمز التحقق الوارد بالبريد','code','text',8);
  codeInput.required=true;codeInput.inputMode='numeric';codeInput.autocomplete='one-time-code';codeInput.dir='ltr';codeInput.placeholder='••••••';
  const verifyCode=make('button',codeForm,'تأكيد الرمز');verifyCode.type='submit';verifyCode.className='btn btn-gold';
  const resendCode=action(codeForm,'العودة إلى طلب الرمز',()=>{
    if(recoveryBusy)return;
    codeInput.value='';
    setRecoveryStep(1,remainingSeconds() ? waitMessage() : 'راجع البريد ثم اضغط على «إرسال رمز الاستعادة» لطلب رسالة جديدة.');
    resetMsg.tabIndex=-1;
    resetMsg.focus();
  });
  function remainingSeconds(){return Math.max(0,Math.ceil((recoverySentAt+60000-Date.now())/1000));}
  function waitMessage(){return 'المدة المتبقية عند عرض هذه الرسالة: '+remainingSeconds().toLocaleString('ar-EG')+' ثانية. إذا وصلك الرمز، اختر «لدي رمز بالفعل».';}
  resendCode.className='btn btn-ghost';
  var changeForm = make('form', resetBox),
    newPass = field(changeForm, 'كلمة المرور الجديدة', 'password', 'password', 128);
  changeForm.id='recovery-password-form';newPass.required=true;newPass.minLength=15;newPass.autocomplete='new-password';
  const confirmPass=field(changeForm,'تأكيد كلمة المرور الجديدة','confirmation','password',128);
  confirmPass.required=true;confirmPass.minLength=15;confirmPass.autocomplete='new-password';
  make('p',changeForm,'اختر كلمة مرور قوية من ١٥ حرفًا على الأقل.').className='recovery-hint';
  const savePass=make('button',changeForm,'حفظ كلمة المرور الجديدة');savePass.type='submit';savePass.className='btn btn-gold';
  const doneLink=make('a',resetBox,'العودة إلى تسجيل الدخول');doneLink.href='#login';doneLink.className='btn btn-ghost';
  const retryRecovery=action(resetBox,'إعادة التحقق من جلسة الحساب',()=>showReset());retryRecovery.className='btn btn-ghost';retryRecovery.hidden=true;
  const help=make('p',resetBox,'لم تصلك الرسالة؟ افحص البريد غير المرغوب فيه. لا تشارك رمزك مع أي شخص.');
  help.className='recovery-hint';
  let recoveryClient=null, recoveryFlow=null, recoveryStep=1, recoveryEmail='', recoveryBusy=false, recoveryLinkMode=false, recoverySentAt=0, recoveryAccount=null;
  let recoveryEpoch=0, recoveryIdentityPending=false, recoveryIdentityReady=false;
  function bindRecoveryAccount(account){
    recoveryAccount=account?{id:account.id,email:account.email}:null;
    resetInput.readOnly=Boolean(recoveryAccount);
    if(recoveryAccount)resetInput.value=recoveryAccount.email;
    recoveryFlow?.bindAccount(recoveryAccount);
  }
  async function assertRecoveryOwner(){
    if(!recoveryAccount)return;
    const result=await client().auth.getUser();
    const user=result.data?.user;
    if(result.error||!user?.email_confirmed_at||user.id!==recoveryAccount.id||String(user.email).toLowerCase()!==String(recoveryAccount.email).toLowerCase())throw Error('تغيرت جلسة العضوية. أعد فتح صفحة الاستعادة.');
  }
  function selectedRecoveryEmail(){
    if(recoveryIdentityPending||!recoveryIdentityReady)throw Error('يلزم التحقق من جلسة الحساب أولًا. أعد فتح الصفحة.');
    return recoveryAccount?recoveryAccount.email:resetInput.value.trim();
  }
  function discardRecovery(){
    recoveryEpoch++;recoveryIdentityPending=false;recoveryFlow?.clear();recoveryFlow=null;recoveryClient=null;recoveryLinkMode=false;recoveryEmail='';codeEmail.textContent='';codeForm.reset();changeForm.reset();
  }
  function otpAuth(){
    if(!recoveryClient)recoveryClient=window.supabase.createClient('https://vfxxghfmkmgdqrczeowx.supabase.co','sb_publishable_-LW-iVjvk4hmvdzcR9jgYw_my4buOkw',{global:{fetch:window.FAMILY_SECURITY_CONFIG.apiFetch},auth:{persistSession:false,autoRefreshToken:false,detectSessionInUrl:false,storageKey:'family-password-recovery'}});
    return recoveryClient.auth;
  }
  function otpFlow(){if(!recoveryFlow){recoveryFlow=createPasswordRecovery(otpAuth(),requirePasswordScreen,validNewPassword);recoveryFlow.bindAccount(recoveryAccount);}return recoveryFlow;}
  function setRecoveryStep(step,message){
    recoveryStep=step;retryRecovery.hidden=true;resetForm.hidden=step!==1;codeForm.hidden=step!==2;changeForm.hidden=step!==3;doneLink.hidden=step!==4;
    [...resetSteps.children].forEach((li,i)=>{if(i===step-1)li.setAttribute('aria-current','step');else li.removeAttribute('aria-current');});
    if(message)resetMsg.textContent=message;
    if(step===1){sendCode.disabled=haveCode.disabled=!recoveryIdentityReady;if(location.hash==='#reset')window.familyCaptcha.prepare(resetForm).catch(()=>{});}
  }
  function startCode(requested=false){
    recoveryEmail=selectedRecoveryEmail();codeEmail.textContent='البريد: '+recoveryEmail;codeInput.value='';
    setRecoveryStep(2,requested ? 'إذا كان البريد مسجلاً لدينا، فستصلك رسالة قريبًا. أدخل رمز الاستعادة منها، أو استخدم رابط الاستعادة إن ورد فيها.' : 'أدخل آخر رمز وصل إلى بريدك. لم نطلب إرسال رسالة جديدة.');
    codeInput.focus();
  }
  function bindRecovery(form,button,handler){
    form.addEventListener('submit',async e=>{
      e.preventDefault();if(recoveryBusy)return;
      if(navigator.onLine===false){resetMsg.textContent='انقطع الاتصال بالإنترنت. أعد الاتصال ثم حاول مجددًا.';return;}
      recoveryBusy=true;button.disabled=true;
      try{await handler();}catch(err){resetMsg.textContent=err?.message&&/[\u0600-\u06ff]/.test(err.message)?err.message:'تعذر إتمام العملية. تحقق من الاتصال وحاول مجددًا.';}
      finally{recoveryBusy=false;button.disabled=false;}
    });
  }
  bindRecovery(resetForm,sendCode,async()=>{
    if(remainingSeconds())throw Error(waitMessage());
    const targetEmail=selectedRecoveryEmail(),version=recoveryEpoch;
    try{
      await assertRecoveryOwner();
      const mailReady=await authEmailAvailable();
      if (!mailReady) throw Error(mailReady===false ? authMailMaintenance : mailCheckFailed);
      await otpFlow().request(targetEmail,{redirectTo:location.origin+location.pathname+'?page=reset',captchaToken:await window.familyCaptcha.token(resetForm)});
      if(version!==recoveryEpoch||location.hash!=='#reset')return;
      recoverySentAt=Date.now();recoveryLinkMode=false;resetInput.value=targetEmail;startCode(true);
    }finally{window.familyCaptcha.reset(resetForm);}
  });
  bindRecovery(codeForm,verifyCode,async()=>{
    const version=recoveryEpoch;
    await assertRecoveryOwner();
    await otpFlow().verify(recoveryEmail,codeInput.value);
    if(version!==recoveryEpoch||location.hash!=='#reset')return;
    codeForm.reset();recoveryLinkMode=false;setRecoveryStep(3,'تم التحقق من الرمز. اختر كلمة مرور جديدة.');newPass.focus();
  });
  bindRecovery(changeForm,savePass,async()=>{
    if(recoveryStep!==3||!recoveryFlow)throw Error('تحقق من البريد أولًا.');
    await assertRecoveryOwner();
    const uid=await recoveryFlow.save(newPass.value,confirmPass.value);
    changeForm.reset();
    const auth=recoveryLinkMode?client().auth:otpAuth();
    let logoutWarning=false;
    try{const result=await auth.signOut({scope:'global'});logoutWarning=Boolean(result.error);}catch{logoutWarning=true;}
    if(!recoveryLinkMode){
      try{const current=await client().auth.getSession();if(current.data?.session?.user?.id===uid){const result=await client().auth.signOut({scope:'local'});logoutWarning=logoutWarning||Boolean(result.error);}}catch{logoutWarning=true;}
    }
    recoveryFlow=null;recoveryClient=null;recoveryEmail='';resetInput.value='';codeEmail.textContent='';codeForm.reset();
    setRecoveryStep(4,logoutWarning?'تم تغيير كلمة المرور. تعذر تأكيد إنهاء جميع الجلسات؛ سجّل خروجك من الأجهزة المشتركة.':'تم تغيير كلمة المرور بنجاح. سجّل الدخول باستخدام كلمة المرور الجديدة.');
  });
  function prepareCaptcha() {
    const routes = {'#register': $('#regForm'), '#login': $('#logForm'), '#reset': resetForm};
    const form = routes[location.hash];
    if (form && !form.hidden) window.familyCaptcha.prepare(form).catch(() => {});
  }
  window.addEventListener('hashchange', prepareCaptcha);
  setRecoveryStep(1,'أدخل بريد حسابك لاستعادة كلمة المرور.');
  prepareCaptcha();
  async function showReset() {
    if(recoveryStep!==1||recoveryIdentityPending)return;
    const version=recoveryEpoch;
    recoveryIdentityPending=true;recoveryIdentityReady=false;retryRecovery.hidden=true;sendCode.disabled=haveCode.disabled=true;
    try{
      if(!window.supabase)throw Error();
      const session=await client().auth.getSession();
      if(session.error)throw session.error;
      if(version!==recoveryEpoch||location.hash!=='#reset'||recoveryStep!==1)return;
      if(session.data.session){
        const result=await client().auth.getUser();
        if(result.error||!result.data.user?.email||!result.data.user.email_confirmed_at||result.data.user.id!==session.data.session.user.id)throw Error();
        if(version!==recoveryEpoch||location.hash!=='#reset'||recoveryStep!==1)return;
        bindRecoveryAccount(result.data.user);
        resetMsg.textContent='سيُرسل الرمز إلى بريد حساب عضويتك المؤكد فقط. لا يمكن تغييره هنا.';
      }else{
        bindRecoveryAccount(null);
        resetMsg.textContent='أدخل البريد الإلكتروني المسجل في حساب عضويتك.';
      }
      recoveryIdentityReady=true;
    }catch{if(version===recoveryEpoch&&location.hash==='#reset'){resetMsg.textContent='تعذر التحقق من جلسة الحساب. تحقق من الاتصال ثم أعد المحاولة.';retryRecovery.hidden=false;}}
    finally{if(version===recoveryEpoch){recoveryIdentityPending=false;if(location.hash==='#reset'&&recoveryStep===1){sendCode.disabled=haveCode.disabled=!recoveryIdentityReady;}}}
  }
  window.addEventListener('hashchange',()=>{
    if(location.hash==='#reset')return;
    if(recoveryBusy)return;
    recoveryIdentityReady=false;discardRecovery();bindRecoveryAccount(null);resetInput.value='';setRecoveryStep(1,'أدخل بريد حسابك لاستعادة كلمة المرور.');
  });
  const forgot=$('#logForm a[href="#reset"]');
  // Render immediately for ordinary link activation; preserve new-tab and keyboard semantics.
  forgot.addEventListener('click',e=>{
    if(e.defaultPrevented||e.button!==0||e.metaKey||e.ctrlKey||e.shiftKey||e.altKey)return;
    e.preventDefault();
    if(location.hash!=='#reset')location.hash='reset';
    route();showReset();
  });
  try {
    client().auth.onAuthStateChange((event,session) => {
      if (event === 'PASSWORD_RECOVERY'&&session?.user?.id) {
        discardRecovery();
        recoveryFlow=createPasswordRecovery(client().auth,requirePasswordScreen,validNewPassword);
        recoveryFlow.bindAccount(recoveryAccount);
        if(recoveryFlow.acceptLink(session)){recoveryLinkMode=true;location.hash='reset';setRecoveryStep(3,'تم التحقق من رابط البريد. اختر كلمة مرور جديدة.');}
      }
    });
  } catch (e) {}

  var mfaPage = newView('mfa', 'التحقق الثنائي'),
    mfaBody = make('div', mfaPage);
  mfaBody.className = 'card';
  var mfaReturn = '#account',
    mfaBusy = false;
  var mfaLink = make('a', pwBox, 'التحقق الثنائي');
  mfaLink.href = '#mfa';
  mfaLink.className = 'btn btn-dark';
  async function guardPrivate(fn) {
    const requestedHash = location.hash;
    try {
      var session = await client().auth.getSession();
      if (location.hash !== requestedHash) return;
      if (session.error) throw session.error;
      if (!session.data.session) {
        clearPrivate();
        if (location.hash !== '#account') sessionStorage.setItem('family_after_login', location.hash.slice(1));
        location.hash = 'login';
        return;
      }
      const [verifiedUser,assurance] = await Promise.all([client().auth.getUser(),client().auth.mfa.getAuthenticatorAssuranceLevel()]);
      if (location.hash !== requestedHash) return;
      if (verifiedUser.error || !verifiedUser.data.user || verifiedUser.data.user.id !== session.data.session.user.id) throw Error('Session verification failed');
      const identity = verifiedUser.data.user;
      if (!identity.email_confirmed_at || identity.is_anonymous === true || identity.deleted_at ||
          (identity.banned_until && Date.parse(identity.banned_until)>Date.now())) throw Error('Session identity not eligible');
      var level = ok(assurance);
      if (location.hash !== requestedHash) return;
      if (level.nextLevel === 'aal2' && level.currentLevel !== 'aal2') {
        mfaReturn = location.hash;
        location.hash = 'mfa';
        return;
      }
      const view = document.getElementById('v-' + requestedHash.slice(1));
      view?.querySelector('.access-error')?.remove();
      await fn();
      if (!recoveredSession || recoveredSession.user.id !== verifiedUser.data.user.id) clearPrivate();
    } catch (e) {
      if (location.hash !== requestedHash) return;
      clearPrivate();
      var view = document.getElementById('v-' + location.hash.slice(1));
      if (view && !view.querySelector('.access-error')) {
        var msg = make('p', view.querySelector('.wrap') || view,
          'تعذر التحقق من الحساب. أعد فتح الصفحة عند استقرار الاتصال.');
        msg.className = 'access-error';
        const retry=action(msg,'إعادة التحقق',()=>guardPrivate(fn));retry.className='btn btn-ghost';
      }
    }
  }
  async function loadMfa() {
    if (mfaBusy) return;
    mfaBusy = true;
    mfaBody.replaceChildren();
    try {
      var session = await client().auth.getSession();
      if (!session.data.session) {
        location.hash = 'login';
        return;
      }
      var factors = ok(await client().auth.mfa.listFactors()),
        level = ok(await client().auth.mfa.getAuthenticatorAssuranceLevel());
      var verified = (factors.totp || []).filter(x => x.status === 'verified');

      function verifyForm(factorId, target = mfaBody) {
        var f = make('form', target),
          code = field(f, 'رمز التطبيق (6 أرقام)', 'code', 'text', 6);
        code.required = true;
        code.inputMode = 'numeric';
        code.autocomplete = 'one-time-code';
        code.pattern = '[0-9]{6}';
        formAction(f, 'تأكيد الرمز', async () => {
          var challenge = ok(await client().auth.mfa.challenge({
            factorId
          }));
          ok(await client().auth.mfa.verify({
            factorId,
            challengeId: challenge.id,
            code: code.value.trim()
          }));
          f.reset();
          mfaBody.replaceChildren();
          location.hash = mfaReturn === '#mfa' ? 'account' : mfaReturn;
        });
      }
      if (verified.length) {
        make('p', mfaBody, level.currentLevel === 'aal2' ? 'التحقق الثنائي مفعّل وهذه الجلسة مؤكدة.' :
          'أدخل الرمز من تطبيق المصادقة للمتابعة.');
        if (level.currentLevel !== 'aal2') {
          if (verified.length === 1) verifyForm(verified[0].id);
          else {
            const choices=make('div',mfaBody);
            const target=make('div',mfaBody);
            for (const [i,factor] of verified.entries()) action(choices,'عامل المصادقة '+(i+1),()=>{
              target.replaceChildren();
              verifyForm(factor.id,target);
            });
          }
        }
        return;
      }
      make('p', mfaBody, 'أضف تطبيق مصادقة مثل Google Authenticator. احتفظ ببيانات إعداد تطبيق المصادقة في مكان آمن ومنفصل، ورتّب طريقة استرداد الحساب مع الإدارة. لا تشارك مفتاح المصادقة مع أحد.');
      var enroll = action(mfaBody, 'إعداد التحقق الثنائي', async () => {
        enroll.disabled = true;
        try {
          var pending = (factors.all || []).filter(x => x.factor_type === 'totp' && x.status ===
          'unverified');
          for (const p of pending) ok(await client().auth.mfa.unenroll({
            factorId: p.id
          }));
          var data = ok(await client().auth.mfa.enroll({
            factorType: 'totp',
            friendlyName: 'Al Barham'
          }));
          mfaBody.replaceChildren();
          make('p', mfaBody, 'امسح الرمز بتطبيق المصادقة أو أدخل المفتاح يدويًا. لا تشاركه مع أحد.');
          await ensureQR();
          if (window.QRCode) {
            var qr = make('div', mfaBody);
            new QRCode(qr, {
              text: data.totp.uri,
              width: 180,
              height: 180
            });
          }
          var secret = make('p', mfaBody, data.totp.secret);
          secret.dir = 'ltr';
          secret.classList.add('csp-wrap-anywhere');
          verifyForm(data.id);
        } catch (e) {
          make('p', mfaBody, 'تعذر إعداد التحقق الثنائي. تحقق من إعدادات المصادقة.');
          enroll.disabled = false;
        }
      });
    } catch (e) {
      make('p', mfaBody, 'تعذر قراءة إعدادات المصادقة.');
    } finally {
      mfaBusy = false;
    }
  }

  var secPage = newView('security', 'مركز الأمن الرقمي'),
    secBody = make('div', secPage);
  var secLink = make('a', admin, 'مركز الأمن الرقمي');
  secLink.href = '#security';
  secLink.hidden=true;
  secLink.className = 'btn btn-dark';
  let securityEpoch=0,securityTimer=null;
  function stopSecurityRefresh(){if(securityTimer!==null){clearInterval(securityTimer);securityTimer=null;}}
  window.addEventListener('hashchange',()=>{if(location.hash!=='#security'){securityEpoch++;stopSecurityRefresh();}});
  function securityCount(value){return value!==null&&value!==undefined&&value!==''&&Number.isFinite(Number(value))&&Number(value)>=0?new Intl.NumberFormat('ar').format(Number(value)):'—';}
  // Security workspaces are created only after the server authorizes the admin RPC.
  function mountSecurityNavigation(parent){
    const nav=make('nav',parent);nav.className='soc-navigation';nav.setAttribute('aria-label','أقسام مركز الأمن');
    const area=make('div',parent);area.className='soc-workspaces';
    const panels={},buttons={};
    const entries=[['overview','01','العمليات','المؤشرات والتنبيهات'],['scan','02','الفحوص','قاعدة البيانات والاتصال'],['defense','03','طبقات الدفاع','التقنيات وحالتها'],['evidence','04','أدلة التشغيل','السجلات ونتائج CI'],['activity','05','التدقيق','العمليات والعضوية'],['settings','06','ضبط الحماية','الجلسات والمزودون'],['releases','07','التطورات','التاريخ والأدلة']];
    function show(key,focus=false){
      if(!panels[key])return;
      for(const [id,panel] of Object.entries(panels)){panel.hidden=id!==key;buttons[id].setAttribute('aria-pressed',String(id===key));}
      if(focus){panels[key].focus();panels[key].scrollIntoView({block:'start'});}
    }
    for(const [id,num,label,detail] of entries){
      const btn=action(nav,'',()=>show(id));btn.className='soc-nav-button';btn.setAttribute('aria-controls','soc-panel-'+id);
      make('span',btn,num).className='soc-nav-shape';const caption=make('span',btn);make('strong',caption,label);make('small',caption,detail);
      const panel=make('section',area);panel.id='soc-panel-'+id;panel.className='soc-workspace';panel.tabIndex=-1;panel.setAttribute('aria-label',label);panels[id]=panel;buttons[id]=btn;
    }
    show('overview');return {panels,show};
  }
  function mountSecurityReleases(parent){
    const panel=section(parent,'سجل تطوير الحماية');
    make('p',panel,'سجل توثيقي للإصدارات المدمجة؛ الأعداد أدلة اختبارات وقت الإصدار وليست قياسًا حاليًا للحماية.');
    const list=make('div',panel);list.className='soc-release-grid';
    const releases=[
      ['62','تفعيل حماية التكافل وPasskeys','Turnstile مفروض من الخادم؛ اجتاز اختبار النطاقين دون إنشاء سجل أسرة.'],
      ['61','مركز العمليات الأمنية','لوحة إدارة موحدة لمؤشرات الأمان والأدلة.'],
      ['60','البعد القاطع · تكامل WSGI','86 اختبارًا؛ 98 مسارًا مطابقًا في وضع المراقبة؛ يحتاج مضيف Python دائم للتطبيق على الزوار.'],
      ['59','البعد القاطع Plus','ست وحدات إضافية، 78 اختبارًا وقت الإصدار؛ ليست إثباتًا للنشر الحي.'],
      ['58','البعد القاطع · الأساس','11 طبقة و40 اختبارًا وقت الإصدار.'],
      ['57','بوابة الإغاثة الأمنية','46 اختبار Node وقت الإصدار؛ قياسات مجهولة الهوية.'],
      ['56','منع تسريب التصدير ودليل الأمان','206 ضوابط موثقة: 81 مصدرًا أو جزئيًا، 55 عند المزودين، 68 تخصصية أو بحثية، 2 غير متحققة؛ 29 تهديدًا.'],
      ['55','AEGIS','توقيع الإصدار القائم على التجزئة، حارس التدقيق وسياسة التشغيل.'],
      ['54','OMEGA','حماية معاملات البيانات ودفاع حافة الشبكة.'],
      ['53','دفاع 2027','سلامة SRI، أقل الصلاحيات وقياسات أمنية خاصة.'],
      ['51','أمان المراسلات','مركز مراسلات الإغاثة؛ بيانات المرسل خاصة.'],
      ['50','خصوصية السجل الإنساني','تحديث سجل الإغاثة وحماية الإدارة.'],
      ['48','Cloudflare Pages','تحصين نسخة المرآة والإبقاء على الموقع الأساسي.'],
      ['47','التقرير الأمني اليومي','جدولة التقرير العربي مع فصل تنبيهات الحوادث.'],
      ['44','ATOMIC','دفاع متعدد الطبقات و48 ضابط حوكمة.'],
      ['43','تحصين المتصفح','مراجعة 40 ضابطًا دفاعيًا.'],
      ['37','MFA الإنتاج','التحقق الثنائي من الخادم والشفافية.'],
      ['36','سلامة الإصدار','مطابقة ملفات الإنتاج العامة.'],
      ['35','TLS / أقل الصلاحيات','تحقق النقل وتحسين سياسات المتصفح.'],
      ['34','الدفاع المتعدد','حارس حافة الشبكة وإصلاحات مختبرة.'],
      ['33','التشخيص والصيانة','تشخيص دوري ومرشحات إصلاح محمية.'],
      ['32','تشخيص مستقل','13 محركًا لفحص الجودة.'],
      ['19','التعافي','تمرين استعادة ومراجعة تشغيل قاعدة البيانات.'],
      ['13','الخصوصية والمرونة','جاهزية MFA والنسخ غير القابلة للتغيير وفحص البرمجيات الخبيثة وPQC.']
    ];
    const repo='https://github.com/barham-ps/barham-ps.github.io';
    const previous=make('details',panel);make('summary',previous,'الإصدارات السابقة · '+securityCount(releases.filter(x=>Number(x[0])<56).length));const older=make('div',previous);older.className='soc-release-grid';
    for(const [id,title,description] of releases){
      const card=make('article',Number(id)>=56?list:older);card.className='soc-release-card';make('span',card,'PR #'+id).className='soc-release-number';make('h3',card,title);make('p',card,description);
      const link=make('a',card,'دليل الإصدار');link.href=repo+'/pull/'+id;link.target='_blank';link.rel='noopener noreferrer';link.className='btn btn-ghost';
    }
    const archive=section(parent,'الأرشيف الكامل والتقنيات السابقة');
    for(const [label,url] of [['سجل تحديثات المستودع',repo+'/commits/main/'],['كل طلبات الدمج',repo+'/pulls?q=is%3Apr+is%3Amerged'],['كل اختبارات AEGIS وATOMIC',repo+'/actions'],['دليل تشغيل البعد القاطع',repo+'/tree/main/scripts/albo3d'],['مركز الشفافية العام','./trust/']]){
      const a=make('a',archive,label);a.href=url;a.target='_blank';a.rel='noopener noreferrer';a.className='btn btn-ghost';
    }
  }
  function siemEvidence(summary,now=Date.now()){
    const stamp=Date.parse(summary?.latest_at||'');
    if(!Number.isFinite(stamp)||stamp>now+60000||now-stamp>36*3600000)return ['warn','لا دليل وصول حديث'];
    return ['pass','وصل حدث أمني فعلي'];
  }
  function renderSecurityDashboard(target,d){
    const expanded=Array.from(target.querySelectorAll('details.soc-detail')).map(x=>x.open);
    target.replaceChildren();
    const stamp=make('p',target,'آخر قراءة من الخادم: '+formatPortalTime(d.generated_at));stamp.className='soc-stamp';
    const grid=make('div',target);grid.className='soc-grid';
    const last=d.latest_scan,checks=Array.isArray(last?.checks)?last.checks:[];
    const failed=checks.filter(x=>x.state==='fail').length,warn=checks.filter(x=>x.state==='warn'||(x.state==='pass'&&['storage','upload_limits'].includes(x.id)&&x.value!==5)).length;
    const cards=[
      ['جلسة الإدارة',d.current_aal==='aal2'&&d.mfa_enabled?'AAL2':'غير مؤكد','التحقق الثنائي',d.current_aal==='aal2'&&d.mfa_enabled?'pass':'warn'],
      ['عمليات مدققة · ٧ أيام',securityCount(d.events_7d),'تعديلات مسجلة بالخادم','neutral'],
      ['أحداث المصادقة · ٧ أيام',d.auth_latest_at?securityCount(d.auth_events_7d):'لا بيانات','سجل Auth المتاح',d.auth_latest_at?'neutral':'warn'],
      ['الجلسات المسجلة',securityCount(d.sessions),'جلسات الحساب','neutral'],
      ['مخازن خاصة',securityCount(d.private_buckets),'حسب ملخص الخادم','neutral'],
      ['آخر فحص',checks.length?securityCount(failed)+' خلل':'لم يُفحص',checks.length?securityCount(warn)+' تنبيه':'لا نتيجة لهذا المسؤول',checks.length?(failed?'fail':'warn'):'warn']
    ];
    for(const [title,value,detail,state] of cards){const c=make('div',grid);c.className='soc-metric '+state;make('small',c,title);make('strong',c,value);make('span',c,detail);}
    const live=make('div',target);live.className='soc-detail';
    make('h3',live,'SIEM · استقبال أحداث الحافة المباشر');
    const captchaRow=make('div',live);captchaRow.className='scan-result';make('strong',captchaRow,'CAPTCHA الإجباري لتسجيل الأسر');
    const captchaStatus=make('span',captchaRow,d.relief_captcha_required===true?'مفروض بالخادم':d.relief_captcha_required===false?'غير مفروض':'غير مؤكد');captchaStatus.className='scan-state '+(d.relief_captcha_required===true?'pass':'warn');
    const siem=d.siem,[siemState,siemLabel]=siemEvidence(siem);
    const statusRow=make('div',live);statusRow.className='scan-result';make('strong',statusRow,'Cloudflare → Supabase');make('span',statusRow,siemLabel).className='scan-state '+siemState;
    if(siem){
      make('p',live,'آخر وصول: '+(siem.latest_at?formatPortalTime(siem.latest_at):'لم يصل حدث بعد')+' • آخر نبضة: '+(siem.heartbeat_at?formatPortalTime(siem.heartbeat_at):'لم تصل بعد'));
      const counts=make('div',live);counts.className='soc-grid';
      for(const [label,num,style] of [['أحداث الحافة · ٢٤ ساعة',siem.events_24h,'neutral'],['أحداث عالية الأولوية · ٢٤ ساعة',siem.high_24h,siem.high_24h>0?'warn':'neutral']]){
        const tile=make('div',counts);tile.className='soc-metric '+style;make('small',tile,label);make('strong',tile,securityCount(num));
      }
      const kinds={malformed_request:'طلبات مشوهة',blocked_method:'طرق محجوبة',blocked_path:'مسارات محجوبة',canary:'مؤشرات فخ أمني',scanner:'مؤشرات فحص',rate_limited:'تجاوز المعدل',csp_violation:'انتهاكات CSP',asset_unavailable:'تعذر أصل الملفات'};
      for(const x of Array.isArray(siem.by_kind)?siem.by_kind:[]){if(!Object.hasOwn(kinds,x.kind))continue;const row=make('div',live);row.className='scan-result';make('span',row,kinds[x.kind]);make('strong',row,securityCount(x.total));}
      make('small',live,'تجميع محدود لمدة ١٤ يومًا، دون معلومات تعريفية. لا يمثل جميع الزيارات أو منصة XDR مؤسسية.');
    }
    const inventory=d.security_inventory;
    const inventoryBox=make('div',target);inventoryBox.className='soc-detail';
    make('h3',inventoryBox,'الجرد الأمني المباشر من قاعدة البيانات');
    if(!inventory){make('p',inventoryBox,'إصدار الخادم لا يعرض الجرد الموسّع؛ لا يمكن تأكيد تغطية المخازن.');}
    else{
      const rows=[
        ['عزل الجداول العامة RLS',inventory.public_tables>0&&inventory.missing_rls===0?inventory.public_tables+' / '+inventory.public_tables:securityCount(inventory.missing_rls)+' دون RLS',inventory.public_tables>0&&inventory.missing_rls===0],
        ['عزل مخازن الملفات الخمسة',securityCount(inventory.required_private_buckets)+' / ٥',inventory.required_private_buckets===5&&inventory.public_buckets===0],
        ['مخازن عامة',securityCount(inventory.public_buckets),inventory.public_buckets===0],
        ['قيود الحجم وأنواع الملفات',securityCount(inventory.upload_limits_verified)+' / ٥',inventory.upload_limits_verified===5]
      ];
      for(const [label,value,pass] of rows){const row=make('div',inventoryBox);row.className='scan-result';make('strong',row,label);const mark=make('span',row,value);mark.className='scan-state '+(pass?'pass':'fail');}
      make('small',inventoryBox,'الجرد يثبت الإعدادات المحددة الآن؛ لا يُعدّ اختبار اختراق أو فحصًا لمحتويات الملفات.');
    }
    const alerts=make('div',target);alerts.className='soc-alerts';make('h3',alerts,'التنبيهات التي تتطلب مراجعة');
    if(!d.auth_latest_at)make('p',alerts,'لا توجد سجلات مصادقة متاحة في قاعدة البيانات؛ لا يعني ذلك أن محاولات الدخول معدومة.');
    if(!checks.length)make('p',alerts,'شغّل فحص الحماية للحصول على نتائج موثقة.');
    for(const x of checks.filter(x=>x.state==='fail'||x.state==='warn')){const row=make('p',alerts,(scanNames[x.id]?.[0]||x.id)+' — '+(x.state==='fail'?'خلل':'تنبيه'));row.className=x.state;}
    const attachmentCounts=Object.fromEntries((Array.isArray(d.attachments)?d.attachments:[]).map(x=>[x.state,Math.max(0,Number(x.total)||0)]));
    if(attachmentCounts.blocked)make('p',alerts,'تنبيه: مرفقات محظورة — '+securityCount(attachmentCounts.blocked)).className='fail';
    if(attachmentCounts.awaiting_scanner||attachmentCounts.error)make('p',alerts,'تنبيه تشغيلي: مرفقات بانتظار الفحص أو تعذر فحصها — '+securityCount((attachmentCounts.awaiting_scanner||0)+(attachmentCounts.error||0))).className='warn';
    const recovery=(Array.isArray(d.auth_actions)?d.auth_actions:[]).filter(x=>['password_recovery_requested','user_recovery_requested'].includes(x.action)).reduce((n,x)=>n+(Number(x.total)||0),0);
    if(recovery>=10)make('p',alerts,'مؤشر للمراجعة: '+securityCount(recovery)+' حدث استعادة حساب في ٧ أيام. لا يثبت ذلك وجود هجوم.').className='warn';
    if(alerts.children.length===1)make('p',alerts,'لا تنبيهات من المؤشرات المتاحة؛ لا يعني انعدام المخاطر.');
    const daily=Array.isArray(d.daily_activity)?d.daily_activity:[];
    const chart=make('div',target);chart.className='soc-chart';
    make('h3',chart,'نشاط آخر سبعة أيام · توقيت غزة');
    make('p',chart,'العمليات المدققة — أحداث المصادقة المسجلة');
    const max=Math.max(1,...daily.flatMap(x=>[Number(x.operations)||0,Number(x.auth_events)||0]));
    for(const x of daily){const row=make('div',chart);row.className='soc-chart-row';const day=make('span',row,String(x.day).slice(5));day.dir='ltr';
      const group=make('div',row);group.className='soc-bars';
      for(const [kind,n] of [['operations',x.operations],['auth',x.auth_events]]){const line=make('div',group);line.className='soc-bar-line';const bar=make('div',line);bar.className='soc-bar '+kind;bar.style.width=Math.min(100,Math.max(0,(Number(n)||0)/max*100))+'%';make('span',line,securityCount(n));}
    }
    if(!daily.length)make('p',chart,'لا بيانات متاحة.');
    const auth=make('details',target);auth.className='soc-detail';auth.open=Boolean(expanded[0]);
    make('summary',auth,'تصنيف أحداث المصادقة');
    const authNames={login:'دخول',logout:'خروج',signup:'تسجيل',user_signedup:'تسجيل مستخدم',user_updated:'تحديث حساب',user_deleted:'حذف حساب',password_recovery_requested:'استعادة كلمة المرور',token_refreshed:'تجديد الجلسة',token_revoked:'إلغاء رمز',mfa_factor_enrolled:'إضافة عامل تحقق',mfa_factor_unenrolled:'إزالة عامل تحقق',mfa_challenge_verified:'تحقق ثنائي',user_recovery_requested:'استعادة الحساب',user_confirmation_requested:'تأكيد الحساب',user_invited:'دعوة مستخدم',other:'أخرى'};
    for(const x of d.auth_actions||[]){const row=make('div',auth);row.className='scan-result';make('span',row,authNames[x.action]||'أخرى');make('strong',row,securityCount(x.total));}
    if(!(d.auth_actions||[]).length)make('p',auth,'لا أحداث متاحة في الفترة؛ افحص إعداد سجل Auth عند المزود.');
    const files=make('details',target);files.className='soc-detail';files.open=Boolean(expanded[1]);make('summary',files,'مراقبة عزل المرفقات');
    const states={clean:'اجتاز الفحص',pending:'قيد الفحص',awaiting_scanner:'بانتظار محرك الفحص',blocked:'محظور',infected:'مصاب',rejected:'مرفوض',error:'تعذر الفحص',not_requested:'غير مطلوب'};
    for(const x of d.attachments||[]){const row=make('div',files);row.className='scan-result';make('span',row,states[x.state]||'حالة أخرى');make('strong',row,securityCount(x.total));}
    if(!(d.attachments||[]).length)make('p',files,'لا مرفقات مطلوبة مسجلة.');
  }
  async function loadSecurity() {
    stopSecurityRefresh();
    const epoch=++securityEpoch,actor=recoveredSession?.user.id;
    const current=()=>epoch===securityEpoch&&location.hash==='#security'&&recoveredSession?.user.id===actor;
    secBody.replaceChildren();
    make('p', secBody, 'جارٍ تحميل سجل الحماية…');
    try {
      var d = ok(await client().rpc('family_security_summary'));
      if(!current())return;
      secBody.replaceChildren();
      const hero=make('div',secBody);hero.className='soc-hero';
      const title=make('div',hero);make('span',title,'SECURITY OPERATIONS CENTER · SOC').className='soc-kicker';make('h2',title,'العمليات الأمنية');make('p',title,'مؤشرات الأمان وأدلة التشغيل.');
      const seal=make('div',hero);seal.className='soc-seal';seal.setAttribute('aria-hidden','true');make('span',seal,'SOC');
      const {panels,show}=mountSecurityNavigation(secBody);
      const command=section(panels.overview,'لوحة العمليات الأمنية');
      command.classList.add('soc-command');
      make('p',command,'مراقبة إدارية من سجلات الخادم، دون تعقب الزوار أو عرض عناوين IP أو رموز الجلسات. لا تُعد إحصاءات السجل كشفًا لكل الهجمات.');
      const commandActions=make('div',command);commandActions.className='row';
      const updateMsg=make('p',command);updateMsg.setAttribute('role','status');
      const dashboard=make('div',command);
      renderSecurityDashboard(dashboard,d);
      let refreshing=false;
      async function refreshDashboard(){
        if(refreshing||!current()||document.hidden)return;
        refreshing=true;
        try{const updated=ok(await client().rpc('family_security_summary'));if(!current())return;renderSecurityDashboard(dashboard,updated);drawEvents(updated.recent_events);drawReviews(updated.recent_reviews);updateMsg.textContent='تم تحديث مؤشرات الخادم.';}
        catch(_){if(current()){stopSecurityRefresh();securityEpoch++;secBody.replaceChildren();make('p',secBody,'تعذر تأكيد صلاحية الإدارة من الخادم. أُخفيت البيانات لحماية خصوصيتك.');action(secBody,'إعادة التحقق',loadSecurity).className='btn btn-gold';}}
        finally{refreshing=false;}
      }
      action(commandActions,'تحديث المؤشرات',refreshDashboard).className='btn btn-gold';
      const jump=action(commandActions,'إجراء فحص الحماية',()=>show('scan',true));jump.className='btn btn-ghost';
      make('small',command,'تحديث تلقائي كل ٦٠ ثانية أثناء عرض اللوحة فقط.');
      var overview = section(panels.settings, 'التحقق والخصوصية');
      make('p',overview,'مرفقات الطلبات معزولة حتى اجتياز فحص ClamAV. عند غياب المحرك تبقى معزولة.');
      var m = make('a', overview, 'إعداد التحقق الثنائي');
      m.href = '#mfa';m.className = 'btn btn-gold';
      var sessions = section(panels.settings, 'إدارة الجلسات');
      make('p', sessions, 'يمكنك إنهاء جلسات أجهزتك الأخرى مع بقاء هذه الجلسة.');
      action(sessions, 'إنهاء الجلسات الأخرى', async function() {
        if (!confirm('إنهاء جميع الجلسات الأخرى؟')) return;
        this.disabled = true;
        try {
          ok(await client().auth.signOut({
            scope: 'others'
          }));
          alert('تم طلب إنهاء الجلسات الأخرى.');
          loadSecurity();
        } catch (e) {
          alert('تعذر إنهاء الجلسات.');
        } finally {
          this.disabled = false;
        }
      });
      action(sessions, 'تسجيل الخروج من كل الأجهزة', async function() {
        if (!confirm('سيُسجّل خروجك من جميع الأجهزة بما فيها هذا الجهاز. هل تريد المتابعة؟')) return;
        this.disabled = true;
        try {
          ok(await client().auth.signOut({
            scope: 'global'
          }));
          location.hash = 'home';
        } catch (e) {
          alert('تعذر تسجيل الخروج.');
          this.disabled = false;
        }
      });
      var log = section(panels.activity, 'سجل العمليات الحساسة');
      var names = {
          family_news: 'الأخبار',
          family_member_content: 'المحتوى',
          family_member_requests: 'الطلبات',
          family_member_notices: 'الإشعارات'
        },
        ops = {
          INSERT: 'إضافة',
          UPDATE: 'تعديل',
          DELETE: 'حذف'
        };
      const filter=make('input',log);filter.type='search';filter.placeholder='بحث في نوع العملية أو المورد';filter.setAttribute('aria-label','بحث في سجل العمليات');filter.maxLength=100;
      const events=make('div',log);events.className='soc-timeline';
      let recentEvents=[];
      function drawEvents(rows){
        if(Array.isArray(rows))recentEvents=rows;
        events.replaceChildren();
        const term=filter.value.trim().toLowerCase();
        const matches=recentEvents.filter(e=>[names[e.resource]||e.resource,ops[e.action]||e.action,e.action,e.resource].join(' ').toLowerCase().includes(term));
        make('p',events,'عرض '+securityCount(matches.length)+' من آخر '+securityCount(recentEvents.length)+' عملية مسجلة.');
        for(const e of matches){const row=make('div',events);row.className='soc-event';make('strong',row,(names[e.resource]||e.resource)+' — '+(ops[e.action]||e.action));const t=make('time',row,formatPortalTime(e.occurred_at));t.dateTime=e.occurred_at;}
      }
      filter.addEventListener('input',()=>drawEvents());drawEvents(d.recent_events);
      var reviews = section(panels.activity, 'قرارات العضوية الأخيرة');
      const reviewList=make('div',reviews);
      function drawReviews(rows){reviewList.replaceChildren();for(const e of Array.isArray(rows)?rows:[])make('p',reviewList,statusLabels[e.action]||e.action);if(!reviewList.children.length)make('p',reviewList,'لا قرارات متاحة.');}
      drawReviews(d.recent_reviews);
      mountSecurityReleases(panels.releases);
      await mountSecurityScanner(panels.scan,panels,d.latest_scan,refreshDashboard,d);
      if(current())securityTimer=setInterval(refreshDashboard,60000);
    } catch (e) {
      if(!current())return;
      stopSecurityRefresh();secBody.replaceChildren();
      make('p', secBody, 'تعذر الوصول إلى مركز الحماية. هذه الخدمة للإدارة المعتمدة فقط.');
    }
  }

  var scanNames = {
    rls: ['عزل بيانات الجداول (RLS)', 'جداول عامة دون حماية'],
    private_tables: ['حماية السجلات الداخلية', 'صلاحيات زائدة مكتشفة'],
    admin_rpc: ['حماية دوال الإدارة', 'دوال متاحة للزوار'],
    mfa: ['التحقق الثنائي', 'عوامل مصادقة مؤكدة'],
    session: ['سلامة جلسة الإدارة', 'جلسة الإدارة الحالية'],
    storage: ['خصوصية مخازن الملفات', 'عدد المخازن الخاصة المطابقة'],
    upload_limits: ['قيود رفع الملفات', 'عدد المخازن المطابقة'],
    files: ['سلامة مراجع الملفات', 'ملفات غير موجودة'],
    audit: ['التدقيق الأمني', 'آليات تدقيق مفعّلة من أصل 4'],
    rate: ['تقييد طلبات الأعضاء', 'آلية تقييد مفعّلة'],
    certificates: ['اتساق حالات الشهادات', 'شهادات بحالة غير متسقة']
  };

  function renderScan(target, report) {
    target.replaceChildren();
    var checks = Array.isArray(report.checks) ? report.checks : [],
      passed = checks.filter(x => x.state === 'pass').length,
      warnings = checks.filter(x => x.state === 'warn').length,
      failed = checks.filter(x => x.state === 'fail').length;
    var sum = make('div', target);
    sum.className = 'scan-summary';
    for (const x of [
        [passed, 'اجتاز', 'pass'],
        [warnings, 'تنبيه', 'warn'],
        [failed, 'خلل', 'fail']
      ]) {
      var c = make('div', sum);
      c.className = 'scan-stat ' + x[2];
      make('strong', c, String(x[0]));
      make('span', c, x[1]);
    }
    make('p', target, 'وقت الفحص: ' + new Date(report.scanned_at).toLocaleString('ar')).className = 'scan-time';
    if (report.cached) make('p', target, 'عرض آخر نتيجة حديثة لتجنب تكرار الطلبات.');
    for (const x of checks) {
      var row = make('div', target);
      row.className = 'scan-result';
      var label = make('div', row),
        name = scanNames[x.id] || [x.id, 'النتيجة'];
      make('strong', label, name[0]);
      make('small', label, name[1] + ': ' + x.value);
      const resultState = x.state === 'pass' && ['storage','upload_limits'].includes(x.id) && x.value !== 5 ? 'warn' : x.state;
      var state = make('span', row, resultState === 'pass' ? '✓ اجتاز' : resultState === 'warn' ? '! تنبيه / فحص قديم' : '× خلل');
      state.className = 'scan-state ' + resultState;
      if (x.id === 'mfa' && x.state === 'warn') {
        var a = make('a', label, 'تفعيل التحقق الثنائي');
        a.href = '#mfa';
        a.className = 'more';
      }
    }
  }
  function assessSecurityHeaders(headers) {
    const csp = headers.get('content-security-policy') || '';
    const xfo = (headers.get('x-frame-options') || '').trim().toUpperCase();
    const hsts = headers.get('strict-transport-security') || '';
    const maxAge = hsts.match(/(?:^|;)\s*max-age\s*=\s*(\d+)/i);
    const pp = headers.get('permissions-policy') || '';
    const ref = (headers.get('referrer-policy') || '').trim().toLowerCase();
    return [
      ['CSP عبر ترويسة HTTP', Boolean(csp.trim())],
      ['منع التأطير Clickjacking', /(?:^|;)\s*frame-ancestors\s+'none'\s*(?:;|$)/i.test(csp) || xfo === 'DENY'],
      ['HSTS لمدة سنة على الأقل', Boolean(maxAge && Number(maxAge[1]) >= 31536000)],
      ['منع تخمين MIME', (headers.get('x-content-type-options') || '').trim().toLowerCase() === 'nosniff'],
      ['سياسة عدم إرسال المرجع', ref === 'no-referrer'],
      ['تقييد الكاميرا والميكروفون والموقع', ['camera','microphone','geolocation'].every(k => new RegExp('(?:^|,)\\s*' + k + '\\s*=\\s*\\(\\s*\\)').test(pp))]
    ];
  }

  function verifiedCheckState(report, required) {
    const checks = Array.isArray(report?.checks) ? report.checks : [];
    const matching = required.map(id => checks.find(x => x.id === id));
    if (matching.some(x => x?.state === 'fail')) return 'fail';
    if (matching.every((x,i) => x?.state === 'pass' && (!['storage','upload_limits'].includes(required[i]) || x.value === 5))) return 'pass';
    return 'warn';
  }

  function mountInfrastructureStatus(parent,settings=parent,summary={}) {
    const panel = section(parent, 'طبقات الحماية — ما يعمل وما ينقص');
    make('p', panel, 'حالة الخدمات الخارجية لا تُعدّ مفعّلة لمجرد وجود ملف إعداد. افحصها بعد الربط والنشر.');
    const items = [
      ['albo3d','ALBO3D / Plus / WSGI','11 طبقة أساسية وست إضافات؛ تكامل WSGI واختبار مطابق للموقع. يلزم تشغيل Python دائم لحماية زيارات الإنتاج.','warn','اختُبر؛ النشر غير مؤكد'],
      ['omega','OMEGA / حماية المعاملات','حماية معاملات البيانات ودفاع الحافة؛ الدليل في سجل الإصدار.','neutral','موثق'],
      ['atomic','ATOMIC / سلامة الإصدار','تحقق من سلامة الملفات ونشر الموقع؛ راجع دليل الإصدار وسجلات التشغيل.','neutral','راجع الأدلة'],
      ['relief','بوابة الإغاثة / Rate Guard','ضبط طلبات ومراقبة EWMA دون تخزين هوية الزائر في المقاييس؛ حالة المزود تُراجع منفصلة.','neutral','اختُبر برمجيًا'],
      ['handbook','دليل ضوابط الأمن / DLP','تتبع 206 ضوابط و29 تهديدًا؛ لا تعني القائمة تطبيق جميع الضوابط.','neutral','موثق'],
      ['mfa','MFA / Zero Trust','تفرض قاعدة البيانات AAL2 على الإدارة. يلزم الفحص للتحقق من الجلسة الحالية.','warn','بانتظار الفحص'],
      ['data','RLS / RBAC / تخزين خاص','فحص مباشر للجداول والسجلات الخاصة ودوال الإدارة ومخازن الملفات.','warn','بانتظار الفحص'],
      ['ci','DevSecOps / فحوص الكود / SRI','يُقرأ آخر تشغيل للفرع الرئيسي من GitHub؛ راجع تفاصيل المهام.','warn','بانتظار النتيجة'],
      ['runtime','AEGIS Operational — حماية حية','مراقبة يومية لترويسات Cloudflare والمسارات المحظورة ورفض الوصول المجهول لإدارة Supabase ورفض الدخول بلا CAPTCHA. لا تشمل حسابات حقيقية.','warn','بانتظار النتيجة'],
      ['membership-rate','حد التحقق من أرقام العضوية','يفرض خادم قاعدة البيانات ٦٠ محاولة بالدقيقة لكل مصدر؛ اختبار معزول أثبت منع المحاولة ٦١. لا تُخزّن عناوين IP الخام. لا ينطبق على رمز QR العشوائي.','neutral','اختُبر بالخادم'],
      ['cloudflare','Cloudflare Worker / اعتراض الطلبات','النتيجة من مهمة النشر التي تفحص الترويسات الست وحجب مسارات خاصة ورفض طرق HTTP غير المسموحة؛ لا تثبت تفعيل Managed WAF.','warn','بانتظار النتيجة'],
      ['edge','WAF / WAAP / DDoS / Bot Management','نشر Worker وترويسات HTTP منفصل عن إثبات قواعد WAF. نطاق github.io لا يخضع لمنطقة Cloudflare خاصة بك، وواجهة Supabase تحتاج حماية مستقلة.','warn','غير مؤكد'],
      ['captcha','CAPTCHA (Turnstile)',window.familyCaptcha.enabled ? 'مفتاح عام موجود؛ يلزم إثبات فرض CAPTCHA في Auth.' : 'التكامل جاهز برمجيًا؛ لا يوجد مفتاح موقع مفعّل.','warn',window.familyCaptcha.enabled ? 'بانتظار التحقق' : 'غير مفعّل'],
      ['passkeys','Passkeys / FIDO2','التسجيل والدخول بمفتاح المرور على نطاق GitHub الأساسي فقط؛ تبقى المصادقة الثنائية للإدارة، ويحتاج اختبار المفتاح بجهاز حقيقي.','warn',window.FAMILY_SECURITY_CONFIG?.passkeysEnabled===true?'مهيأ؛ تحقق بالجهاز':'غير مفعّل'],
      ['pqc','PQC / RASP','يلزم دعم مزود TLS أو بيئة تشغيل خلفية مناسبة.','warn','غير مؤكد'],
      ['siem','SIEM / XDR','استقبال Cloudflare إلى قاعدة خاصة ومراقبة محدودة. XDR المؤسسي غير مفعّل؛ راجع زمن آخر وصول في لوحة العمليات.',...siemEvidence(summary.siem)],
      ['relief-captcha','Turnstile / التكافل','الحالة من قاعدة الإنتاج؛ لا تعتمد على مفتاح موقع فقط.',summary.relief_captcha_required===true?'pass':'warn',summary.relief_captcha_required===true?'مفروض بالخادم':'غير مؤكد'],
      ['privacy-crypto','FHE / ZKP / MPC','تتطلب بروتوكولًا وحالة استخدام ومراجعة مستقلة؛ لا تستخدم لتشفير عام دون تصميم.', 'warn','غير مطبّق إنتاجيًا'],
      ['backup','Immutable Backups','يلزم وجهة مستقلة ذات قفل احتفاظ واختبار استعادة البيانات والملفات.','warn','غير مؤكد'],
      ['password','كلمات المرور المسربة','فحص HIBP في واجهة إنشاء وتغيير كلمة المرور؛ فرضه على خادم Supabase يتطلب خطة مناسبة وتفعيل الإعداد.','warn','فحص الواجهة فقط'],
      ['mail','تسليم البريد الإلكتروني','يلزم تثبيت تسليم رسائل التسجيل والاستعادة وتغيير البريد عبر SMTP واختبار صندوق بريد حقيقي.','warn','بحاجة إلى تحقق'],
      ['antivirus','فحص المرفقات بمكافح الفيروسات','العزل قائم؛ لا تُقبل المرفقات قبل نجاح المحرك. ربط وفحص محرك خاص يحتاج دليلًا مستقلًا.','warn','المحرك غير مؤكد']
    ];
    const marks = new Map(),rows=new Map();
    const search=make('input',panel);search.type='search';search.placeholder='بحث في التقنيات';search.setAttribute('aria-label','بحث في تقنيات الحماية');
    const filter=make('select',panel);filter.setAttribute('aria-label','تصفية حالة التقنيات');
    for(const [value,label] of [['all','كل الحالات'],['pass','اجتاز التحقق'],['fail','خلل'],['warn','يحتاج تحقق'],['neutral','موثق / مختبر']]){const opt=make('option',filter,label);opt.value=value;}
    const grid=make('div',panel);grid.className='soc-defense-grid';
    const empty=make('p',panel,'لا تقنيات مطابقة.');empty.hidden=true;
    function applyFilter(){let visible=0;for(const [id,row] of rows){row.hidden=!(row.textContent.toLowerCase().includes(search.value.trim().toLowerCase())&&(filter.value==='all'||marks.get(id).classList.contains(filter.value)));if(!row.hidden)visible++;}empty.hidden=visible!==0;}
    search.addEventListener('input',applyFilter);filter.addEventListener('change',applyFilter);
    for (const [id,name,detail,status,statusLabel] of items) {
      const row = make('article', grid); row.className = 'soc-defense-card';
      const label = make('div', row); make('strong', label, name); const info=make('details',label);make('summary',info,'التفاصيل');make('p',info,detail);
      rows.set(id,row);
      const mark = make('span', row, statusLabel); mark.className = 'scan-state ' + status;
      marks.set(id,mark);
    }
    const update = (id,state,label) => {
      const mark = marks.get(id);
      if (!mark) return;
      mark.className = 'scan-state ' + state;
      mark.textContent = label;applyFilter();
    };
    const links = section(settings, 'استكمال إعدادات الحماية');links.classList.add('soc-provider-links');
    for (const [name, url] of [
      ['Cloudflare — لوحة إدارة Worker وWAF وTurnstile', 'https://dash.cloudflare.com/'],
      ['Cloudflare — نسخة Pages المحمية بالترويسات', 'https://barham-ps.pages.dev/'],
      ['Cloudflare — نسخة Worker المحمية والتنبيهات الفورية', 'https://barham-ps-github-io.m0had-b0rh0m.workers.dev/'],
      ['Supabase — إعداد المصادقة', 'https://supabase.com/dashboard/project/vfxxghfmkmgdqrczeowx/auth/providers'],
      ['Supabase — مستشار الأمان', 'https://supabase.com/dashboard/project/vfxxghfmkmgdqrczeowx/advisors/security'],
      ['GitHub — إعدادات المستودع', 'https://github.com/barham-ps/barham-ps.github.io/settings'],
      ['Supabase — النسخ الاحتياطية', 'https://supabase.com/dashboard/project/vfxxghfmkmgdqrczeowx/database/backups'],
      ['Supabase — وظائف الخادم وفحص المرفقات', 'https://supabase.com/dashboard/project/vfxxghfmkmgdqrczeowx/functions'],
      ['Supabase — قوالب البريد والمصادقة', 'https://supabase.com/dashboard/project/vfxxghfmkmgdqrczeowx/auth/templates']
    ]) {
      const a = make('a', links, name); a.href = url; a.target = '_blank'; a.rel = 'noopener noreferrer'; a.className = 'btn btn-ghost';
    }
    return update;
  }

  function workflowEvidenceState(run, now = Date.now(), maxAge = 7*86400000) {
    if (!run || !Number.isSafeInteger(run.id) || run.id <= 0) return ['warn','لا يظهر في العينة'];
    if (run.status !== 'completed') return ['warn','قيد التنفيذ'];
    if (run.conclusion === 'failure' || run.conclusion === 'timed_out' || run.conclusion === 'action_required') return ['fail','يحتاج تدخلاً'];
    if (run.conclusion !== 'success') return ['warn','لم يُؤكد النجاح'];
    const stamp = Date.parse(run.updated_at || run.created_at);
    if (!Number.isFinite(stamp) || stamp > now + 300000 || now - stamp > maxAge) return ['warn','النتيجة قديمة أو غير مؤرخة'];
    return ['pass','نجح آخر تشغيل'];
  }

  function mountSecurityEvidence(parent, updateInfrastructure) {
    const panel=section(parent,'مركز الأدلة الموحد — Cloudflare وGitHub والحماية المتقدمة');
    make('p',panel,'نتائج تشغيل GitHub العامة للفرع الرئيسي، وليست شهادة أن كل تقنيات الحماية تعمل في الإنتاج. تعرض أحدث ١٠٠ تشغيل فقط؛ غياب نتيجة أو قِدمها لا يُحسب نجاحًا.');
    const status=make('p',panel,'بانتظار قراءة سجل التشغيل.');status.setAttribute('role','status');
    const button=action(panel,'تحديث أدلة الحماية',refresh);button.className='btn btn-gold';
    const list=make('div',panel);
    const groups=[
      ['الإصدار وحافة الشبكة',[
        ['aegis-operational-evidence.yml','AEGIS Operational — فحص يومي حي لحدود الأمان'],['cloudflare-deploy.yml','نشر Cloudflare وفحص الترويسات الست'],['cloudflare-security.yml','فحص Cloudflare المستقل وعزل المسارات'],['cloudflare-transport.yml','دليل TLS / HTTP3 / PQC'],['production-monitor.yml','المراقبة الخارجية'],['production-independent-evidence.yml','سلامة ملفات الإنتاج'],['live-release-evidence.yml','مطابقة الإصدار المنشور'],['release-provenance.yml','دليل منشأ الإصدار'],['@pages','نشر GitHub Pages']]],
      ['سلامة الكود وسلسلة التوريد',[
        ['security.yml','فحوص الأمان الأساسية'],['advanced-security.yml','الفحص المتقدم وسلسلة التوريد'],['albo3d-security.yml','البعد القاطع — الاختبارات البرمجية'],['scorecard.yml','OpenSSF Scorecard'],['@dependabot','Dependabot — مراقبة الاعتماديات'],['upgrade-checks.yml','فحص الترقيات'],['cross-browser.yml','التوافق بين المتصفحات'],['browser-upgrade.yml','فحص تحديث المتصفح']]],
      ['الحماية الإضافية AEGIS',[
        ['aegis-defense.yml','مصفوفة الدفاع AEGIS'],['aegis-integrity.yml','سلامة AEGIS المستقلة'],['aegis-generation-three.yml','AEGIS III'],['aegis-absolute.yml','AEGIS IV'],['aegis-guardian.yml','Guardian'],['aegis-nemesis.yml','Nemesis'],['aegis-cosmic.yml','Cosmic Core'],['aegis-atlas-independent.yml','Atlas'],['aegis-axiom-independent.yml','Axiom'],['aegis-eternity-independent.yml','Eternity'],['aegis-horizon-independent.yml','Horizon'],['aegis-neural-independent.yml','Neural — قياس شذوذ أزمنة CI (لا يرصد الهجمات)'],['aegis-prism-independent.yml','Prism'],['aegis-singularity-independent.yml','Singularity'],['aegis-vault-independent.yml','Vault — تدقيق صلاحيات سير العمل (لا يدير الأسرار)']]],
      ['التعافي والحوكمة',[
        ['recovery-drill.yml','تمرين الاستعادة (ليس استعادة بيانات الإنتاج)'],['resilience-validation.yml','اختبارات المرونة'],['compliance-readiness.yml','أدلة جاهزية الامتثال'],['iso-operational-evidence.yml','أدلة ISO التشغيلية (ليست شهادة اعتماد)'],['governance-evidence.yml','أدلة الحوكمة']]]
    ];
    const repo='https://github.com/barham-ps/barham-ps.github.io';
    const keyOf=path=>path==='dynamic/pages/pages-build-deployment'?'@pages':path?.startsWith('dynamic/dependabot/')?'@dependabot':path?.replace(/^\.github\/workflows\//,'').split('@')[0];
    let lastRead=0;
    function draw(runs){
      const latest=new Map();
      for(const run of runs){const key=keyOf(typeof run?.path==='string'?run.path:'');if(key&&(!latest.has(key)||Date.parse(run.created_at)>Date.parse(latest.get(key).created_at)))latest.set(key,run);}
      list.replaceChildren();
      let passed=0,failed=0,unknown=0;
      for(const [name,entries] of groups){const detail=make('details',list);detail.className='scan-history';make('summary',detail,name+' · '+securityCount(entries.length));
        for(const [key,label] of entries){
          const run=latest.get(key);const [state,message]=workflowEvidenceState(run,Date.now(),key==='aegis-operational-evidence.yml'?2*86400000:7*86400000);
          if(state==='pass')passed++;else if(state==='fail')failed++;else unknown++;
          const row=make('div',detail);row.className='scan-result';const caption=make('div',row);make('strong',caption,label);
          if(run&&Number.isSafeInteger(run.id)&&run.id>0){const sha=typeof run.head_sha==='string'&&/^[0-9a-f]{40}$/.test(run.head_sha)?run.head_sha.slice(0,7):'—';make('small',caption,formatPortalTime(run.updated_at||run.created_at)+' · '+sha);}
          const mark=make('span',row,message);mark.className='scan-state '+state;
          const link=make('a',caption,'فتح الدليل');link.href=run&&Number.isSafeInteger(run.id)&&run.id>0?repo+'/actions/runs/'+run.id:key.startsWith('@')?repo+'/actions':repo+'/actions/workflows/'+key;link.target='_blank';link.rel='noopener noreferrer';link.className='more';
        }}
      const deploy=latest.get('cloudflare-deploy.yml'),[edgeState,edgeMessage]=workflowEvidenceState(deploy);
      updateInfrastructure('cloudflare',edgeState,edgeMessage);
      const [runtimeState,runtimeMessage]=workflowEvidenceState(latest.get('aegis-operational-evidence.yml'),Date.now(),2*86400000);updateInfrastructure('runtime',runtimeState,runtimeMessage);
      const [ciState,ciMessage]=workflowEvidenceState(latest.get('security.yml'));updateInfrastructure('ci',ciState,ciMessage);
      status.textContent='نتائج حديثة ناجحة: '+securityCount(passed)+' · تحتاج تدخلاً: '+securityCount(failed)+' · غير محسومة: '+securityCount(unknown)+' · آخر قراءة: '+formatPortalTime(new Date());
    }
    async function refresh(){
      if(button.disabled||!panel.isConnected)return;
      if(Date.now()-lastRead<60000){status.textContent='تمت القراءة قبل أقل من دقيقة؛ انتظر قليلاً لتجنب تجاوز حدود GitHub.';return;}
      button.disabled=true;status.textContent='جارٍ قراءة نتائج الأدلة…';
      const abort=new AbortController(),timeout=setTimeout(()=>abort.abort(),15000);
      try{
        lastRead=Date.now();
        const response=await fetch('https://api.github.com/repos/barham-ps/barham-ps.github.io/actions/runs?branch=main&per_page=100',{credentials:'omit',cache:'no-store',redirect:'error',signal:abort.signal,headers:{Accept:'application/vnd.github+json'}});
        if(!response.ok)throw Error('Unavailable');
        const data=await response.json();if(!Array.isArray(data.workflow_runs))throw Error('Invalid data');
        if(panel.isConnected)draw(data.workflow_runs);
      }catch(_){if(panel.isConnected){status.textContent='تعذر جلب الأدلة؛ لا يمكن تأكيد النتائج الحالية.';draw([]);status.textContent='تعذر جلب الأدلة؛ النتائج غير مؤكدة. افتح السجلات مباشرة.';}}
      finally{clearTimeout(timeout);button.disabled=false;}
    }
    draw([]);status.textContent='بانتظار قراءة أدلة GitHub.';
    void refresh();
  }

  async function mountSecurityScanner(parent,panels,initialScan,refreshDashboard,summary) {
    var scanner = section(parent, 'فحص الحماية المباشر');
    const command=parent.querySelector('.soc-command');if(command)command.after(scanner);else parent.prepend(scanner);
    scanner.classList.add('security-scan');
    make('p', scanner,
      'افحص إعدادات الحماية الحقيقية في قاعدة البيانات دون مغادرة الموقع. لا يغيّر الفحص بيانات الأعضاء.');
    var run = action(scanner, 'فحص الحماية الآن', async () => {
      run.disabled = true;
      run.textContent = 'جارٍ الفحص…';
      msg.textContent = 'جارٍ التحقق من الصلاحيات والملفات…';
      try {
        var result = ok(await client().rpc('family_run_security_scan'));
        renderScan(results, result);
        for (const [id, required] of [['mfa',['mfa','session']],['data',['rls','private_tables','admin_rpc','storage','upload_limits']]]) {
          const state = verifiedCheckState(result, required);
          updateInfrastructure(id,state,state === 'pass' ? 'اجتاز الفحص' : state === 'fail' ? 'خلل مكتشف' : 'يحتاج مراجعة');
        }
        msg.textContent = 'اكتمل فحص قاعدة البيانات.';
        await refreshHistory();
        await refreshDashboard();
      } catch (e) {
        updateInfrastructure('mfa','warn','تعذر التحقق');
        updateInfrastructure('data','warn','تعذر التحقق');
        msg.textContent = 'تعذر إجراء الفحص. تحقق من الاتصال وصلاحية الإدارة.';
      } finally {
        run.disabled = false;
        run.textContent = 'إعادة فحص الحماية';
      }
    });
    run.className = 'btn btn-gold scan-run';
    var msg = make('p', scanner);
    msg.setAttribute('role', 'status');
    var results = make('div', scanner);
    var local = section(parent, 'فحص اتصال الموقع');
    var secure = location.protocol === 'https:' && window.isSecureContext;
    make('p', local, 'الاتصال الآمن HTTPS: ' + (secure ? 'متاح' : 'غير مؤكد'));
    var policy = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
    make('p', local, 'سياسة CSP في الصفحة: ' + (policy && policy.content.includes("object-src 'none'") ? 'موجودة' :
      'غير مكتشفة'));
    make('p', local, 'هذه مؤشرات للمتصفح، وليست اختبار اختراق.');
    make('p', local, 'CAPTCHA: ' + (window.familyCaptcha.enabled ? 'مهيأ في الواجهة؛ يلزم التحقق من فرضه في Supabase.' : 'بانتظار مفتاح Turnstile.'));
    const headerResults = make('div', local);
    headerResults.setAttribute('aria-live', 'polite');
    const headerBtn = action(local, 'فحص ترويسات الخادم الآن', async () => {
      if (headerBtn.disabled) return;
      headerBtn.disabled = true;
      headerResults.textContent = 'جارٍ التحقق من استجابة الخادم…';
      try {
        const url = new URL(location.pathname, location.origin);
        const response = await fetch(url, {credentials: 'omit', cache: 'no-store', redirect: 'error'});
        if (!response.ok) throw Error('Response unavailable');
        headerResults.replaceChildren();
        make('p', headerResults, 'نتيجة استجابة الموقع الحالية (ليست فحصًا لمزود WAF أو TLS).');
        for (const [name, present] of assessSecurityHeaders(response.headers)) {
          const row = make('div', headerResults); row.className = 'scan-result';
          make('strong', row, name);
          const mark = make('span', row, present ? 'مكتشف' : 'غير مكتشف');
          mark.className = 'scan-state ' + (present ? 'pass' : 'warn');
        }
      } catch (e) {
        headerResults.textContent = 'تعذر التحقق من الترويسات. لا يمكن تأكيد حالة الخادم.';
      } finally { headerBtn.disabled = false; }
    });
    headerBtn.className = 'btn btn-dark';
    const updateInfrastructure = mountInfrastructureStatus(panels.defense,panels.settings,summary);
    if(initialScan){renderScan(results,initialScan);for(const [id,required] of [['mfa',['mfa','session']],['data',['rls','private_tables','admin_rpc','storage','upload_limits']]]){const state=verifiedCheckState(initialScan,required);updateInfrastructure(id,state==='fail'?'fail':'warn',state==='fail'?'خلل في آخر فحص':'راجع نتيجة آخر فحص');}}
    mountSecurityEvidence(panels.evidence, updateInfrastructure);
    const production=section(panels.evidence,'المراقبة الخارجية للموقع المنشور');
    make('p',production,'فحص اصطناعي للصفحات العامة وشهادة TLS كل ست ساعات تقريبًا عبر GitHub Actions، دون حسابات أو تتبع الزوار. قد تتأخر الجدولة؛ التحذيرات لا تعني توقف الموقع.');
    const prodMsg=make('p',production,'لم تُقرأ نتيجة الفحص بعد.');prodMsg.setAttribute('role','status');
    const prodButton=action(production,'قراءة آخر فحص خارجي',async()=>{
      prodButton.disabled=true;prodMsg.textContent='جارٍ قراءة النتيجة…';
      try{
        const response=await fetch('https://api.github.com/repos/barham-ps/barham-ps.github.io/actions/workflows/production-monitor.yml/runs?branch=main&per_page=1',{credentials:'omit',cache:'no-store'});
        if(!response.ok)throw Error('Unavailable');
        const item=(await response.json()).workflow_runs?.[0];
        if(!item){prodMsg.textContent='لا يوجد تشغيل مسجل بعد.';return;}
        const state=item.status==='completed'?(item.conclusion==='success'?'اجتاز فحص التوفر الأساسي؛ راجع التحذيرات':item.conclusion==='failure'?'فشل الفحص؛ راجع السجل':'لم يُؤكد النجاح'):'الفحص قيد التنفيذ';
        prodMsg.textContent=state+' — '+formatPortalTime(item.updated_at||item.created_at);
      }catch(_){prodMsg.textContent='تعذر التحقق من سجل المراقبة الخارجية.';}finally{prodButton.disabled=false;}
    });prodButton.className='btn btn-gold';
    const prodLink=make('a',production,'سجل المراقبة الخارجية');prodLink.href='https://github.com/barham-ps/barham-ps.github.io/actions/workflows/production-monitor.yml';prodLink.target='_blank';prodLink.rel='noopener noreferrer';prodLink.className='btn btn-ghost';
    var gh = section(panels.evidence, 'نتائج فحص الكود في GitHub');
    var ghMsg = make('p', gh, 'يمكنك قراءة آخر نتيجة متاحة للفرع الرئيسي من سجل GitHub Actions.');
    ghMsg.setAttribute('role', 'status');
    var ghBtn = action(gh, 'قراءة نتيجة فحص الكود', async () => {
      ghBtn.disabled = true;
      ghMsg.textContent = 'جارٍ قراءة نتيجة الفحص…';
      try {
        var response = await fetch(
          'https://api.github.com/repos/barham-ps/barham-ps.github.io/actions/workflows/security.yml/runs?branch=main&event=push&per_page=1', {
            credentials: 'omit',
            cache: 'no-store',
            headers: {
              Accept: 'application/vnd.github+json'
            }
          });
        if (!response.ok) throw Error('HTTP ' + response.status);
        var data = await response.json(),
          item = data.workflow_runs?.[0];
        if (!item) {
          ghMsg.textContent = 'لا يوجد تشغيل ظاهر للفحص حتى الآن.';
          return;
        }
        const [ciState,ciMessage] = workflowEvidenceState(item);
        updateInfrastructure('ci',ciState,ciMessage);
        var labels = {
          success: 'نجح',
          failure: 'فشل',
          cancelled: 'أُلغي',
          timed_out: 'انتهت المهلة',
          skipped: 'تم تخطيه',
          action_required: 'يتطلب إجراءً',
          neutral: 'محايد'
        };
        ghMsg.textContent = 'آخر تشغيل: ' + (item.status === 'completed' ? (labels[item.conclusion] ||
            'نتيجة غير معروفة') : 'لم يكتمل بعد') + ' • ' + new Date(item.updated_at || item.created_at)
          .toLocaleString('ar');
        var old = gh.querySelector('.ci-details');
        if (old) old.remove();
        var detail = make('div', gh);
        detail.className = 'ci-details';
        var jobsResponse = await fetch('https://api.github.com/repos/barham-ps/barham-ps.github.io/actions/runs/' +
          Number(item.id) + '/jobs?per_page=30', {
            credentials: 'omit',
            cache: 'no-store',
            headers: {
              Accept: 'application/vnd.github+json'
            }
          });
        if (jobsResponse.ok) {
          var jobs = await jobsResponse.json();
          for (const job of jobs.jobs || []) {
            make('p', detail, job.name + ' — ' + (labels[job.conclusion] || job.status));
            for (const step of job.steps || []) {
              if (step.conclusion === 'failure') make('p', detail, 'الخطوة المتعثرة: ' + step.name);
            }
          }
        } else make('p', detail, 'تعذر جلب تفاصيل المهام.');
        var link = make('a', detail, 'فتح سجل التشغيل التفصيلي');
        link.href = 'https://github.com/barham-ps/barham-ps.github.io/actions/runs/' + Number(item.id);
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        link.className = 'more';
      } catch (e) {
        updateInfrastructure('ci','warn','تعذر التحقق');
        ghMsg.textContent = 'تعذر إكمال قراءة تفاصيل GitHub من المتصفح. لا يمكن تأكيد نجاح الفحص.';
      } finally {
        ghBtn.disabled = false;
      }
    });
    ghBtn.className = 'btn btn-dark';
    make('p', gh, 'قراءة النتيجة لا تعيد تشغيل CodeQL. تشغيل الفحص يتم عند تحديث الكود أو حسب الجدولة.');
    var history = section(parent, 'سجل فحوص الحماية');
    var historyList = make('div', history);
    async function refreshHistory() {
      historyList.replaceChildren();
      try {
        var reports = ok(await client().rpc('family_security_scan_history'));
        if (!reports.length) {
          make('p', historyList, 'لم تُسجّل فحوص بعد.');
          return;
        }
        for (const report of reports) {
          var d = make('details', historyList);
          d.className = 'scan-history';
          var count = report.checks.filter(x => x.state === 'pass').length;
          make('summary', d, new Date(report.scanned_at).toLocaleString('ar') + ' • ' + count + ' من ' + report
            .checks.length + ' اجتاز');
          var body = make('div', d);
          renderScan(body, report);
        }
      } catch (e) {
        make('p', historyList, 'تعذر قراءة سجل الفحوص.');
      }
    }
    await refreshHistory();
    make('p', scanner,
      'نطاق الفحص: إعدادات قاعدة البيانات ومؤشرات الواجهة. لا يشمل فحص البرمجيات الخبيثة أو اختبار اختراق شامل.');
  }
  async function cleanImage(file, max) {
    if (!file || file.size > 25 * 1024 * 1024 || !file.type.startsWith('image/') || file.type === 'image/svg+xml')
      throw Error('صورة غير مسموحة');
    var url = URL.createObjectURL(file);
    try {
      var im = new Image();
      im.src = url;
      await im.decode();
      if (!im.width || !im.height || im.width * im.height > 60000000) throw Error('أبعاد الصورة كبيرة');
      var ratio = Math.min(1, 2000 / Math.max(im.width, im.height)),
        c = document.createElement('canvas');
      c.width = Math.max(1, Math.round(im.width * ratio));
      c.height = Math.max(1, Math.round(im.height * ratio));
      var ctx = c.getContext('2d');
      ctx.fillStyle = '#ffffff';
      ctx.fillRect(0, 0, c.width, c.height);
      ctx.drawImage(im, 0, 0, c.width, c.height);
      var blob = await new Promise(resolve => c.toBlob(resolve, 'image/jpeg', 0.86));
      if (!blob || blob.size > max) throw Error('الصورة كبيرة');
      return blob;
    } finally {
      URL.revokeObjectURL(url);
    }
  }
  async function checkArchiveFile(file) {
    if (file.type === 'application/pdf') {
      if (file.size > 10485760) throw Error('ملف كبير');
      var head = new TextDecoder().decode(await file.slice(0, 5).arrayBuffer());
      if (head !== '%PDF-') throw Error('ملف PDF غير صالح');
      return file;
    }
    return cleanImage(file, 10485760);
  }

  const dock=document.querySelector('.mobile-dock');
  const dockAccount = dock.querySelector('[data-dock-route="account"]');

  function markDock() {
    var r = (location.hash || '#home').slice(1).split('/')[0];
    if (['login','register','reset','member-hub','member-services-admin','news-admin','martyrs-admin','admin','certificate','verify','membership','security','mfa','card','correspondence','correspondence-admin'].includes(r)) r = 'account';
    if (['history','heritage','archive','stories'].includes(r)) r = 'tree';
    if (r === 'events') r = 'news';
    Array.from(dock.querySelectorAll('a')).forEach(a => {
      if (a.dataset.dockRoute === r) a.setAttribute('aria-current', 'page');
      else a.removeAttribute('aria-current');
    });
  }
  window.addEventListener('hashchange', markDock);
  markDock();
  var headerActs = document.querySelector('header.site .acts'),
    guestLogin = headerActs.querySelector('a[href="#login"]'),
    guestRegister = headerActs.querySelector('a[href="#register"]');
  var signedAccount = make('a', headerActs, 'حسابي');
  signedAccount.href = '#account';
  signedAccount.className = 'btn btn-gold sm';
  signedAccount.hidden = true;

  function updateHeader(session) {
    guestLogin.hidden = !!session;
    guestRegister.hidden = true;
    signedAccount.hidden = !session;
    dockAccount.href = session ? '#account' : '#login';
    const dockText = dockAccount.querySelector('span');
    const caption = session ? 'حسابي' : 'دخول';
    if (dockText.textContent !== caption) dockText.textContent = caption;
    markDock();
    const primaryEntry = document.getElementById('family-primary-entry');
    const joinEntry = document.getElementById('family-join-entry');
    if (primaryEntry) {
      const label = session ? 'الانتقال إلى حسابي' : 'دخول الأعضاء';
      const href = session ? '#account' : '#login';
      if (primaryEntry.getAttribute('href') !== href) primaryEntry.href = href;
      if (primaryEntry.textContent !== label) primaryEntry.textContent = label;
    }
    if(joinEntry)joinEntry.hidden=!!session;
    document.querySelectorAll('[data-guest-entry]').forEach(a => {
      a.href = session ? '#account' : '#login';
      a.textContent = session ? 'حسابي' : 'تسجيل الدخول أو إنشاء حساب';
    });
  }
  var authReady = false,
    recoveredSession = null;

  function clearPrivate() {
    photoCache.clear();
    clearMail();mailShortcut.hidden=true;mailShortcut.textContent='مراسلاتي';
    adminEpoch++;adminCMSIndex++;adminCMSTask=null;adminNavTop.hidden=true;
    securityEpoch++;stopSecurityRefresh();
    hubNavigate=null;activeHubGroup='overview';activeServicePanel='requests';memberQuick.hidden=true;
    hubBody.replaceChildren();
    cms.replaceChildren();cms.hidden=true;
    adminNavigation.hidden=true;adminRefresh.hidden=true;adminMsg.textContent='';activeAdminPanel='overview';adminReports.replaceChildren();adminReports.hidden=true;adminIntro.hidden=true;
    adminRows.replaceChildren();directoryEpoch++;adminDirectory.replaceChildren();adminDirectory.hidden=true;clearMemberPrint();
    adminServiceBody.replaceChildren();
    newsEditorBody.replaceChildren();
    memorialEditorBody.replaceChildren();memorialEditorEpoch++;
    certBody.replaceChildren();
    mfaBody.replaceChildren();
    secBody.replaceChildren();
    $('#member-welcome').textContent = 'حساب العضو';
    $('#member-email').textContent = '';
    $('#member-number').textContent = '—';
    $('#account-status').textContent = '';
    delete $('#account-status').dataset.state;
    $('#completeForm').reset();
    $('#completeForm').hidden = true;
    hubLink.hidden = true;
    adminShortcut.hidden = true;
    certShortcut.hidden = true;
    printButton.hidden = downloadCertificate.hidden = true;
    clearDownloads();
    $('#change-password').reset();
    $('#account-note').textContent = '';
  }

  // Browser history can restore a frozen DOM without consulting HTTP caches.
  // Wipe private views before freezing, then bootstrap again from the current
  // session on restoration. Public pages without session state keep fast Back.
  let refreshAfterHistory = false;
  window.addEventListener('pagehide', event => {
    if (!event.persisted) return;
    const sensitive = Boolean(recoveredSession) || !authReady ||
      ['#login', '#register', '#reset', '#account', '#admin', '#member-hub',
       '#member-services-admin', '#news-admin', '#martyrs-admin', '#certificate',
       '#security', '#mfa', '#correspondence', '#correspondence-admin'].includes(location.hash);
    if (!sensitive) return;
    refreshAfterHistory = true;
    document.documentElement.hidden = true;
    authReady = false;
    recoveredSession = null;
    clearPrivate();
    discardRecovery();
    $('#logForm').reset();
    $('#regForm').reset();
    resetForm.reset();
  });
  window.addEventListener('pageshow', event => {
    if (event.persisted && refreshAfterHistory) location.reload();
  });
  guestLogin.hidden = false;
  signedAccount.hidden = true;

  function reconcileSession(session) {
    recoveredSession = session;
    updateHeader(session);
    if (session && ['#login', '#account'].includes(location.hash)) {
      if (location.hash !== '#account') location.hash = 'account';
      else guardPrivate(account);
    }
  }
  window.addEventListener('hashchange', function() {
    if (!authReady) return;
    if (location.hash === '#login' && recoveredSession) {
      location.hash = 'account';
      return;
    }
    if (location.hash === '#account') guardPrivate(account);
  });
  route();
  // Public routes must not wait for authentication recovery on slow connections.
  const initialHash=location.hash;
  const initialPublicRoute=initialHash===''||initialHash==='#home'||initialHash==='#news'||initialHash.startsWith('#news/')||['#history','#tree','#archive','#verify'].includes(initialHash)||initialHash.startsWith('#verify/');
  if(initialPublicRoute)extraRoute();
  else if(initialHash==='#reset')showReset();
  try {
    client().auth.onAuthStateChange((event, session) => {
      if (!authReady) return;
      const previousUser=recoveredSession?.user.id;
      if(previousUser&&previousUser!==session?.user.id){
        clearPrivate();
        $('#regForm').reset();syncWa();$('#logForm').reset();
        if(session?.user.id || !recoveryBusy){
          discardRecovery();bindRecoveryAccount(null);resetForm.reset();
          recoveryIdentityReady=false;
        }
      }
      recoveredSession = session;
      updateHeader(session);
      if (event === 'SIGNED_OUT') {
        clearPrivate();
        if (['#account', '#admin', '#member-hub', '#member-services-admin', '#news-admin', '#martyrs-admin', '#certificate',
            '#security', '#mfa', '#correspondence', '#correspondence-admin'
          ].includes(location.hash)) location.hash = 'home';
      }
      if (event === 'SIGNED_IN' && location.hash === '#login') setTimeout(() => {
        if (location.hash === '#login') location.hash = 'account';
      }, 0);
    });
    client().auth.getSession().then(z => {
      authReady = true;
      if (z.error) {
        updateHeader(null);
        return;
      }
      reconcileSession(z.data.session);
      route();
      if(!initialPublicRoute||location.hash!==initialHash)extraRoute();
      if (location.hash === '#account' && !z.data.session) location.hash = 'login';
    }).catch(() => {
      authReady = true;
      updateHeader(null);
    });
  } catch (e) {
    authReady = true;
    updateHeader(null);
  }
})();

;
if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('./sw.js?v=33').catch(() => {});
}
let installPrompt;
window.addEventListener('beforeinstallprompt', e => {
  e.preventDefault(); installPrompt = e;
  const b = document.getElementById('install-app');
  if (b) b.hidden = false;
});
window.addEventListener('appinstalled',()=>{installPrompt=null;const b=document.getElementById('install-app');if(b)b.hidden=true;});
document.addEventListener('DOMContentLoaded', () => {
  const footer=document.querySelector('footer.site .copy');if(!footer)return;
  const standalone=matchMedia('(display-mode: standalone)').matches||navigator.standalone===true;
  if(standalone)return;
  const ios=/iPhone|iPad|iPod/.test(navigator.userAgent)||(navigator.platform==='MacIntel'&&navigator.maxTouchPoints>1);
  const b = document.createElement('button');b.type='button';
  b.id = 'install-app'; b.className = 'btn btn-gold sm';
  b.textContent = 'تثبيت تطبيق العائلة';
  b.hidden = !installPrompt&&!ios;
  b.onclick = async () => {
    if (installPrompt) {try{await installPrompt.prompt();}finally{installPrompt=null;b.hidden=true;}}
    else if(ios) {const message=document.getElementById('install-help');message.hidden=!message.hidden;}
  };
  footer.appendChild(b);
  if(ios){const p=document.createElement('p');p.id='install-help';p.hidden=true;p.setAttribute('role','status');p.textContent='من Safari اختر مشاركة، ثم إضافة إلى الشاشة الرئيسية.';footer.appendChild(p);}
});

/* Public destinations only. No request, query history or account data. */
(() => {
  'use strict';
  const root = document.documentElement;
  const section = document.querySelector('#v-home .next-services');
  if (!section) return;
  const categories = ['الخدمات الرئيسية', 'العضوية', 'التكافل والدعم', 'العائلة والتراث', 'الكل'];
  const destinations = [
    [1, '#register', 'طلب عضوية جديدة', 'تسجيل إنشاء حساب انضمام تقديم', 'user'],
    [1, '#login', 'دخول الأعضاء', 'تسجيل حساب متابعة طلب شهادة بطاقة', 'card'],
    [1, '#reset', 'استعادة كلمة المرور', 'نسيت السر الباسورد الدخول رمز استرجاع حساب', 'shield'],
    [1, '#verify', 'التحقق من العضوية', 'فحص شهادة بطاقة تأكيد صلاحية qr', 'shield'],
    [2, './families/', 'التكافل الأسري', 'أسرة عائلات أسر مساعدة مساعدات احتياجات تسجيل تحديث إغاثة', 'care'],
    [2, '#initiatives', 'المبادرات العائلية', 'المشاركة مجتمع تطوع', 'heart'],
    [2, '#contact', 'تواصل مع الإدارة', 'مساعدة شكوى شكاوى تصحيح اتصال الدعم استفسار', 'inbox'],
    [2, './trust/', 'مركز الثقة', 'حماية أمان خصوصية بيانات', 'shield'],
    [3, './genealogy/', 'شجرة العائلة', 'نسب أنساب فروع قرابة سجل', 'network'],
    [3, './martyrs/', 'شهداء العائلة', 'الشهيد ذكرى', 'heart'],
    [3, '#news', 'أخبار العائلة', 'إعلانات إعلان مستجدات', 'news'],
    [3, '#events', 'المناسبات', 'فعاليات تقويم مواعيد', 'cal'],
    [3, '#history', 'تاريخ العائلة', 'تراث برهم الجذور', 'landmark'],
    [3, '#stories', 'حكايات العائلة', 'قصص ذاكرة', 'quote'],
    [3, '#archive', 'الأرشيف والتراث', 'وثائق صور', 'archive']
  ];

  function normalize(value) {
    return value.toLowerCase().normalize('NFKD').replace(/[\u0640\u064b-\u065f\u0670]/g, '')
      .replace(/ة/g, 'ه').replace(/ى/g, 'ي').replace(/[^\p{L}\p{N}]+/gu, ' ').trim()
      .replace(/(^| )ال(?=\S{3})/g, '$1');
  }

  function matches(index, words) {
    return words.every(word => index.includes(word));
  }

  function mount() {
    const finder = section.querySelector('.service-finder');
    const input = finder.querySelector('input');
    const clear = finder.querySelector('button');
    const filters = finder.querySelector('.service-filters');
    const status = finder.querySelector('[role=status]');
    const results = section.querySelector('#service-results');
    const popular = section.querySelector('.next-bento');
    const empty = section.querySelector('.service-empty');
    const guide = section.querySelector('.service-guide');
    const questions = Array.from(guide.querySelectorAll('details'), detail => ({
      detail, index: normalize(detail.textContent)
    }));
    const format = new Intl.NumberFormat('ar');
    let group = 0;
    const entries = destinations.map(([category, href, title, synonyms, icon]) => {
      const link = document.createElement('a');
      link.href = href;
      const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
      const use = document.createElementNS(svg.namespaceURI, 'use');
      use.setAttribute('href', '#i-' + icon);
      svg.setAttribute('aria-hidden', 'true');
      svg.append(use);
      link.append(svg, title);
      results.append(link);
      return {category, link, index: normalize(title + ' ' + synonyms)};
    });

    const buttons = categories.map((title, i) => {
      const button = document.createElement('button');
      button.type = 'button';
      button.textContent = title;
      button.addEventListener('click', () => {
        group = i;
        input.value = '';
        render();
      });
      filters.append(button);
      return button;
    });

    function render() {
      const query = normalize(input.value);
      const words = query.split(' ');
      const featured = !query && group === 0;
      let count = 0;
      for (const entry of entries) {
        const show = query ? matches(entry.index, words) : group === 4 || group === entry.category;
        entry.link.hidden = !show;
        if (show) count++;
      }
      buttons.forEach((button, i) => button.setAttribute('aria-pressed', String(!query && group === i)));
      clear.hidden = !input.value;
      popular.hidden = !featured;
      let answers = 0;
      for (const {detail, index} of questions) {
        detail.hidden = Boolean(query) && !matches(index, words);
        if (!detail.hidden) answers++;
      }
      guide.hidden = answers === 0;
      results.hidden = featured || !count;
      empty.hidden = featured || count > 0 || answers > 0;
      const summary = [];
      if (count) summary.push('الخدمات (' + format.format(count) + ')');
      if (query && answers) summary.push('الأسئلة الشائعة (' + format.format(answers) + ')');
      status.textContent = featured ? '' : summary.join(' · ') || 'لم نجد نتيجة مطابقة';
    }

    function reset() {
      group = 0;
      input.value = '';
      render();
      input.focus();
    }
    input.addEventListener('input', render);
    input.addEventListener('keydown', event => {
      if (event.isComposing) return;
      if (event.key === 'Escape') reset();
      if (event.key === 'Enter' && (!results.hidden || (!guide.hidden && popular.hidden))) {
        event.preventDefault();
        (results.querySelector('a:not([hidden])') || guide.querySelector('details:not([hidden]) summary'))?.focus();
      }
    });
    clear.addEventListener('click', reset);
    section.querySelector('.service-empty button').addEventListener('click', reset);
    const jump = document.querySelector('#find-service');
    jump.addEventListener('click', () => {
      finder.scrollIntoView({block:'start'});
      input.focus({preventScroll:true});
    });
    guide.querySelectorAll('details').forEach(detail => {
      detail.addEventListener('toggle', () => {
        if (detail.open) guide.querySelectorAll('details[open]').forEach(other => {
          if (other !== detail) other.open = false;
        });
      });
    });
    render();
    jump.hidden = finder.hidden = false;

    const shortcuts = document.querySelector('.portal-return');
    const publicViews = new Set(['home','news','stories','history','archive','membership','events',
      'initiatives','contact','privacy','heritage','community','search','notfound']);
    function syncShortcuts() {
      const route = (location.hash.slice(1) || 'home').split('/')[0];
      shortcuts.hidden = !publicViews.has(route);
    }
    syncShortcuts();
    window.addEventListener('hashchange', syncShortcuts);
    document.getElementById('portal-start').addEventListener('click', () => {
      document.getElementById('main-content').focus({preventScroll:true});
      window.scrollTo({top:0, behavior:'instant'});
    });
    document.getElementById('portal-services').addEventListener('click', () => {
      if (!section.closest('.view').hidden) {
        jump.click();
        return;
      }
      window.addEventListener('hashchange', () => {
        if (location.hash === '#home') jump.click();
      }, {once:true});
      location.hash = '#home';
    });

    const warning = document.getElementById('portal-offline');
    function connectivity() {
      warning.hidden = navigator.onLine !== false;
    }
    window.addEventListener('offline', connectivity);
    window.addEventListener('online', connectivity);
    connectivity();
    window.addEventListener('hashchange', () => {
      input.value = '';
      group = 0;
      render();
      const main = document.getElementById('main-content');
      if (document.activeElement === document.body || document.activeElement.closest('[hidden], #nav')) {
        main.focus({preventScroll:true});
      }
    });
  }
  // The host-specific stylesheet can finish before or after this deferred script.
  if (root.dataset.barhamNext) mount();
  else if (document.querySelector('link[href^="/cloudflare-2027.css"]')) {
    const observer = new MutationObserver(() => {
      if (!root.dataset.barhamNext) return;
      observer.disconnect();
      mount();
    });
    observer.observe(root, {attributes:true, attributeFilter:['data-barham-next']});
  }
})();
