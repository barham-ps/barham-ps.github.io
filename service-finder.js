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
