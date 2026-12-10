(function () {
  'use strict';
  const config = window.FAMILY_SECURITY_CONFIG || {};
  const conflictingProviders = Boolean(config.hcaptchaSiteKey && config.turnstileSiteKey);
  const provider = config.hcaptchaSiteKey ? 'hcaptcha' : 'turnstile';
  const key = config.hcaptchaSiteKey || config.turnstileSiteKey || '';
  const getApi = () => window[provider];
  const states = new WeakMap();
  let loading;
  function load() {
    if (getApi()) return Promise.resolve(getApi());
    if (!loading) loading = new Promise((resolve, reject) => {
      const script = document.createElement('script');
      script.src = provider === 'hcaptcha' ? 'https://js.hcaptcha.com/1/api.js?render=explicit&hl=ar' : 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
      script.async = true;
      const timer = setTimeout(() => { script.remove(); loading = null; reject(Error('CAPTCHA unavailable')); }, 30000);
      script.onload = () => { clearTimeout(timer); if (getApi()) resolve(getApi()); else { loading = null; reject(Error('CAPTCHA unavailable')); } };
      script.onerror = () => { clearTimeout(timer); script.remove(); loading = null; reject(Error('CAPTCHA unavailable')); };
      document.head.appendChild(script);
    });
    return loading;
  }
  async function prepare(form) {
    if (conflictingProviders) throw Error('Invalid CAPTCHA configuration');
    if (!key || !form || states.has(form)) return;
    const state = { id: null, token: '', ready: null };
    states.set(form, state);
    const container = document.createElement('div');
    container.setAttribute('aria-label', 'التحقق الأمني');
    form.insertBefore(container, form.querySelector('button[type="submit"]'));
    const status = document.createElement('p');
    status.setAttribute('role', 'status');
    status.hidden = true;
    container.after(status);
    const retry = document.createElement('button');
    retry.type = 'button';
    retry.textContent = 'إعادة التحقق الأمني';
    retry.hidden = true;
    status.after(retry);
    const clear = () => { status.hidden = true; retry.hidden = true; };
    const fail = message => { state.token = ''; status.textContent = message; status.hidden = false; retry.hidden = false; };
    retry.addEventListener('click', () => {
      state.token = '';
      clear();
      try { getApi().reset(state.id); } catch (_) { fail('تعذر إعادة التحقق. حدّث الصفحة أو افتحها في Chrome.'); }
    });
    state.ready = load().then(api => {
      state.id = api.render(container, {
        sitekey: key, theme: provider === 'hcaptcha' ? 'light' : 'auto', ...(provider === 'turnstile' ? {language:'ar', size:'flexible', retry:'auto', 'retry-interval':8000, 'refresh-expired':'auto', 'refresh-timeout':'auto'} : {}),
        callback: token => { state.token = token; clear(); },
        'expired-callback': () => { fail('انتهت صلاحية التحقق؛ أعد المحاولة.'); },
        'error-callback': () => { fail('تعذر التحقق الأمني. جرّب إعادة التحقق أو افتح الموقع في Chrome المحدث.'); return false; },
        'timeout-callback': () => { fail('انتهت مهلة التحقق؛ أعد المحاولة.'); }
      });
    });
    try { await state.ready; } catch (e) { container.remove(); status.remove(); retry.remove(); states.delete(form); throw e; }
  }
  async function token(form) {
    if (conflictingProviders) throw Error('Invalid CAPTCHA configuration');
    if (!key) return undefined;
    if (!form) throw Error('CAPTCHA form unavailable');
    await prepare(form);
    const state = states.get(form);
    await state.ready;
    if (!state.token) throw Error('أكمل التحقق الأمني أولًا ثم أعد المحاولة.');
    const value = state.token;
    state.token = '';
    return value;
  }
  function reset(form) {
    const state = states.get(form);
    if (state && state.id !== null) {
      state.token = '';
      try { getApi().reset(state.id); } catch (_) {}
    }
  }
  window.familyCaptcha = Object.freeze({ enabled: Boolean(key), provider, prepare, token, reset });
})();
