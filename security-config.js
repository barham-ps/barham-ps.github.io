// Public configuration only. Never place provider secrets here.
// Enable the matching Supabase Auth CAPTCHA protection before deploying this configuration.
// Only the SDK and direct registry calls use this transport. Never forward
// account data on a redirect, use browser cookies, or cache an API response.
async function familyApiFetch(input, options = {}) {
  const request = new Request(input, {
    ...options, credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer'
  });
  const destination = new URL(request.url);
  if (destination.origin !== 'https://vfxxghfmkmgdqrczeowx.supabase.co' ||
      !/^\/(?:auth|rest|storage|functions)\/v1(?:\/|$)/.test(destination.pathname)) {
    throw new TypeError('Unexpected API destination');
  }
  return fetch(request);
}
window.FAMILY_SECURITY_CONFIG = Object.freeze({ apiFetch: familyApiFetch, hcaptchaSiteKey: '', turnstileSiteKey: '0x4AAAAAAGT1kvRKW-GYevUu', passkeysEnabled: true });
