/* Host-scoped presentation only; shared application functionality is untouched. */
(() => {
  'use strict';
  const host = location.hostname.toLowerCase();
  const cloudflare = host === 'barham-ps.pages.dev' ||
    /^[a-z0-9-]+\.barham-ps\.pages\.dev$/.test(host) ||
    host === 'barham-ps-github-io.m0had-b0rh0m.workers.dev';
  if (!cloudflare || document.documentElement.hasAttribute('data-barham-next')) return;
  const stylesheet = document.createElement('link');
  stylesheet.rel = 'stylesheet';
  stylesheet.href = '/cloudflare-2027.css?v=1';
  stylesheet.integrity = 'sha384-F8u2GjyI4t90iN4tigd2+5GZWJ5vFfnCJq+OTrXjUoesHH4tKAyO/ZUed2cSvSgp';
  stylesheet.crossOrigin = 'anonymous';
  stylesheet.addEventListener('load', () => {
    document.documentElement.dataset.barhamNext = '2027';
    document.querySelectorAll('[data-next-only]').forEach(element => {element.hidden = false;});
  }, {once:true});
  document.head.append(stylesheet);
})();
