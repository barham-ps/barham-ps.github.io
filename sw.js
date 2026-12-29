self.addEventListener('install', e => e.waitUntil(self.skipWaiting()));
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
// Only protect portal documents. Preserve redirects and other Pages projects.
function protectPortal(response) {
  if (response.status !== 200 || response.redirected ||
      !/^text\/html(?:;|$)/i.test(response.headers.get('Content-Type') || '')) return response;
  const url = new URL(response.url);
  if (url.origin !== self.location.origin ||
      !/^\/(?:en\/)?(?:index\.html)?$/.test(url.pathname)) return response;

  const headers = new Headers(response.headers);
  headers.append('Content-Security-Policy', "frame-ancestors 'none'");
  headers.set('X-Frame-Options', 'DENY');
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Referrer-Policy', 'no-referrer');
  headers.set('Cache-Control', 'no-store');
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

self.addEventListener('fetch', e => {
  const request = e.request;
  const url = new URL(request.url);
  if (request.method !== 'GET' || request.mode !== 'navigate' ||
      url.origin !== self.location.origin || !url.href.startsWith(self.registration.scope)) return;
  e.respondWith(fetch(request, { cache: 'no-store' }).then(protectPortal, () => new Response(
    '<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>آل برهم — تعذر الاتصال</title></head><body><main><h1>تعذر الاتصال بالبوابة</h1><p>تحقق من اتصال الإنترنت ثم أعد فتح الصفحة نفسها. لم يحفظ عامل الخدمة نسخة من بيانات حسابك.</p><p>إذا كنت قد أرسلت طلبًا قبل انقطاع الاتصال، فتحقق من حالته عند عودة الخدمة قبل إرساله مرة أخرى.</p><p><a href="">إعادة محاولة فتح الصفحة</a></p><p lang="en" dir="ltr">Connection unavailable. Check your connection and retry this page. If you previously submitted a request, check its status before submitting again.</p></main></body></html>', {
      status: 503,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'Content-Security-Policy': "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
        'Referrer-Policy': 'no-referrer',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'X-Robots-Tag': 'noindex, nofollow, noarchive',
        'Permissions-Policy': 'camera=(), microphone=(), geolocation=()'
      }
    })));
});

// Only the fixed, public news route may be opened by a notification.
self.addEventListener('notificationclick', e => {
  if(e.notification.tag !== 'barham-public-announcement') return;
  e.notification.close();
  e.waitUntil(self.clients.openWindow(new URL('./#news',self.registration.scope).href));
});
