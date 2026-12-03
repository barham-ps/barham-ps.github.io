self.addEventListener('install', e => e.waitUntil(self.skipWaiting()));
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', e => {
  const request = e.request;
  const url = new URL(request.url);
  if (request.method !== 'GET' || request.mode !== 'navigate' ||
      url.origin !== self.location.origin || !url.href.startsWith(self.registration.scope)) return;
  e.respondWith(fetch(request, { cache: 'no-store' }).catch(() => new Response(
    '<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>آل برهم — دون اتصال</title><main><h1>آل برهم</h1><p>لا يوجد اتصال بالإنترنت حاليًا. لم تُخزّن بيانات حسابك على هذا الجهاز بواسطة عامل الخدمة.</p><p>يمكنك العودة عند توفر الاتصال. لم تُرسل أي طلبات عضوية أو تغييرات أثناء عدم الاتصال.</p><p><a href="./">إعادة المحاولة</a></p></main></html>', {
      status: 503,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'Content-Security-Policy': "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
        'Referrer-Policy': 'no-referrer',
        'X-Content-Type-Options': 'nosniff'
      }
    })));
});

// Only the fixed, public news route may be opened by a notification.
self.addEventListener('notificationclick', e => {
  if(e.notification.tag !== 'barham-public-announcement') return;
  e.notification.close();
  e.waitUntil(self.clients.openWindow(new URL('./#news',self.registration.scope).href));
});
