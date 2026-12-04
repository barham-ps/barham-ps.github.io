# Pages mirror and portal hardening — 2026-12-04

## Architecture and deployment
- Canonical, public entry point and Supabase Site URL remain https://barham-ps.github.io/ .
- Additional Git-connected Cloudflare Pages project: `barham-ps`, branch `main`, framework None, build `sh scripts/build-pages.sh`, output `dist`.
- Do not publish the repository root: the existing allowlisted build excludes database migrations, tests, source for the Worker, internal compliance material and backend functions.
- The existing Worker remains deployed independently; the scheduled Telegram report and immediate ATOMIC event alerts remain there. Static Pages must not advertise the dynamic ATOMIC marker.
- Cloudflare Pages applies `_headers`; GitHub Pages cannot set arbitrary HTTP response headers. Its existing CSP/referrer HTML metadata is retained.
- HSTS adds includeSubDomains and preload directives; this is not a claim of browser preload-list registration. Existing no-referrer is stronger than strict-origin-when-cross-origin. Local fonts, exact Supabase origin, HIBP and CAPTCHA providers remain allowlisted; no unnecessary third-party wildcards are introduced.

## Auth and file protection
- Supabase Auth default Site URL preserved; explicit production callback URLs for Pages and the two existing origins added rather than a wildcard. Turnstile hostname list expanded to the exact mirror hostname, existing hosts retained.
- Supabase dashboard confirmed server-side CAPTCHA protection enabled with Turnstile. Signup/sign-in budget changed from 15 to 5 per five-minute IP interval (the provider's fixed window, not 5 failed requests per 15 minutes).
- Generic login/recovery feedback remains anti-enumeration. Private requests and archive downloads require RLS-authorized signing for only 60 seconds. The transient signed URL must stay off the DOM, storage and logs. Refuse cross-origin/redirect responses, keep the local Blob download flow and attachment quarantine.
- The attachment-scanning Edge Function CORS allowlist includes only exact owned origins and retains JWT verification, RLS checks and private scanner gates.
- Live metadata audit: all 15 public tables had RLS enabled; all 5 storage buckets were private. The transactional two-member isolation regression passed and rolled back synthetic fixtures. No member records were exported to perform this audit.
- Privacy approval date and existing consent version are displayed; canonical links remain on the primary site.
- The daily Arabic report now checks the Pages mirror and its headers in addition to the original 33 checks.

## Limits
- A CSP or HSTS meta tag is not a substitute for response headers. No A+ score is claimed without actual external verification.
- No purchased/custom DNS zone is controlled for the canonical github.io hostname; branded email/SPF/DKIM/DMARC requires an owned domain and mail provider. Retain the existing authorized address and mail settings, without inventing DNS ownership.
- Server-side leaked-password enforcement, private scanner availability and public SECURITY DEFINER findings must not be claimed fixed solely because the frontend or RLS tests pass. Public RPCs are individually reviewed; private schemas intentionally deny ordinary access.
