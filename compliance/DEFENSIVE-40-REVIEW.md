# 40-control defensive implementation review — 2026-12-04

Scope: barham-ps.github.io repository and the existing separately hosted Cloudflare Worker. Repository evidence is not proof that production provider settings are active. No real member accounts, credentials, or data were used in tests.

Legend: **Code** = implementation/configuration in repository, **Partial** = limited or deployment-dependent, **Owner** = provider-side action or staging verification needed. GitHub Pages does not consume Cloudflare's _headers or Worker routes.

| # | Requested control | Evidence and remaining work |
|---|---|---|
| 1 | Cloudflare WAF | Partial: worker/guard.mjs blocks sensitive paths and methods; zone-level WAF needs a domain controlled by the owner routed through Cloudflare. |
| 2 | Bot Fight Mode | Owner: Cloudflare zone control; do not equate Turnstile or the worker guard with Bot Fight Mode. |
| 3 | SPF/DKIM/DMARC reject | Owner: verified sending domain and mail provider, with alignment tested before reject; github.io and yahoo.com cannot be configured by this repository. |
| 4 | CAA | Owner: DNS authority for a custom domain. |
| 5 | DNSSEC | Owner: authoritative DNS zone plus registrar DS; signs DNS data rather than encrypting it. |
| 6 | CT monitoring | Owner: define owned domain, alert recipient and certificate-monitoring service. |
| 7 | TLS 1.2 minimum/1.3 | Partial: scripts/release_verify.py verifies with minimum TLS 1.2; provider transport settings remain separate. |
| 8 | Strict CSP | Code: script allowlist excludes unsafe-inline and unsafe-eval; local SDK and QR remove CDN from script-src. Inline styling remains needed for existing UI. |
| 9 | CSP reporting | Code: Cloudflare _headers report-uri and bounded/rate-limited worker collector; only allowlisted effective directive and disposition logged; no body, URLs, or samples. Verify deployment and configure alert routing in provider dashboard. |
| 10 | HSTS preload | Partial: one-year header at configurable edge. Preload intentionally not requested for shared provider hostnames; separate custom domain ownership and readiness required. |
| 11 | SRI | Code: SHA-384 for pinned SDK/QR (now same-origin); CI checks exact bytes. Dynamic provider CAPTCHA scripts cannot have a fixed hash. |
| 12 | COOP/COEP/CORP | Partial: COOP and CORP configured for Cloudflare/Vercel; COEP enforcement deferred until CAPTCHA and cross-origin storage flows work in staging. |
| 13 | Trusted Types | Partial: Cloudflare report-only directive, not enforcement. Must migrate DOM sinks and verify third-party libraries before enforcement. |
| 14 | Permissions / Referrer | Code: camera, microphone, location forbidden at configurable edge. Existing no-referrer deliberately retained (stricter than requested strict-origin-when-cross-origin). |
| 15 | Local assets | Code: font files and licensed pinned SDK/QR; CAPTCHA still provider-hosted by design. |
| 16 | Passkeys | Partial: UI prepared, flag intentionally false, stable RP and provider configuration plus recovery testing required. |
| 17 | MFA | Partial: member/admin AAL2 SQL and regressions; verify deployed configuration and TOTP enrollment with synthetic admin. |
| 18 | HIBP | Partial: k-anonymity in portal.js; native provider enforcement not available on existing free plan according to repository documentation. |
| 19 | Secure session cookies | Owner/architecture: static origin uses SDK sessions; HttpOnly requires a trusted backend-for-frontend, not JS-created cookies. |
| 20 | Refresh rotation | Owner: verify Auth provider rotation and global logout/revocation semantics. |
| 21 | Anti-enumeration | Partial: generic registration/login/recovery messaging; test direct Auth responses and timing using synthetic accounts. |
| 22 | New login alerts | Owner: configure and verify provider notification mail with synthetic mailbox; no real-account login tests performed. |
| 23 | Turnstile | Partial: public widget key configured; independently verify server token checking and account flows. |
| 24 | Rate limiting | Partial: Worker path/report limits and database verification guards; provider Auth IP/account rate settings need verification. |
| 25 | Honeypot / fill timing | Partial: No new client trap deployed; implement with accessibility and autofill tests, while direct Auth API remains outside client guard. |
| 26 | RLS | Partial: database policy and two-member isolation regression scripts; verify against isolated staging and deployment. |
| 27 | CORS | Partial: attachment scan function restricts two official origins; provider REST/Auth CORS and authorization are separate. |
| 28 | QR UUID/HMAC | Code: existing verification token, manual digest and rate-guard SQL; verify live token issuance without using member records. |
| 29 | Quarantine | Partial: private-request SQL and scanner edge function; actual private antivirus and signed-download paths require operational verification. |
| 30 | Magic bytes | Partial: scanner validates PDF/JPEG signatures; verify all upload surfaces at server, not just request attachments. |
| 31 | Random filenames | Partial: random UUID paths in multiple asset flows; review every bucket and path. |
| 32 | EXIF stripping | Partial: existing browser JPEG re-encoding is not server-wide sanitization; require verified server-side image reconstruction. |
| 33 | Attachment delivery | Partial: controlled downloads; signed object responses need server-side header verification; static nosniff configured. |
| 34 | Data minimization | Partial: PRIVACY-RESILIENCE.md and public allowlist; deletion/retention jobs must be validated by owner. |
| 35 | Secret scanning | Code: advanced-security.yml Gitleaks history/build scans; verify GitHub native scanning/push protection in settings. |
| 36 | Dependabot | Code: .github/dependabot.yml for Actions. Pinned vendored SDK/QR updates require deliberate version/hash/license review; existing CI audits SDK dependency graph. |
| 37 | Signed commits/branch protection | Owner: verified signing identities and required reviewed PR checks; do not lock the only administrator out. |
| 38 | Audit log | Partial: database/security_observability.sql and audit-related SQL; independence and immutability require external append-only storage. |
| 39 | Uptime/integrity | Code: scheduled production monitor and complete release verification; independent provider alerts still require setup. |
| 40 | security.txt | Code: /.well-known/security.txt, canonical contact and expiry, included in build; verify live reachability. |

Deployment gate: run the static build, Node regression suites and browser smoke tests; require approved review before production merge. Verify the live GitHub Pages and Cloudflare origins separately; do not claim all 40 are active or certified.
