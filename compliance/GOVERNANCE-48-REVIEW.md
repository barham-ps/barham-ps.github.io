# 48-control governance and resilience review — 2026-12-04

Scope: owned GitHub Pages portal and separate Cloudflare Worker, with Supabase Auth and data services. This is an implementation evidence matrix, not a certification or proof of production activation. "Prepared" means a code or document exists; provider controls need independent live verification. The prior 40-control matrix remains the detailed baseline.

| # | Requested institutional control | Repository evidence / remaining action |
|---|---|---|
| 1 | Edge traffic rules | ATOMIC edge path/UA guard and native rate limiter; owner zone WAF and geographic rules not established. |
| 2 | Automated traffic management | ATOMIC heuristic, rate limit and Turnstile; zone Bot Fight Mode requires owner console. |
| 3 | SPF + DKIM + DMARC | Verified sending-domain DNS and SMTP required; test alignment before reject. |
| 4 | CAA | Owner-controlled DNS domain required. |
| 5 | DNSSEC | Zone/registrar DS configuration required. |
| 6 | CT monitoring | Owner domain and alert routing required. |
| 7 | TLS 1.3 | Cloudflare transport and HTTPS evidence workflows; actual negotiation must be rechecked. |
| 8 | Hybrid ML-KEM | scripts/pqc-probe.sh is local synthetic capability check, not production PQC negotiation. |
| 9 | Strict CSP | Local libraries and no inline script/eval; existing inline styles necessary until migrated. |
| 10 | CSP reporting | Bounded collector in worker/guard.mjs; private aggregate event logs, owner alert setup. |
| 11 | HSTS preload | Existing one-year header, no preload of provider-owned shared domains. |
| 12 | SRI | Hash-pinned browser SDK and QR; CI verifies upstream bytes. Dynamic captcha provider excluded. |
| 13 | COOP/COEP/CORP | COOP/CORP configured; COEP staging compatibility pending. |
| 14 | Trusted Types | Cloudflare report-only; DOM sink migration and compatibility needed before enforcement. |
| 15 | Permissions/Referrer | Existing camera/mic/location denial and stricter no-referrer retained. |
| 16 | Self-hosted assets | Local fonts, icons, SDK and QR with licenses; captcha provider-hosted. |
| 17 | Zero Trust Access | Owner-controlled independent identity gateway/Access policy required; AAL2 is not Cloudflare Access. |
| 18 | Passkeys | UI feature flag false until relying-party and recovery validation. |
| 19 | FIDO2 attestation | Owner IdP policy and approved hardware required; do not claim generic passkeys attest hardware. |
| 20 | MFA | Database admin AAL2 and member MFA regressions; verify live provider enrollment. |
| 21 | HIBP | Client k-anonymity check; native enforcement limited by service plan. |
| 22 | Secure session cookies | Require trusted backend-for-frontend for HttpOnly; not implementable in static JS. |
| 23 | Token rotation | Verify Auth/provider refresh rotation and revocation. |
| 24 | Consistent errors | Existing generic login/recovery output; direct Auth and timing validation pending. |
| 25 | New activity notification | Owner Auth notification and synthetic email verification needed. |
| 26 | Turnstile | Existing public config; verify server-side provider contract. |
| 27 | Rate limiting | Native edge and database verification guards; owner Auth limits independent. |
| 28 | Silent validation | ATOMIC client honeypot and timing signal on signup/login/recovery; not authoritative for API. |
| 29 | RLS | Existing SQL plus synthetic isolation regressions; staging and provider deployment evidence required. |
| 30 | CORS | Restrictive attachment edge-function origins; REST/Auth authorization and provider CORS separate. |
| 31 | UUID / HMAC | Nonsequential certificate token, manual digest and rate-guard SQL. |
| 32 | Private storage | Quarantine SQL and scanner integration; storage/provider verification required. |
| 33 | Magic bytes | PDF/JPEG scanner checks; other upload surfaces remain to be verified. |
| 34 | UUID names | Multiple randomized storage-path flows; bucket-by-bucket review required. |
| 35 | EXIF | Browser JPEG reconstruction exists; server-wide sanitization not verified. |
| 36 | Secure downloads | Existing controlled downloads, static nosniff; verify actual signed responses and disposition. |
| 37 | Minimization | Privacy governance and allowlisted build, owner-approved data retention/deletion schedule required. |
| 38 | SBOM / SLSA | CycloneDX dependency workflow and signed release attestation; new deterministic release SHA-256 per-file manifest. No SLSA level claim. |
| 39 | Secret scanning | Gitleaks history + public release checks; owner verifies push protection. |
| 40 | Dependabot | GitHub Actions automated updates; browser SDK/QR hash-preserving upgrades are reviewed. |
| 41 | Signed commits / branch rules | GitHub owner verified-signature controls and required checks; use reviewed PRs. |
| 42 | Runtime observability / eBPF | Worker structured logs; eBPF agent requires owner-managed host/kernel, not static Pages/Workers. |
| 43 | Canary | Dedicated ATOMIC synthetic route with rate-limited Telegram option and bounded self-audit. |
| 44 | Immutable audit | Existing audit table/RPC and backup lock utilities; external write-once retention and independence need deployment. |
| 45 | Uptime / integrity | Scheduled monitoring and complete release byte-parity checks; independent owner alert destination pending. |
| 46 | OWASP ASVS | Existing compliance CONTROL-MATRIX and security regressions; full independently assessed ASVS level not claimed. |
| 47 | Resilience / chaos | Existing isolated staging load and backup/restore drills; no destructive production chaos tests. |
| 48 | security.txt | Existing RFC 9116 canonical file and owner contact. |

## ATOMIC deployment and operational handoff

- Worker uses the existing static ASSETS binding with worker-first routing, no recursive upstream fetch. Monitor Workers free-tier request budget; public GitHub Pages is separate and cannot execute a Worker.
- Set `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` privately as Cloudflare Worker secrets. Do not put either in Git or send in chat. Telegram is disabled safely without both secrets and native alert-rate binding.
- Alerts contain fixed reason and decoy category, UTC time and UUID trace, not raw IP, user-agent, arbitrary URL, headers, personal records or credentials. The limiter is per Cloudflare location (not globally exact).
- Do not impose three-second tarpits on production; promptly deny and rate-limit to conserve resources. Existing sensitive paths retain uniform 404; synthetic/new decoys return 403. Existing unauthorized methods remain 405 and CSP report POST remains supported.
- Browser guard is defense-in-depth, not a proof of prevention: CSP applies before script execution, whereas MutationObserver runs afterward. Global prototype freezing, nonce generation without matching HTML, and forced top-window navigation would break or misrepresent the portal. Existing strict CSP and safer framing fallback retained.
- Run `node scripts/atomic-verify.mjs` only after deployment; it performs three bounded requests against the owned Worker, never reads private bodies, and reports headers, synthetic canary and denial. Confirm delivery in the owner Telegram chat separately.

### Daily Arabic operational report
- Cloudflare Cron Trigger `0 16 * * *` (16:00 UTC; 18:00 Palestine winter time, 19:00 summer time).
- Checks 11 public page URLs, 5 public asset URLs, the Cloudflare Pages mirror and its response headers, the deployed Worker asset binding, security response headers, internal denial paths and rate-limit readiness. Fixed, read-only probes; no private data, accounts or arbitrary targets are scanned.
- Synthetic internal guard probes do not emit incident messages. The existing immediate ATOMIC notification format and event rate-budget are unchanged; the daily report uses a distinct rate-limit key and log marker.
- Reports show individual success/failure and an aggregate result in Arabic. A Telegram API acceptance is logged separately from the audit result. Failed delivery produces a failed scheduled invocation; no credentials, recipient IDs or response bodies are logged.
- This is operational monitoring, not a comprehensive penetration test or proof that all vulnerabilities are absent.
