# Portal upgrade: design-preserving release candidate — 2026-12-03

This is a reviewable release candidate, not a claim that the changes are deployed or that the service is independently certified. The existing emblem, color palette, homepage layout, account flows, and server authorization rules are unchanged.

## Implemented in this branch
- Installable web-app assets: original emblem-derived 192/512 PNG icons, stable manifest ID, iOS guidance, install-completion state. The service worker continues network-only navigation and does not cache account data.
- Public search: bounded pagination (500 items per public source), type and relevance/date filters, exact source allowlist and published-only predicate, cancellation on route change, accessible busy state. It is not an unbounded database-wide search.
- News: priority on first featured cover, existing signed URL and on-demand gallery logic retained.
- Digital membership: direct verification link independent of QR library availability and session guard after QR load.
- Optional announcement alerts: generic public announcement notification while the page is visible and online, checked every two minutes. No private data, push subscription, server notification delivery or alerts when the app is closed.
- SEO: explicit alternate language URLs; existing sitemap, canonical, metadata and public landing pages retained. Search-engine indexing is not guaranteed.
- Accessibility/mobile: scoped target-size, wrapping and small-screen fixes for new controls; existing keyboard and reduced-motion features retained. WCAG 2.2 AA conformance remains unverified.

## Live verification (authorized synthetic checks)
On 2026-12-03 the preexisting security_isolation_regression and member_mfa_production_regression scripts returned true on the identified production database. The synthetic users were confirmed absent following rollback. Aggregate inventory showed 15/15 regular tables in the public schema with RLS and 5/5 storage buckets non-public; the security event and authentication audit tables exist. This scope is not the historical whole-database table count. Tests do not establish every role, endpoint, Storage object path, real-login flow, or independent penetration testing.

## Operational dependencies — do not mark complete without evidence
| Control | Existing implementation / required action | Acceptance evidence |
|---|---|---|
| Passkeys | Existing gated client integration; keep disabled until provider configuration and supported HTTPS RP ID/origins are established. | Two-device enrollment, login, revocation and recovery; no bypass of administrative MFA. |
| WAF | Existing Worker deny rules and headers are not a managed WAF. Route a domain controlled by the owner through Cloudflare, configure ruleset and rate limits, protect API origin separately. | Confirm WAF events and expected rule behavior on staging; verify actual DNS/host coverage. |
| Independent penetration test | Existing automated scanners are not independent. Commission a scoped authorized external review (staging and synthetic accounts). | Signed report, remediation and retest. |
| Role isolation | Existing regression scripts and live synthetic checks cover selected member and MFA paths. | Extend fixtures for anonymous, pending, suspended, admin AAL1/AAL2, object downloads, revoked sessions, and every privileged RPC. |
| Malware scanning | Existing private adapter, quarantine and scan function. Never fail open. | Owner-controlled scanner endpoint and secret configured; isolated benign and EICAR fixture tests plus failure-mode tests. |
| Leaked passwords | Existing client-side HIBP check. Enable provider-side leaked-password prevention on supported plan. | Synthetic leaked-password rejection by direct server API; ordinary strong password accepted. |
| SIEM and suspicious login alerts | Existing private events and auth audit log; no proven external delivery. Configure authorized private destination, narrowly scoped log drain, alert rules and retention. | Synthetic suspicious-login event received, notification to approved recipients, no credentials or personal details in exports. |
| Backups and restore | Existing encrypted backup and isolated restore scripts; no evidence of complete recent production backup. | Private encrypted backup of DB and Storage, immutable retention, restoration drill in isolated environment, approved RPO/RTO. |
| Audit logs | Existing private security events and Auth audit tables. | Verify actor/action/resource/time for privileged operations, retention, append-only/least privilege, and admin read authorization. |

Never expose scanner credentials, backup contents, access tokens, private logs, family identity records or member data in public repository artifacts. Do not loosen authorization, CAPTCHA, MFA or quarantine to make a check pass.
