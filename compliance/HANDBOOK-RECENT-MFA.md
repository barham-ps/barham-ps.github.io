# Handbook pp. 53–58 — targeted second review

Scope: both official static origins and the existing albarham Supabase backend. No change to public styling, public registration, existing household data, or external recipients.

- Signed JWT AMR (TOTP), active AAL2 verified administrator, five-minute recent-authentication limit with a 30-second maximum clock-skew allowance. Server rejects stale/missing, malformed, non-TOTP and future timestamps. Browser prechecks 270 seconds and prompts again via the existing verified authenticator; it is not the security boundary.
- Full/masked registry, complete PDF and Excel, institution-specific consented exports, and aggregate export event use the recent MFA requirement. Draft-only correspondence remains available with ordinary admin MFA. The aggregate export event also calls the existing atomic export budget and breaker, closing a coverage gap.
- Database migration: `database/handbook_recent_mfa.sql`. Apply only after both admin pages with the updated SRI are deployed. Synthetic timestamp cases and catalog privilege assertions fail the migration upon regression. No beneficiary rows are read by these assertions.
- Node tests mock the identity provider and verify canceled/rejected MFA never accesses the report; the actual administrator must prove a real TOTP login and export using authorized synthetic/staging data. Do not publish live user or audit details.
- This is a short authorization window, not a new separate export role or a one-time grant; the downloaded file remains under operator control. Closing the breaker cannot retract previously released data.
- GitHub Pages does not apply Cloudflare custom response headers. Its client-side CSP and HTTPS do not establish edge WAF parity.
- Provider-managed leaked-password blocking remains a provider-plan/configuration item; browser k-anonymity checks are not a substitute. Full WAF/Bot Management, account passkey enrollment, external immutable backup restoration, and research-only cryptography require independent evidence. Do not mark these as active merely because code or a checklist exists.

Acceptance: local regression, SRI, build, deployment and migration evidence must be recorded separately. Never equate a successful CI run with successful end-user MFA or complete coverage of the handbook.
