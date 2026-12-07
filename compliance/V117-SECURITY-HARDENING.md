# V117 — security hardening following the 7 Dec 2026 audit
This change is scoped to existing owner-controlled sites and shared backend.
No public-facing layout or personal data changes.

## Pages CSP reporting
The exact same-origin POST /__security/csp route accepts legacy and modern CSP
reports (8 KiB maximum, maximum ten reports, fixed directives, same-origin check).
Only the directive/disposition enums are forwarded to the existing private
telemetry pipeline through the exact owned Worker collector. No raw URL, IP,
headers, token or script sample is forwarded. Per-isolate request and concurrency
budgets limit local amplification; the existing Worker has native and global
budgets. Fail closed on malformed/upstream failures. This is an application
control, not a provider-wide WAF. HEAD/GET must return 405, invalid POST 400.
A successful synthetic POST is needed to prove transport to the Worker; verify
private SIEM delivery separately (without reading real member rows).
GitHub Pages cannot implement HTTP response headers or a dynamic collector.

## Relief registration
Only after server-verified Turnstile, the Edge Function checks a padded public
HIBP password range (five SHA-1 hex characters, no password, suffix or identity).
Reject known compromised passwords and fail closed for new registrations if
the provider is unavailable. The existing no-data CAPTCHA probe bypasses both
the password and database calls intentionally. The legacy registration RPC is
closed by v117_relief_registration_acl.sql after the new Edge Function is
deployed. A disabled CAPTCHA flag now disables registration in the client;
no automatic insecure fallback. Existing update, login and recovery work as
before. This does not enable native Supabase Auth leaked-password enforcement,
nor screen passwords in direct relief reset RPCs. Native Auth requires supported
provider plan and independent tests. Do not upgrade billing automatically.

## Acceptance
- Verify SRI, public build and all targeted Node/Python checks.
- Compare deployed Edge Function source/version; no-data negative proof only.
- Apply catalog migration with active CAPTCHA and service-role grant checks.
- Verify live exact Pages endpoint, headers and safe one-off synthetic event.
- Remaining public SECURITY DEFINER functions are intentional API interfaces,
  including token-authenticated relief flows and public certificate verification;
  all examined definitions have fixed search_path. Per-function access tests
  still require isolated accounts. Historic household-code invoker wrappers
  need their private schema grants; no blanket revocation or record deletion.
- No paid WAF, native leaked-password plan, offsite immutable backup, dedicated
  ClamAV server or independent pentest were provisioned. Do not claim activation.
- Keep GitHub canonical authentication/Passkey and existing membership links;
  migration of auth origins requires a separately tested decision.
