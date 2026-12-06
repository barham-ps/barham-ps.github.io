# Relief registration and session-security update

The registration migration adds a private, initially disabled `captcha_required` gate. Existing registrations remain available during rollout. When enabled, the existing public registration endpoint refuses direct requests; only a server-verified Turnstile proof can trigger the service-role-only RPC. The proof is bound to origin hostname and action; only its SHA-256 digest is stored temporarily to prevent duplicate redemption. No raw token, password or beneficiary record is logged. Provider outages fail closed rather than silently bypassing CAPTCHA.

## Activation gate (operator)
1. Configure the existing Turnstile widget for the two approved public domains (and Worker mirror if used). Store the widget secret as `RELIEF_TURNSTILE_SECRET` in Supabase Edge Function secrets. Do not put it in GitHub, browser config, chat, or logs.
2. Deploy the `relief-register` function and migration, and test with synthetic inputs in a separate authorized staging project. Confirm valid proof, expired/duplicate rejection, hostname/action validation, wrong origin, outage and accessibility. Confirm lower-privilege callers cannot execute the verified RPC.
3. After verifying the real secret and test, enable the private flag using the database operator account. Disable it only under a documented rollback decision.
4. Keep actual beneficiary information out of test and AI services. The new password policy applies only at signup and password reset; existing accounts continue to accept their existing valid passwords. This is not full NIST compliance or leaked-password screening.

Other changes: revoke the server session by token hash during explicit lock, backgrounding, timeout or page exit (network delivery is best-effort; existing 5-minute server expiry remains enforced), prevent stale login responses from leaving active sessions, and fix monotonic rate windows. No arbitrary blocking by shared IP. Test cases in `tests/relief-captcha.test.mjs` use mock provider and database only.

## Limitations
A configured, tested secret is mandatory before enabling. The new endpoint and code do not alone establish production CAPTCHA enforcement. See the handbook register for additional provider/owner and research-only items.
