# Six-layer blueprint implementation and operational boundaries

## Evidence (production, 2026-12-07)
Read-only catalog query: application schemas public (15/15), family_private (13/13),
family_identity_private (18/18), household_relief_private (2/2), storage (10/10)
have RLS enabled. The 11 auth-managed internal tables without RLS have zero
direct anon/authenticated CRUD grants; do not modify provider-managed internals.
All 14 counters from family_private.architecture_guard_snapshot() were zero.
Supabase advisor still reported 37 deliberately deny-by-default tables without
policies, security-definer RPC review warnings (10 anon and 34 authenticated),
and provider leaked-password protection disabled. Do not blanket revoke
legitimate RPCs or add permissive policies to silence the linter. Existing
negative authorization regression suites remain mandatory.

## Layer 1
Global no-store, default-deny CSP, no base URI, no script attributes, isolation,
secure reporting and HTTPS headers. COEP credentialless enforced only on the
21 aliases of 7 script-free public pages, report-only elsewhere to avoid
breaking real Turnstile frames and Supabase. No-store increases bandwidth usage.
GitHub Pages cannot emit these custom HTTP headers.

## Layer 2
Worker native rate limits: blocked paths and CSP reports use 20/minute;
admin entry paths have an independent 20/minute per edge location and source.
This protects static navigation, NOT the direct Supabase authentication API.
Existing database relief login and recovery budgets are stricter, with
8/minute per hashed bucket, not an IP quota. Keep server-side CAPTCHA and
database authorization. Pages WAF/managed rules/Bot Fight/Access and
Supabase Auth rate settings require provider dashboard permissions. No
claim of a global per-IP 20/minute guarantee. Static admin HTML does not
contain protected records; the underlying data requires server authorization.

## Layer 3
Verified RLS coverage and zero guard counters; no schema changes required.
Run check-public-credentials.py against the exact allowlisted release in CI,
in addition to existing Gitleaks history, secret scanning and dependency jobs.
No production secret values or records are collected.

## Layer 4
Offline local encryption utility: scripts/offline-vault/index.html, vault.js,
ui.js. Copy these files to a trusted offline device; open index.html locally.
AES-256-GCM with 128-bit tag, independently random 128-bit salt and 96-bit IV,
PBKDF2-HMAC-SHA256 600000 iterations, authenticated versioned binary header.
No network, no server key, no browser persistent storage. 32 MiB file cap.
Use a strong unique passphrase and test recovery. This utility encrypts
individual exports/backup files, not existing database rows or online form
submissions. True client-only database encryption requires an independently
designed access, search, sharing, recovery and migration model. Do not repurpose
login passwords or silently replace existing stored data.

## Layer 5
Existing Dependabot config, Gitleaks, CodeQL, dependency audit and signed
release provenance are separate from account passkeys and commit signing.
Enable two independent hardware keys/passkeys on GitHub, Cloudflare, Supabase
and email; verify a second key and recovery codes offline before disabling
SMS. Account changes require the owner/device. Repository native secret
scanning, push protection, Dependabot alerts, and verified commit enforcement
must be inspected in GitHub Settings; do not assume enabled from workflow code.

## Layer 6
Existing CSP collector sanitizes reports and sends fixed-schema telemetry to
the configured private SIEM. Verify real delivery using the private operational
evidence workflow; never transmit raw URLs or visitor identifiers. Existing
scripts/backup-encrypt.sh and backup-verify-restore.sh cover offline GPG
archive encryption and verified recovery. Offline vault provides a separate
local alternative for small files. Real backup copy requires the owner's
trusted encrypted computer and storage device; synthetic tests are not
evidence of an offline production backup.
