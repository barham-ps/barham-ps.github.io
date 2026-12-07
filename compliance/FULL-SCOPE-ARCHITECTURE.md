# Full-scope architecture and release malware scan

## Production database
Apply database/architecture_full_scope_append_only.sql after the prior architecture migrations. Applied successfully in production, 2026-12-07. All 19 counters zero; passed=true. Extends metadata monitoring to household_relief_private (its schema USAGE is required by invoker wrappers; CREATE and direct table grants are not allowed); routine definitions, client and service_role grants, sequences, triggers and unsafe exposed views. Guard checks include the digest-chain append-only statement trigger. UPDATE and DELETE were rejected in a rolled-back zero-row probe. INSERT remains available to the audit writer. Database owner can disable a trigger; this is not external WORM storage. Personal event records are not made immutable by this migration. Existing legitimate authorization changes require reviewed rebaseline; no silent approvals.

The database/architecture_household_negative_tests.sql suite was executed against production with a synthetic AAL1 JWT and no real session. All 10 admin wrapper/helper calls returned SQLSTATE 42501; no changes committed. This is not a full penetration test.

## ClamAV
The new pull-request, main-push, daily and manually triggered workflow scans the built public release using the official signed ClamAV signature updater, positive EICAR and negative clean controls. Update, scan error, limit or detection fails the job. Logs are reduced to outcome and count; raw scan logs are not published; no production credentials, uploads, or user data are passed to the scanner. This is scheduled release scanning, not a persistent daemon or user attachment scanning, nor a release gate until required-check configuration is independently verified. A first successful run is needed before claiming operational scanner validation.

## Boundaries
No paid service, persistent host, new external data destination, production data export, or forced history rewrite. Existing public branch protection remains enabled. Schedules can be delayed by GitHub. Continue to use existing private attachment quarantine and audited restore workflows. ClamAV is not a replacement for EDR, runtime IDS, or independent human penetration testing.
