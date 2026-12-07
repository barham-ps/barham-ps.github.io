# Production architecture guard — 2026-12-07

Apply `database/architecture_default_deny.sql`, then `database/architecture_authorization_integrity.sql`, then `database/architecture_column_grant_guard.sql` once, in that order. All three migrations were applied in production via Supabase on 2026-12-07. Existing application table/sequence grants and service_role defaults are intentionally preserved; new postgres-created public tables/sequences require explicit client grants.

## Verification
Run as the trusted database owner (never from the browser):
```sql
select checked_at, passed, counters
from family_private.architecture_guard_runs
order by checked_at desc limit 1;
select jobname, schedule, active from cron.job
where jobname = 'architecture-security-guard-daily';
```
The first migration returned 9 zero counters and passed=true. The second returned 14 zero counters and passed=true. The third returned 17 zero counters and passed=true, covering column-level grants, required private buckets and the existing automatic RLS trigger. The active daily cron job checks at 03:17 (database cron timezone). The recorded results are metadata and aggregate counts only. No personal row contents or raw audit hashes are persisted. The daily job is scheduled but a future automatic execution has not yet been observed.

The private record and functions are not directly accessible to anon/authenticated/service_role. The fingerprint detects changes to effective client-callable function definitions, application table grants, and RLS policy definitions including storage policies. It is a baseline of observed production state, not an independent security audit. A legitimate authorization change needs owner review and an explicit rebaseline; do not automatically approve drift. The existing hash chain is checked for missing events, discrepancies and head mismatches. Neither the guard nor the baseline is tamper-proof against the database owner. The guard does not automatically disable operations, page external responders, or provide WORM storage. The results grow by one small row per scheduled run; no deletion or retention change was made.

## Deployment discipline
Use explicit grants with RLS in future migrations. Do not expose the guard schema or its functions via the Data API. Investigate a nonzero counter or missing recent run before approving a release. Verify business-specific authorization independently; a green metadata guard does not establish that every function implements correct authorization.
