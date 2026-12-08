-- Reviewed production schedule-only change. Preserves the historical baseline,
-- the existing function, privileges, and audit trail; never clears drift.
do $guard$
declare target bigint;
begin
  select jobid into strict target from cron.job
  where jobname='architecture-security-guard-daily'
    and active and command='select family_private.record_architecture_guard();';
  perform cron.alter_job(target,schedule:='2,17,32,47 * * * *');
end $guard$;
select family_private.record_architecture_guard() as architecture_guard_passed;
