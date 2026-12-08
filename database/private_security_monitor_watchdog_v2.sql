-- Keep historical observations unknown until sampled; do not approve or replace the baseline.
ALTER TABLE family_private.security_monitor_windows_v1 ADD COLUMN authorization_drift boolean;
CREATE OR REPLACE FUNCTION family_private.sample_security_monitor_v1()
RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path='' AS $$
DECLARE stamp timestamptz:=clock_timestamp();
 h integer; r integer; m integer; p integer; age_seconds bigint; drift boolean;
BEGIN
 SELECT count(*) FILTER(WHERE kind IN ('canary','asset_unavailable')),
        count(*) FILTER(WHERE kind='rate_limited')
 INTO h,r FROM family_private.siem_edge_events WHERE received_at>=stamp-interval '15 minutes' AND received_at<=stamp;
 SELECT count(*) INTO m FROM auth.audit_log_entries WHERE created_at>=stamp-interval '15 minutes' AND created_at<=stamp AND payload->>'action'='mfa_factor_unenrolled';
 SELECT count(*) INTO p FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='public' AND c.relkind IN ('r','p') AND NOT c.relrowsecurity;
 SELECT floor(extract(epoch FROM stamp-max(received_at)))::bigint INTO age_seconds
 FROM family_private.siem_edge_events WHERE kind='health_probe' AND received_at<=stamp;
 -- Use the existing reviewed baseline, not the current database as a new trusted baseline.
 SELECT (SELECT fingerprint FROM family_private.architecture_surface_baseline WHERE singleton)
 IS DISTINCT FROM family_private.architecture_surface_fingerprint() INTO drift;
 INSERT INTO family_private.security_monitor_windows_v1(sampled_at,edge_high,edge_rate_limited,auth_mfa_unenrolled,missing_rls,heartbeat_age_seconds,state,authorization_drift)
 VALUES(date_bin(interval '15 minutes',stamp,timestamptz '2000-01-01 00:00:00+00'),h,r,m,p,age_seconds,
 CASE WHEN drift THEN 'urgent' ELSE family_private.security_monitor_state_v1(h,r,m,p,age_seconds) END,drift)
 ON CONFLICT(sampled_at) DO UPDATE SET edge_high=excluded.edge_high,edge_rate_limited=excluded.edge_rate_limited,
 auth_mfa_unenrolled=excluded.auth_mfa_unenrolled,missing_rls=excluded.missing_rls,
 heartbeat_age_seconds=excluded.heartbeat_age_seconds,state=excluded.state,authorization_drift=excluded.authorization_drift;
 DELETE FROM family_private.security_monitor_windows_v1 WHERE sampled_at<stamp-interval '14 days';
END $$;
REVOKE ALL ON FUNCTION family_private.sample_security_monitor_v1() FROM PUBLIC,anon,authenticated,service_role;
-- Separate fail-closed check: report a scheduler failure in the job log without rolling back the recorded sample.
CREATE FUNCTION family_private.security_monitor_assert_v2()
RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path='' AS $$
DECLARE latest family_private.security_monitor_windows_v1%ROWTYPE;
BEGIN
 SELECT * INTO latest FROM family_private.security_monitor_windows_v1 ORDER BY sampled_at DESC LIMIT 1;
 IF NOT FOUND OR latest.sampled_at<clock_timestamp()-interval '35 minutes' THEN RAISE EXCEPTION 'security monitor sample stale'; END IF;
 IF latest.authorization_drift IS DISTINCT FROM false THEN RAISE EXCEPTION 'security authorization baseline requires review'; END IF;
 IF latest.heartbeat_age_seconds IS NULL OR latest.heartbeat_age_seconds>2700 THEN RAISE EXCEPTION 'security collector heartbeat stale'; END IF;
 IF latest.state='urgent' THEN RAISE EXCEPTION 'security monitor urgent state'; END IF;
END $$;
REVOKE ALL ON FUNCTION family_private.security_monitor_assert_v2() FROM PUBLIC,anon,authenticated,service_role;
SELECT family_private.sample_security_monitor_v1();
SELECT cron.schedule('family-security-monitor-watchdog-v2','9,24,39,54 * * * *',$job$SELECT family_private.security_monitor_assert_v2();$job$);
