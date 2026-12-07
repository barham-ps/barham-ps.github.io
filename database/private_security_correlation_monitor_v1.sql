-- Aggregate security observations only. No identity, IP, request metadata or raw log payloads.
-- Additive migration; never changes authentication, authorization or beneficiary records.
CREATE TABLE family_private.security_monitor_windows_v1 (
  sampled_at timestamptz PRIMARY KEY,
  edge_high integer NOT NULL CHECK (edge_high >= 0),
  edge_rate_limited integer NOT NULL CHECK (edge_rate_limited >= 0),
  auth_mfa_unenrolled integer NOT NULL CHECK (auth_mfa_unenrolled >= 0),
  missing_rls integer NOT NULL CHECK (missing_rls >= 0),
  heartbeat_age_seconds bigint CHECK (heartbeat_age_seconds >= 0),
  state text NOT NULL CHECK (state IN ('normal','review','urgent','collector_stale'))
);
ALTER TABLE family_private.security_monitor_windows_v1 ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON family_private.security_monitor_windows_v1 FROM PUBLIC,anon,authenticated,service_role;
CREATE FUNCTION family_private.security_monitor_state_v1(high_events integer, rate_events integer, mfa_removed integer, unprotected integer, heartbeat_age bigint)
RETURNS text LANGUAGE sql IMMUTABLE SECURITY INVOKER SET search_path='' AS $$
  SELECT CASE WHEN unprotected>0 OR (high_events>0 AND mfa_removed>0) THEN 'urgent'
    WHEN heartbeat_age IS NULL OR heartbeat_age>93600 THEN 'collector_stale'
    WHEN high_events>0 OR rate_events>=20 OR mfa_removed>0 THEN 'review'
    ELSE 'normal' END
$$;
REVOKE ALL ON FUNCTION family_private.security_monitor_state_v1(integer,integer,integer,integer,bigint) FROM PUBLIC,anon,authenticated,service_role;
CREATE FUNCTION family_private.sample_security_monitor_v1()
RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path='' AS $$
DECLARE stamp timestamptz:=clock_timestamp();
  h integer; r integer; m integer; p integer; age_seconds bigint;
BEGIN
  SELECT count(*) FILTER(WHERE kind IN ('canary','asset_unavailable')),
         count(*) FILTER(WHERE kind='rate_limited')
    INTO h,r FROM family_private.siem_edge_events WHERE received_at >= stamp-interval '15 minutes' AND received_at<=stamp;
  SELECT count(*) INTO m FROM auth.audit_log_entries WHERE created_at>=stamp-interval '15 minutes' AND created_at<=stamp AND payload->>'action'='mfa_factor_unenrolled';
  SELECT count(*) INTO p FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
   WHERE n.nspname='public' AND c.relkind IN ('r','p') AND NOT c.relrowsecurity;
  SELECT greatest(0, floor(extract(epoch FROM stamp-max(received_at))))::bigint INTO age_seconds
    FROM family_private.siem_edge_events WHERE kind='health_probe' AND received_at<=stamp;
  IF NOT EXISTS (SELECT 1 FROM family_private.siem_edge_events WHERE kind='health_probe' AND received_at<=stamp) THEN age_seconds:=NULL; END IF;
  INSERT INTO family_private.security_monitor_windows_v1 VALUES
    (date_bin(interval '15 minutes',stamp,timestamptz '2000-01-01 00:00:00+00'),h,r,m,p,age_seconds,
     family_private.security_monitor_state_v1(h,r,m,p,age_seconds))
  ON CONFLICT (sampled_at) DO UPDATE SET edge_high=excluded.edge_high,edge_rate_limited=excluded.edge_rate_limited,
     auth_mfa_unenrolled=excluded.auth_mfa_unenrolled,missing_rls=excluded.missing_rls,
     heartbeat_age_seconds=excluded.heartbeat_age_seconds,state=excluded.state;
  DELETE FROM family_private.security_monitor_windows_v1 WHERE sampled_at<stamp-interval '14 days';
END
$$;
REVOKE ALL ON FUNCTION family_private.sample_security_monitor_v1() FROM PUBLIC,anon,authenticated,service_role;
-- Test classifier before scheduling; no synthetic events added to production records.
DO $$ BEGIN
  IF family_private.security_monitor_state_v1(0,0,0,0,60) <> 'normal'
     OR family_private.security_monitor_state_v1(1,0,1,0,60) <> 'urgent'
     OR family_private.security_monitor_state_v1(0,0,0,1,60) <> 'urgent'
     OR family_private.security_monitor_state_v1(0,0,0,0,NULL) <> 'collector_stale'
     OR family_private.security_monitor_state_v1(0,20,0,0,60) <> 'review'
     OR family_private.security_monitor_state_v1(0,0,0,0,93601) <> 'collector_stale'
  THEN RAISE EXCEPTION 'security monitor state regression'; END IF;
END $$;
SELECT family_private.sample_security_monitor_v1();
SELECT cron.schedule('family-security-monitor-v1','7,22,37,52 * * * *',$job$SELECT family_private.sample_security_monitor_v1();$job$);
