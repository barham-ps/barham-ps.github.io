-- Reserve telemetry liveness capacity even during event floods. No personal data changes.
CREATE FUNCTION family_private.siem_budget_allows_v2(is_heartbeat boolean, minute_count bigint, day_count bigint)
RETURNS boolean LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER SET search_path='' AS $$
 SELECT minute_count>=0 AND day_count>=0
 AND minute_count < CASE WHEN is_heartbeat THEN 8 ELSE 112 END
 AND day_count < CASE WHEN is_heartbeat THEN 200 ELSE 2800 END
$$;
REVOKE ALL ON FUNCTION family_private.siem_budget_allows_v2(boolean,bigint,bigint) FROM PUBLIC,anon,authenticated,service_role;
CREATE OR REPLACE FUNCTION public.family_siem_ingest(p_id uuid,p_kind text,p_event_at timestamptz)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path='' AS $$
DECLARE stamp timestamptz; per_min bigint; per_day bigint; heartbeat boolean;
BEGIN
 IF coalesce(auth.jwt()->>'role','') <> 'service_role' THEN RAISE EXCEPTION 'Forbidden' USING ERRCODE='42501'; END IF;
 IF p_id IS NULL OR p_kind IS NULL OR p_kind NOT IN ('malformed_request','blocked_method','blocked_path','canary','scanner','rate_limited','csp_violation','asset_unavailable','health_probe') OR p_event_at IS NULL OR p_event_at < clock_timestamp()-interval '10 minutes' OR p_event_at > clock_timestamp()+interval '1 minute' THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(621129);
 IF EXISTS (SELECT 1 FROM family_private.siem_edge_events WHERE event_id=p_id) THEN RETURN true; END IF;
 stamp := clock_timestamp(); heartbeat := p_kind='health_probe';
 SELECT count(*) FILTER(WHERE received_at>stamp-interval '1 minute'),count(*)
 INTO per_min,per_day FROM family_private.siem_edge_events
 WHERE received_at>stamp-interval '24 hours' AND (kind='health_probe')=heartbeat;
 IF NOT family_private.siem_budget_allows_v2(heartbeat,per_min,per_day) THEN RETURN false; END IF;
 INSERT INTO family_private.siem_edge_events(event_id,kind) VALUES(p_id,p_kind);
 RETURN true;
END $$;
REVOKE ALL ON FUNCTION public.family_siem_ingest(uuid,text,timestamptz) FROM PUBLIC,anon,authenticated;
GRANT EXECUTE ON FUNCTION public.family_siem_ingest(uuid,text,timestamptz) TO service_role;
-- 15-minute expected heartbeat; report stale after three missed intervals, never silently normal.
CREATE OR REPLACE FUNCTION family_private.security_monitor_state_v1(high_events integer, rate_events integer, mfa_removed integer, unprotected integer, heartbeat_age bigint)
RETURNS text LANGUAGE sql IMMUTABLE SECURITY INVOKER SET search_path='' AS $$
 SELECT CASE WHEN unprotected>0 OR (high_events>0 AND mfa_removed>0) THEN 'urgent'
 WHEN heartbeat_age IS NULL OR heartbeat_age>2700 THEN 'collector_stale'
 WHEN high_events>0 OR rate_events>=20 OR mfa_removed>0 THEN 'review'
 ELSE 'normal' END
$$;
REVOKE ALL ON FUNCTION family_private.security_monitor_state_v1(integer,integer,integer,integer,bigint) FROM PUBLIC,anon,authenticated,service_role;
DO $$ BEGIN
 IF NOT family_private.siem_budget_allows_v2(true,7,199)
 OR family_private.siem_budget_allows_v2(true,8,199)
 OR family_private.siem_budget_allows_v2(true,0,200)
 OR NOT family_private.siem_budget_allows_v2(false,111,2799)
 OR family_private.siem_budget_allows_v2(false,112,2799)
 OR family_private.siem_budget_allows_v2(false,0,2800)
 OR family_private.security_monitor_state_v1(0,0,0,0,2700)<>'normal'
 OR family_private.security_monitor_state_v1(0,0,0,0,2701)<>'collector_stale'
 OR family_private.security_monitor_state_v1(0,0,0,0,NULL)<>'collector_stale'
 OR family_private.security_monitor_state_v1(1,0,1,0,9000)<>'urgent'
 THEN RAISE EXCEPTION 'SIEM liveness regression'; END IF;
END $$;
SELECT family_private.sample_security_monitor_v1();
