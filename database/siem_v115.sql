-- V115: bounded first-party SIEM. Never stores request URLs, IPs, user IDs, tokens or payloads.
CREATE TABLE IF NOT EXISTS family_private.siem_edge_events (
  event_id uuid PRIMARY KEY,
  kind text NOT NULL CHECK (kind IN ('malformed_request','blocked_method','blocked_path','canary','scanner','rate_limited','csp_violation','asset_unavailable','health_probe')),
  received_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE family_private.siem_edge_events ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON family_private.siem_edge_events FROM PUBLIC,anon,authenticated,service_role;
CREATE INDEX IF NOT EXISTS siem_edge_events_received_idx ON family_private.siem_edge_events(received_at);
CREATE OR REPLACE FUNCTION public.family_siem_ingest(p_id uuid,p_kind text,p_event_at timestamptz)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path='' AS $$
BEGIN
 IF coalesce(auth.jwt()->>'role','') <> 'service_role' THEN RAISE EXCEPTION 'Forbidden' USING ERRCODE='42501'; END IF;
 IF p_id IS NULL OR p_kind IS NULL OR p_kind NOT IN ('malformed_request','blocked_method','blocked_path','canary','scanner','rate_limited','csp_violation','asset_unavailable','health_probe') OR p_event_at IS NULL OR p_event_at < clock_timestamp()-interval '10 minutes' OR p_event_at > clock_timestamp()+interval '1 minute' THEN RETURN false; END IF;
 -- A global bounded queue, even if several edge locations send simultaneously.
 PERFORM pg_advisory_xact_lock(621129);
 IF EXISTS (SELECT 1 FROM family_private.siem_edge_events WHERE event_id=p_id) THEN RETURN true; END IF;
 IF (SELECT count(*) FROM family_private.siem_edge_events WHERE received_at > clock_timestamp()-interval '1 minute')>=120 OR (SELECT count(*) FROM family_private.siem_edge_events WHERE received_at > clock_timestamp()-interval '24 hours')>=3000 THEN RETURN false; END IF;
 INSERT INTO family_private.siem_edge_events(event_id,kind) VALUES(p_id,p_kind);
 RETURN true;
END $$;
REVOKE ALL ON FUNCTION public.family_siem_ingest(uuid,text,timestamptz) FROM PUBLIC,anon,authenticated;
GRANT EXECUTE ON FUNCTION public.family_siem_ingest(uuid,text,timestamptz) TO service_role;
CREATE OR REPLACE FUNCTION family_private.siem_summary()
RETURNS jsonb LANGUAGE sql STABLE SECURITY INVOKER SET search_path='' AS $$
 SELECT jsonb_build_object(
 'events_24h',(SELECT count(*) FROM family_private.siem_edge_events WHERE received_at>=now()-interval '24 hours' AND kind<>'health_probe'),
 'high_24h',(SELECT count(*) FROM family_private.siem_edge_events WHERE received_at>=now()-interval '24 hours' AND kind IN ('canary','asset_unavailable')),
 'latest_at',(SELECT max(received_at) FROM family_private.siem_edge_events),
 'heartbeat_at',(SELECT max(received_at) FROM family_private.siem_edge_events WHERE kind='health_probe'),
 'by_kind',coalesce((SELECT jsonb_agg(to_jsonb(s) ORDER BY s.kind) FROM (SELECT kind,count(*) AS total FROM family_private.siem_edge_events WHERE received_at>=now()-interval '24 hours' AND kind<>'health_probe' GROUP BY kind)s),'[]'::jsonb)
 )
$$;
REVOKE ALL ON FUNCTION family_private.siem_summary() FROM PUBLIC,anon,authenticated,service_role;
-- Expire only SIEM's non-personal events; never touch the application's original audit records.
SELECT cron.schedule('family-siem-retention-v115','23 3 * * *',$job$DELETE FROM family_private.siem_edge_events WHERE received_at<now()-interval '14 days'$job$);

CREATE OR REPLACE FUNCTION public.family_security_summary()
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
BEGIN
 IF auth.uid() IS NULL OR NOT public.family_is_admin() THEN RAISE EXCEPTION 'Forbidden' USING errcode='42501'; END IF;
 RETURN jsonb_build_object(
 'mfa_enabled', EXISTS(SELECT 1 FROM auth.mfa_factors WHERE user_id=auth.uid() AND status='verified'),
 'current_aal', auth.jwt()->>'aal',
 'sessions',(SELECT count(*) FROM auth.sessions WHERE user_id=auth.uid() AND (not_after IS NULL OR not_after>now())),
 'private_buckets',(SELECT count(*) FROM storage.buckets WHERE NOT public),
 'security_inventory',jsonb_build_object(
   'public_tables',(SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p')),
   'missing_rls',(SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p') AND NOT c.relrowsecurity),
   'storage_total',(SELECT count(*) FROM storage.buckets),
   'public_buckets',(SELECT count(*) FROM storage.buckets WHERE public),
   'required_private_buckets',(SELECT count(*) FROM storage.buckets WHERE id IN ('family-news','family-archive','family-martyr-photos','family-public-content','family-request-files') AND NOT public),
   'upload_limits_verified',(SELECT count(*) FROM storage.buckets WHERE (id in ('family-news','family-martyr-photos','family-public-content') and file_size_limit>0 and file_size_limit<=5242880 and allowed_mime_types is not null and cardinality(allowed_mime_types)>0 and allowed_mime_types <@ array['image/jpeg','image/png','image/webp']::text[]) or (id='family-archive' and file_size_limit>0 and file_size_limit<=10485760 and allowed_mime_types is not null and cardinality(allowed_mime_types)>0 and allowed_mime_types <@ array['image/jpeg','image/png','image/webp','application/pdf']::text[]) or (id='family-request-files' and file_size_limit>0 and file_size_limit<=10485760 and allowed_mime_types is not null and cardinality(allowed_mime_types)>0 and allowed_mime_types <@ array['image/jpeg','application/pdf']::text[]))
 ),
 'events_7d',(SELECT count(*) FROM family_private.security_events WHERE occurred_at>now()-interval '7 days'),
 'recent_events',coalesce((SELECT jsonb_agg(to_jsonb(e) ORDER BY e.occurred_at DESC) FROM (SELECT action,resource,occurred_at FROM family_private.security_events ORDER BY occurred_at DESC LIMIT 100)e),'[]'::jsonb),
 'recent_reviews',coalesce((SELECT jsonb_agg(to_jsonb(e)) FROM (SELECT action FROM public.member_audit_events ORDER BY id DESC LIMIT 10)e),'[]'::jsonb),
 'generated_at',now(),
 'daily_activity',coalesce((SELECT jsonb_agg(jsonb_build_object('day',d.day::date,'operations',coalesce(e.total,0),'auth_events',coalesce(a.total,0)) ORDER BY d.day)
 FROM generate_series((now() AT TIME ZONE 'Asia/Gaza')::date-6,(now() AT TIME ZONE 'Asia/Gaza')::date,interval '1 day') d(day)
 LEFT JOIN (SELECT (occurred_at AT TIME ZONE 'Asia/Gaza')::date AS day,count(*) AS total FROM family_private.security_events WHERE occurred_at>=((now() AT TIME ZONE 'Asia/Gaza')::date-6)::timestamp AT TIME ZONE 'Asia/Gaza' GROUP BY 1)e ON e.day=d.day::date
 LEFT JOIN (SELECT (created_at AT TIME ZONE 'Asia/Gaza')::date AS day,count(*) AS total FROM auth.audit_log_entries WHERE created_at>=((now() AT TIME ZONE 'Asia/Gaza')::date-6)::timestamp AT TIME ZONE 'Asia/Gaza' GROUP BY 1)a ON a.day=d.day::date),'[]'::jsonb),
 'auth_events_7d',(SELECT count(*) FROM auth.audit_log_entries WHERE created_at>=now()-interval '7 days'),
 'auth_latest_at',(SELECT max(created_at) FROM auth.audit_log_entries),
 'auth_actions',coalesce((SELECT jsonb_agg(to_jsonb(e) ORDER BY e.total DESC) FROM (SELECT CASE WHEN payload->>'action' IN ('login','logout','signup','user_signedup','user_updated','user_deleted','password_recovery_requested','token_refreshed','token_revoked','mfa_factor_enrolled','mfa_factor_unenrolled','mfa_challenge_verified','user_recovery_requested','user_confirmation_requested','user_invited') THEN payload->>'action' ELSE 'other' END AS action,count(*) AS total FROM auth.audit_log_entries WHERE created_at>=now()-interval '7 days' GROUP BY 1)e),'[]'::jsonb),
 'attachments',coalesce((SELECT jsonb_agg(to_jsonb(e)) FROM (SELECT attachment_scan_status AS state,count(*) AS total FROM public.family_member_requests WHERE attachment_requested GROUP BY 1)e),'[]'::jsonb),
 'relief_captcha_required',(SELECT captcha_required FROM family_identity_private.settings WHERE singleton),
 'siem',family_private.siem_summary(),
 'latest_scan',(SELECT jsonb_build_object('scanned_at',scanned_at,'checks',checks) FROM family_private.security_scan_reports WHERE actor_id=auth.uid() ORDER BY scanned_at DESC LIMIT 1)
 );
END;
$function$
;
REVOKE EXECUTE ON FUNCTION public.family_security_summary() FROM PUBLIC,anon;
GRANT EXECUTE ON FUNCTION public.family_security_summary() TO authenticated;

