-- Owner-managed pg_cron watchdog; no new API function, grants, baseline, or data writes.
-- Each run independently validates the prior recorder and current integrity.
DO $guard$
DECLARE latest family_private.architecture_guard_runs%ROWTYPE;
 stamp timestamptz:=pg_catalog.clock_timestamp();
 metrics jsonb;
 required text[]:=ARRAY[
   'tables_without_rls','unsafe_client_views','definer_without_path','private_table_grants',
   'public_schema_create','client_default_grants','private_column_grants','private_schema_access',
   'dangerous_table_grants','definer_public_execute','public_storage_buckets','rls_auto_enable_missing',
   'required_private_buckets_missing','audit_append_only_trigger_missing','audit_discrepancies',
   'audit_head_mismatch','audit_missing_events','audit_head_count_mismatch','authorization_surface_drift'
  ];
BEGIN
 SELECT * INTO latest FROM family_private.architecture_guard_runs ORDER BY checked_at DESC LIMIT 1;
 IF NOT FOUND OR latest.checked_at<stamp-interval '30 minutes' OR latest.checked_at>stamp THEN
  RAISE EXCEPTION 'architecture guard evidence is missing or stale';
 END IF;
 IF latest.passed IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'architecture guard reported failed controls';
 END IF;
 -- Check both the saved result and independently recomputed snapshot. Never replace the baseline.
 FOREACH metrics IN ARRAY ARRAY[latest.counters,family_private.architecture_guard_snapshot() || family_private.architecture_integrity_snapshot()] LOOP
  IF pg_catalog.jsonb_typeof(metrics) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'architecture metrics invalid'; END IF;
  IF NOT (metrics ?& required) OR EXISTS(SELECT 1 FROM pg_catalog.jsonb_each(metrics) AS item WHERE item.value IS DISTINCT FROM '0'::jsonb) THEN
   RAISE EXCEPTION 'architecture or audit integrity requires review';
  END IF;
 END LOOP;
END $guard$;
SELECT cron.schedule('architecture-integrity-watchdog-v3','4,19,34,49 * * * *',$job$DO $guard$
DECLARE latest family_private.architecture_guard_runs%ROWTYPE;
 stamp timestamptz:=pg_catalog.clock_timestamp();
 metrics jsonb;
 required text[]:=ARRAY[
   'tables_without_rls','unsafe_client_views','definer_without_path','private_table_grants',
   'public_schema_create','client_default_grants','private_column_grants','private_schema_access',
   'dangerous_table_grants','definer_public_execute','public_storage_buckets','rls_auto_enable_missing',
   'required_private_buckets_missing','audit_append_only_trigger_missing','audit_discrepancies',
   'audit_head_mismatch','audit_missing_events','audit_head_count_mismatch','authorization_surface_drift'
  ];
BEGIN
 SELECT * INTO latest FROM family_private.architecture_guard_runs ORDER BY checked_at DESC LIMIT 1;
 IF NOT FOUND OR latest.checked_at<stamp-interval '30 minutes' OR latest.checked_at>stamp THEN
  RAISE EXCEPTION 'architecture guard evidence is missing or stale';
 END IF;
 IF latest.passed IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'architecture guard reported failed controls';
 END IF;
 -- Check both the saved result and independently recomputed snapshot. Never replace the baseline.
 FOREACH metrics IN ARRAY ARRAY[latest.counters,family_private.architecture_guard_snapshot() || family_private.architecture_integrity_snapshot()] LOOP
  IF pg_catalog.jsonb_typeof(metrics) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'architecture metrics invalid'; END IF;
  IF NOT (metrics ?& required) OR EXISTS(SELECT 1 FROM pg_catalog.jsonb_each(metrics) AS item WHERE item.value IS DISTINCT FROM '0'::jsonb) THEN
   RAISE EXCEPTION 'architecture or audit integrity requires review';
  END IF;
 END LOOP;
END $guard$;$job$);
