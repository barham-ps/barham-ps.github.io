-- Read-only, synthetic identity tests. Never runs with a real user's JWT.
BEGIN READ ONLY;
DO $acl$ DECLARE r record; f oid; BEGIN
 FOR r IN SELECT * FROM (VALUES
    ('public.family_admin_export_authorize(text,text)', false, true, false, 'search_path=""'),
    ('public.family_admin_export_subject()', false, true, false, 'search_path=""'),
    ('public.family_admin_list()', false, true, true, 'search_path=""'),
    ('public.family_admin_request_senders(uuid[])', false, true, true, 'search_path=""'),
    ('public.family_admin_review(uuid,text,text)', false, true, true, 'search_path=""'),
    ('public.family_auth_mail_available()', true, true, true, 'search_path=""'),
    ('public.family_auth_mail_claim(uuid)', false, false, true, 'search_path=""'),
    ('public.family_auth_mail_finish(uuid,text)', false, false, true, 'search_path=""'),
    ('public.family_auth_mail_reserve(integer)', false, false, true, 'search_path=""'),
    ('public.family_identity_admin_activity()', false, true, true, 'search_path=""'),
    ('public.family_identity_admin_add_institution(text,text,boolean)', false, true, true, 'search_path=""'),
    ('public.family_identity_admin_correct(text,text,text,integer)', false, true, true, 'search_path=""'),
    ('public.family_identity_admin_disable_institution(uuid)', false, true, true, 'search_path=""'),
    ('public.family_identity_admin_export_event(text)', false, true, true, 'search_path=""'),
    ('public.family_identity_admin_institution_report(uuid,boolean)', false, true, true, 'search_path=""'),
    ('public.family_identity_admin_institutions()', false, true, true, 'search_path=""'),
    ('public.family_identity_admin_private_report(boolean,text)', false, true, true, 'search_path=""'),
    ('public.family_identity_admin_report()', false, true, true, 'search_path=""'),
    ('public.family_identity_admin_reset(text,boolean)', false, true, true, 'search_path=""'),
    ('public.family_identity_admin_review(text,text)', false, true, true, 'search_path=""'),
    ('public.family_identity_admin_settings(boolean,boolean)', false, true, true, 'search_path=""'),
    ('public.family_identity_admin_summary()', false, true, true, 'search_path=""'),
    ('public.family_identity_delete(text,boolean)', true, false, true, 'search_path=""'),
    ('public.family_identity_login(text,text)', true, false, true, 'search_path=""'),
    ('public.family_identity_logout(text)', true, false, false, 'search_path=""'),
    ('public.family_identity_recovery_preflight(text,text)', false, false, true, 'search_path=""'),
    ('public.family_identity_register_v2(text,text,text,text,integer,text,boolean,integer)', false, false, true, 'search_path=""'),
    ('public.family_identity_register_verified(text,text,text,text,integer,text,boolean,integer,text)', false, false, true, 'search_path=""'),
    ('public.family_identity_register(text,text,text,text,integer,text,boolean)', false, false, true, 'search_path=""'),
    ('public.family_identity_reset_password(text,text,text)', false, false, true, 'search_path=""'),
    ('public.family_identity_share_options(text)', true, false, true, 'search_path=""'),
    ('public.family_identity_share_set(text,uuid,boolean)', true, false, true, 'search_path=""'),
    ('public.family_identity_status()', true, true, true, 'search_path=""'),
    ('public.family_identity_update_v2(text,text,text,integer,integer)', true, false, true, 'search_path=""'),
    ('public.family_identity_update(text,text,text,integer)', false, false, true, 'search_path=""'),
    ('public.family_is_admin()', false, true, true, 'search_path=""'),
    ('public.family_mail_claim(uuid)', false, false, true, 'search_path=""'),
    ('public.family_mail_dispatch_failed(uuid,text)', false, false, true, 'search_path=""'),
    ('public.family_mail_finish(uuid,text)', false, false, true, 'search_path=""'),
    ('public.family_mail_reserve(integer)', false, false, true, 'search_path=""'),
    ('public.family_my_certificate()', false, true, true, 'search_path=""'),
    ('public.family_run_security_scan()', false, true, true, 'search_path=""'),
    ('public.family_security_scan_history()', false, true, true, 'search_path=""'),
    ('public.family_security_summary()', false, true, true, 'search_path=""'),
    ('public.family_siem_ingest(uuid,text,timestamp with time zone)', false, false, true, 'search_path=""'),
    ('public.family_verify_certificate(uuid)', true, true, true, 'search_path=""'),
    ('public.family_verify_membership_number(text,text)', true, true, true, 'search_path=""'),
    ('public.family_verify_membership_number(text)', false, false, true, 'search_path=""'),
    ('public.rls_auto_enable()', false, false, true, 'search_path=pg_catalog'),
    ('public.submit_family_application(text,text,text,boolean)', false, true, true, 'search_path=""')
 ) AS expected(signature, can_anon, can_authenticated, can_service, search_path_config) LOOP
  f := to_regprocedure(r.signature);
  IF f IS NULL OR NOT EXISTS(SELECT 1 FROM pg_proc WHERE oid=f AND prosecdef)
     OR has_function_privilege('anon',f,'EXECUTE') IS DISTINCT FROM r.can_anon
     OR has_function_privilege('authenticated',f,'EXECUTE') IS DISTINCT FROM r.can_authenticated
     OR has_function_privilege('service_role',f,'EXECUTE') IS DISTINCT FROM r.can_service
     OR NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=f AND p.proconfig @> ARRAY[r.search_path_config]::text[])
     OR EXISTS(SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) acl WHERE p.oid=f AND acl.grantee=0 AND acl.privilege_type='EXECUTE')
  THEN RAISE EXCEPTION 'Unexpected ACL: %',r.signature; END IF;
 END LOOP;
 IF (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.prosecdef) <> 50 THEN RAISE EXCEPTION 'SECURITY DEFINER inventory changed; review individually'; END IF;
END $acl$;
SET LOCAL ROLE authenticated;
SELECT set_config('request.jwt.claims','{"sub":"00000000-0000-4000-8000-000000000001","role":"authenticated","aal":"aal2","session_id":"00000000-0000-4000-8000-000000000002"}',true);
DO $test$ BEGIN
  BEGIN PERFORM public.family_admin_export_authorize(NULL::text,NULL::text); RAISE EXCEPTION 'family_admin_export_authorize: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_admin_list(); RAISE EXCEPTION 'family_admin_list: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_admin_request_senders(ARRAY[]::uuid[]); RAISE EXCEPTION 'family_admin_request_senders: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_admin_review(NULL::uuid,NULL::text,NULL::text); RAISE EXCEPTION 'family_admin_review: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_identity_admin_activity(); RAISE EXCEPTION 'family_identity_admin_activity: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_identity_admin_add_institution(NULL::text,NULL::text,false); RAISE EXCEPTION 'family_identity_admin_add_institution: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_identity_admin_correct(NULL::text,NULL::text,NULL::text,NULL::integer); RAISE EXCEPTION 'family_identity_admin_correct: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_identity_admin_disable_institution(NULL::uuid); RAISE EXCEPTION 'family_identity_admin_disable_institution: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_identity_admin_export_event(NULL::text); RAISE EXCEPTION 'family_identity_admin_export_event: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_identity_admin_institution_report(NULL::uuid,false); RAISE EXCEPTION 'family_identity_admin_institution_report: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_identity_admin_institutions(); RAISE EXCEPTION 'family_identity_admin_institutions: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_identity_admin_private_report(false,NULL::text); RAISE EXCEPTION 'family_identity_admin_private_report: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_identity_admin_report(); RAISE EXCEPTION 'family_identity_admin_report: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_identity_admin_reset(NULL::text,false); RAISE EXCEPTION 'family_identity_admin_reset: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_identity_admin_review(NULL::text,NULL::text); RAISE EXCEPTION 'family_identity_admin_review: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_identity_admin_settings(NULL::boolean,NULL::boolean); RAISE EXCEPTION 'family_identity_admin_settings: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_identity_admin_summary(); RAISE EXCEPTION 'family_identity_admin_summary: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_run_security_scan(); RAISE EXCEPTION 'family_run_security_scan: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_security_scan_history(); RAISE EXCEPTION 'family_security_scan_history: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_security_summary(); RAISE EXCEPTION 'family_security_summary: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.submit_family_application(NULL::text,NULL::text,NULL::text,true); RAISE EXCEPTION 'submit_family_application: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_identity_share_options('invalid-token'); RAISE EXCEPTION 'family_identity_share_options: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_identity_share_set('invalid-token',NULL::uuid,false); RAISE EXCEPTION 'family_identity_share_set: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  IF public.family_is_admin() IS DISTINCT FROM false OR public.family_admin_export_subject() IS DISTINCT FROM false THEN RAISE EXCEPTION 'forged administrator identity'; END IF;
  IF EXISTS(SELECT 1 FROM public.family_my_certificate()) THEN RAISE EXCEPTION 'certificate disclosed'; END IF;
  BEGIN PERFORM public.family_identity_delete('invalid-token',true); RAISE EXCEPTION 'family_identity_delete: role isolation failed'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_identity_login('invalid-id','invalid'); RAISE EXCEPTION 'family_identity_login: role isolation failed'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_identity_logout('invalid-token'); RAISE EXCEPTION 'family_identity_logout: role isolation failed'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_identity_update_v2('invalid-token',NULL,NULL,1,0); RAISE EXCEPTION 'family_identity_update_v2: role isolation failed'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  IF EXISTS(SELECT 1 FROM public.family_verify_certificate(NULL::uuid)) OR EXISTS(SELECT 1 FROM public.family_verify_membership_number('invalid','invalid')) THEN RAISE EXCEPTION 'verification disclosed records'; END IF;
  IF public.family_auth_mail_available() IS NULL THEN RAISE EXCEPTION 'public mail setting missing'; END IF;
  IF EXISTS(SELECT 1 FROM jsonb_object_keys(coalesce(public.family_identity_status(),'{}'::jsonb)) k WHERE k NOT IN ('registration_open','updates_open','captcha_required')) THEN RAISE EXCEPTION 'unexpected public status fields'; END IF;
END $test$;
RESET ROLE;
SET LOCAL ROLE anon;
SELECT set_config('request.jwt.claims','{"role":"anon"}',true);
DO $test$ BEGIN
  BEGIN PERFORM public.family_identity_share_options('invalid-token'); RAISE EXCEPTION 'family_identity_share_options: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  BEGIN PERFORM public.family_identity_share_set('invalid-token',NULL::uuid,false); RAISE EXCEPTION 'family_identity_share_set: unauthorized access'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
  IF public.family_identity_delete('invalid-token',true) IS DISTINCT FROM '{"ok":false}'::jsonb THEN RAISE EXCEPTION 'delete accepted invalid token'; END IF;
  IF public.family_identity_login('invalid-id','invalid') IS DISTINCT FROM '{"ok":false}'::jsonb THEN RAISE EXCEPTION 'login accepted invalid identity'; END IF;
  IF public.family_identity_logout('invalid-token') IS DISTINCT FROM '{"ok":true}'::jsonb THEN RAISE EXCEPTION 'logout unexpected result'; END IF;
  IF public.family_identity_update_v2('invalid-token',NULL,NULL,1,0) IS DISTINCT FROM '{"ok":false}'::jsonb OR public.family_identity_update_v2(repeat('a',4096),NULL,NULL,1,0) IS DISTINCT FROM '{"ok":false}'::jsonb OR public.family_identity_update_v2(NULL,NULL,NULL,1,0) IS DISTINCT FROM '{"ok":false}'::jsonb OR public.family_identity_update_v2(repeat('G',64),NULL,NULL,1,0) IS DISTINCT FROM '{"ok":false}'::jsonb THEN RAISE EXCEPTION 'update accepted invalid token'; END IF;
  IF EXISTS(SELECT 1 FROM public.family_verify_certificate(NULL::uuid)) OR EXISTS(SELECT 1 FROM public.family_verify_membership_number('invalid','invalid')) THEN RAISE EXCEPTION 'verification disclosed records'; END IF;
  IF public.family_auth_mail_available() IS NULL THEN RAISE EXCEPTION 'public mail setting missing'; END IF;
  IF EXISTS(SELECT 1 FROM jsonb_object_keys(coalesce(public.family_identity_status(),'{}'::jsonb)) k WHERE k NOT IN ('registration_open','updates_open','captcha_required')) THEN RAISE EXCEPTION 'unexpected public status fields'; END IF;
END $test$;
SELECT 'PASS: all 50 privileged functions checked for anon, authenticated, service_role, PUBLIC and search_path; negative RPC checks passed' AS result;
ROLLBACK;