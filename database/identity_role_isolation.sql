-- Least-privilege separation of the independent anonymous identity client from membership Auth.
-- The reviewed frontend uses a non-persistent anonymous client for these six RPCs.
-- No row changes, new grants or new privileged routines.
DO $pre$
BEGIN
 IF (SELECT fingerprint FROM family_private.architecture_surface_baseline WHERE singleton) IS DISTINCT FROM family_private.architecture_surface_fingerprint() THEN
  RAISE EXCEPTION 'Unexpected authorization drift before change';
 END IF;
 IF pg_has_role('authenticated','anon','MEMBER') OR pg_has_role('anon','authenticated','MEMBER') THEN
  RAISE EXCEPTION 'Unexpected role inheritance';
 END IF;
END $pre$;
REVOKE EXECUTE ON FUNCTION public.family_identity_delete(text,boolean) FROM authenticated;
REVOKE EXECUTE ON FUNCTION public.family_identity_login(text,text) FROM authenticated;
REVOKE EXECUTE ON FUNCTION public.family_identity_logout(text) FROM authenticated;
REVOKE EXECUTE ON FUNCTION public.family_identity_share_options(text) FROM authenticated;
REVOKE EXECUTE ON FUNCTION public.family_identity_share_set(text,uuid,boolean) FROM authenticated;
REVOKE EXECUTE ON FUNCTION public.family_identity_update_v2(text,text,text,integer,integer) FROM authenticated;
DO $post$
DECLARE sig text;
BEGIN
 FOREACH sig IN ARRAY ARRAY['public.family_identity_delete(text,boolean)','public.family_identity_login(text,text)','public.family_identity_logout(text)','public.family_identity_share_options(text)','public.family_identity_share_set(text,uuid,boolean)','public.family_identity_update_v2(text,text,text,integer,integer)'] LOOP
  IF has_function_privilege('authenticated',sig,'EXECUTE') OR NOT has_function_privilege('anon',sig,'EXECUTE') THEN
   RAISE EXCEPTION 'Identity role separation failed: %',sig;
  END IF;
 END LOOP;
 IF EXISTS(SELECT 1 FROM jsonb_each_text(family_private.architecture_guard_snapshot()) WHERE value::bigint<>0) THEN
  RAISE EXCEPTION 'Architecture guard failed';
 END IF;
END $post$;
-- Approve only this reviewed six-grant reduction after preflight and postflight.
UPDATE family_private.architecture_surface_baseline SET fingerprint=family_private.architecture_surface_fingerprint(),approved_at=clock_timestamp() WHERE singleton;
DO $verify$
BEGIN
 IF NOT family_private.record_architecture_guard() THEN
  RAISE EXCEPTION 'Final integrity check failed';
 END IF;
END $verify$;
