-- Read-only regression with a fabricated, nonexistent identity, not a real member.
-- Run only by an authorized database operator. No user rows or tokens are printed.
BEGIN;
SET LOCAL ROLE authenticated;
SELECT set_config('request.jwt.claims','{"sub":"00000000-0000-4000-8000-000000000001","role":"authenticated","aal":"aal2","session_id":"00000000-0000-4000-8000-000000000002"}',true);
DO $$
DECLARE
  target text;
  visible boolean;
BEGIN
  IF public.family_is_admin() IS DISTINCT FROM false THEN
    RAISE EXCEPTION 'Synthetic identity unexpectedly has administrative privileges';
  END IF;
  FOREACH target IN ARRAY ARRAY['member_applications','family_lineage','family_member_requests','family_member_notices','family_member_content','family_profiles'] LOOP
    -- A missing SELECT grant is a stronger boundary than an RLS-filtered result.
    -- Do not grant access merely to make the regression runnable.
    IF has_table_privilege(current_user, format('public.%I', target), 'SELECT') THEN
      EXECUTE format('SELECT EXISTS (SELECT 1 FROM public.%I)', target) INTO visible;
      IF visible IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'Synthetic identity isolation regression failed for %', target;
      END IF;
      RAISE NOTICE '%: no visible rows', target;
    ELSE
      RAISE NOTICE '%: SELECT not granted', target;
    END IF;
  END LOOP;
END $$;
SELECT true AS synthetic_identity_isolation_passed;
ROLLBACK;
