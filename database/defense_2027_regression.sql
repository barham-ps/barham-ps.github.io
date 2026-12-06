-- Read-only catalog assertions for the shared database. No identity rows or tokens.
DO $$
DECLARE r text; f regprocedure;
BEGIN
 FOREACH r IN ARRAY ARRAY['anon','authenticated'] LOOP
  FOREACH f IN ARRAY ARRAY['public.family_identity_register(text,text,text,text,integer,text,boolean)'::regprocedure,'public.family_identity_update(text,text,text,integer)'::regprocedure] LOOP
   IF has_function_privilege(r,f,'EXECUTE') THEN RAISE EXCEPTION 'legacy relief RPC exposed'; END IF;
  END LOOP;
  FOREACH f IN ARRAY ARRAY['public.family_identity_register_v2(text,text,text,text,integer,text,boolean,integer)'::regprocedure,'public.family_identity_update_v2(text,text,text,integer,integer)'::regprocedure] LOOP
   IF NOT has_function_privilege(r,f,'EXECUTE') THEN RAISE EXCEPTION 'active relief RPC unavailable'; END IF;
  END LOOP;
  IF has_schema_privilege(r,'family_identity_private','USAGE') OR has_schema_privilege(r,'family_private','USAGE') THEN RAISE EXCEPTION 'private schema exposed'; END IF;
 END LOOP;
 IF EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p') AND NOT c.relrowsecurity) THEN RAISE EXCEPTION 'RLS disabled'; END IF;
 IF EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.prosecdef AND p.proname LIKE 'family%' AND NOT coalesce(p.proconfig @> ARRAY['search_path=""'],false)) THEN RAISE EXCEPTION 'unsafe definer search_path'; END IF;
 IF EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.proname LIKE 'family%admin%' AND has_function_privilege('anon',p.oid,'EXECUTE')) THEN RAISE EXCEPTION 'anonymous admin RPC'; END IF;
END $$;
