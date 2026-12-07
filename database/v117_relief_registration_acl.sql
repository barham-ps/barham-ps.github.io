-- Close the public legacy registration bypass only after the service-role CAPTCHA
-- gateway is deployed and the production gate is enabled. Idempotent; no member data.
DO $$
BEGIN
 IF NOT coalesce((SELECT captcha_required FROM family_identity_private.settings WHERE singleton),false)
 THEN RAISE EXCEPTION 'Refusing to remove fallback before verified CAPTCHA gate activation'; END IF;
 IF NOT has_function_privilege('service_role','public.family_identity_register_verified(text,text,text,text,integer,text,boolean,integer,text)','EXECUTE')
 OR has_function_privilege('anon','public.family_identity_register_verified(text,text,text,text,integer,text,boolean,integer,text)','EXECUTE')
 OR has_function_privilege('authenticated','public.family_identity_register_verified(text,text,text,text,integer,text,boolean,integer,text)','EXECUTE')
 THEN RAISE EXCEPTION 'Unexpected gateway grants'; END IF;
END $$;
REVOKE EXECUTE ON FUNCTION public.family_identity_register_v2(text,text,text,text,integer,text,boolean,integer) FROM PUBLIC,anon,authenticated;
DO $$
BEGIN
 IF has_function_privilege('anon','public.family_identity_register_v2(text,text,text,text,integer,text,boolean,integer)','EXECUTE')
 OR has_function_privilege('authenticated','public.family_identity_register_v2(text,text,text,text,integer,text,boolean,integer)','EXECUTE')
 THEN RAISE EXCEPTION 'Legacy registration permission remains'; END IF;
END $$;
-- An explicitly approved operator rollback can restore the previous EXECUTE
-- grants; do not disable CAPTCHA or regrant silently on provider outages.
