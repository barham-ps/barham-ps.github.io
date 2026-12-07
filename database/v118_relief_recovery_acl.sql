-- Phase two: only after production site assets and the recovery gateway are verified.
DO $$
BEGIN
 IF has_function_privilege('anon','public.family_identity_recovery_preflight(text,text)','EXECUTE')
 OR has_function_privilege('authenticated','public.family_identity_recovery_preflight(text,text)','EXECUTE')
 OR NOT has_function_privilege('service_role','public.family_identity_recovery_preflight(text,text)','EXECUTE')
 OR NOT has_function_privilege('service_role','public.family_identity_reset_password(text,text,text)','EXECUTE')
 THEN RAISE EXCEPTION 'Recovery gateway not ready'; END IF;
END $$;
REVOKE EXECUTE ON FUNCTION public.family_identity_reset_password(text,text,text) FROM PUBLIC,anon,authenticated;
DO $$
BEGIN
 IF has_function_privilege('anon','public.family_identity_reset_password(text,text,text)','EXECUTE')
 OR has_function_privilege('authenticated','public.family_identity_reset_password(text,text,text)','EXECUTE')
 OR NOT has_function_privilege('service_role','public.family_identity_reset_password(text,text,text)','EXECUTE')
 THEN RAISE EXCEPTION 'Direct recovery permission remains'; END IF;
END $$;
