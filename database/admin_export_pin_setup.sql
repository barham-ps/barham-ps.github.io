-- Private per-admin PIN confirmation; the owner seeds a bcrypt verifier out of band.
-- Never place the configured shared PIN or verifier in the public repository.
CREATE TABLE IF NOT EXISTS family_identity_private.admin_export_pin_config (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 verifier text NOT NULL CHECK(length(verifier)=60)
);
CREATE TABLE IF NOT EXISTS family_identity_private.admin_export_pin_attempts (
 actor uuid PRIMARY KEY,
 window_at timestamptz NOT NULL,
 failures integer NOT NULL CHECK(failures BETWEEN 0 AND 5)
);
CREATE TABLE IF NOT EXISTS family_identity_private.admin_export_pin_grants (
 actor uuid NOT NULL,
 session_id uuid NOT NULL,
 scope text NOT NULL CHECK(scope IN ('relief_xlsx','relief_pdf','relief_aggregate','relief_institution')),
 expires_at timestamptz NOT NULL,
 PRIMARY KEY(actor,session_id,scope)
);
ALTER TABLE family_identity_private.admin_export_pin_config ENABLE ROW LEVEL SECURITY;
ALTER TABLE family_identity_private.admin_export_pin_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE family_identity_private.admin_export_pin_grants ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON family_identity_private.admin_export_pin_config,family_identity_private.admin_export_pin_attempts,family_identity_private.admin_export_pin_grants FROM PUBLIC,anon,authenticated,service_role;

-- Self-only role lookup includes administrators even when their current session is AAL1.
-- It cannot grant administrative privileges; authorize below still requires a valid AAL2 session.
CREATE OR REPLACE FUNCTION public.family_admin_export_subject()
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path='' AS $$
 SELECT EXISTS(SELECT 1 FROM family_private.admins WHERE user_id=auth.uid())
$$;
REVOKE ALL ON FUNCTION public.family_admin_export_subject() FROM PUBLIC,anon,service_role;
GRANT EXECUTE ON FUNCTION public.family_admin_export_subject() TO authenticated;

CREATE OR REPLACE FUNCTION public.family_admin_export_authorize(p_pin text,p_scope text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path='' AS $$
DECLARE person uuid:=auth.uid(); sid uuid; stamp timestamptz:=clock_timestamp(); n integer; stored text;
BEGIN
 IF person IS NULL OR NOT coalesce(public.family_is_admin(),false) THEN RAISE EXCEPTION 'Forbidden' USING ERRCODE='42501'; END IF;
 IF p_scope IS NULL OR p_scope NOT IN ('relief_xlsx','relief_pdf','relief_aggregate','relief_institution','portal_download','portal_print','portal_attachment') THEN RETURN false; END IF;
 sid:=(auth.jwt()->>'session_id')::uuid;
 IF sid IS NULL THEN RETURN false; END IF;
 -- Serialize attempts across tabs and devices. Returning false commits the failure count.
 INSERT INTO family_identity_private.admin_export_pin_attempts AS a(actor,window_at,failures) VALUES(person,stamp,0)
 ON CONFLICT(actor) DO UPDATE SET window_at=CASE WHEN a.window_at<=stamp-interval '15 minutes' THEN stamp ELSE a.window_at END,
 failures=CASE WHEN a.window_at<=stamp-interval '15 minutes' THEN 0 ELSE a.failures END
 RETURNING failures INTO n;
 IF n>=5 THEN RETURN false; END IF;
 SELECT verifier INTO stored FROM family_identity_private.admin_export_pin_config WHERE singleton;
 IF stored IS NULL OR p_pin IS NULL OR p_pin !~ '^[0-9]{4}$' OR extensions.crypt(p_pin,stored) IS DISTINCT FROM stored THEN
  UPDATE family_identity_private.admin_export_pin_attempts SET failures=failures+1 WHERE actor=person;
  DELETE FROM family_identity_private.admin_export_pin_grants WHERE actor=person AND session_id=sid;
  PERFORM family_identity_private.log_admin('export_pin_denied');
  RETURN false;
 END IF;
 UPDATE family_identity_private.admin_export_pin_attempts SET failures=0,window_at=stamp WHERE actor=person;
 DELETE FROM family_identity_private.admin_export_pin_grants WHERE actor=person AND expires_at<=stamp;
 IF p_scope IN ('relief_xlsx','relief_pdf','relief_aggregate','relief_institution') THEN
  INSERT INTO family_identity_private.admin_export_pin_grants VALUES(person,sid,p_scope,stamp+interval '60 seconds')
  ON CONFLICT(actor,session_id,scope) DO UPDATE SET expires_at=excluded.expires_at;
 END IF;
 PERFORM family_identity_private.log_admin('export_pin_confirmed:'||p_scope);
 RETURN true;
END $$;
REVOKE ALL ON FUNCTION public.family_admin_export_authorize(text,text) FROM PUBLIC,anon,service_role;
GRANT EXECUTE ON FUNCTION public.family_admin_export_authorize(text,text) TO authenticated;
CREATE OR REPLACE FUNCTION family_identity_private.consume_export_pin(p_scope text)
RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path='' AS $$
BEGIN
 PERFORM family_identity_private.require_admin();
 DELETE FROM family_identity_private.admin_export_pin_grants
 WHERE actor=auth.uid() AND session_id::text=auth.jwt()->>'session_id' AND scope=p_scope AND expires_at>clock_timestamp();
 IF NOT FOUND THEN RAISE EXCEPTION 'Export confirmation required' USING ERRCODE='PT403'; END IF;
END $$;
REVOKE ALL ON FUNCTION family_identity_private.consume_export_pin(text) FROM PUBLIC,anon,authenticated,service_role;

DO $$
BEGIN
 IF has_function_privilege('anon','public.family_admin_export_subject()','EXECUTE')
 OR has_function_privilege('anon','public.family_admin_export_authorize(text,text)','EXECUTE')
 OR has_function_privilege('authenticated','family_identity_private.consume_export_pin(text)','EXECUTE')
 OR has_table_privilege('authenticated','family_identity_private.admin_export_pin_config','SELECT')
 THEN RAISE EXCEPTION 'PIN privilege regression'; END IF;
END $$;
