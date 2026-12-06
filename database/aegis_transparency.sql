-- Guard the append-only hash chain itself against accidental rewriting.
-- Database owners can still disable triggers; independent anchoring is required.
CREATE FUNCTION family_identity_private.aegis_reject_audit_rewrite()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path='' AS $$
BEGIN
 RAISE EXCEPTION 'Append-only audit evidence' USING ERRCODE='55000';
END;
$$;
REVOKE ALL ON FUNCTION family_identity_private.aegis_reject_audit_rewrite() FROM PUBLIC,anon,authenticated,service_role;
CREATE TRIGGER aegis_audit_no_rewrite BEFORE UPDATE OR DELETE OR TRUNCATE
 ON family_identity_private.omega_audit_chain
 FOR EACH STATEMENT EXECUTE FUNCTION family_identity_private.aegis_reject_audit_rewrite();
