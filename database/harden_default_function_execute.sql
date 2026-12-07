-- Existing function ACLs are unchanged. New application functions require explicit exposure.
ALTER DEFAULT PRIVILEGES FOR ROLE postgres REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public REVOKE EXECUTE ON FUNCTIONS FROM anon, authenticated;

-- Regression verification; these queries must report no default EXECUTE grant
-- to PUBLIC (global) or anon/authenticated (public schema).
SELECT r.rolname, coalesce(n.nspname, '(global)') AS schema_name,
       d.defaclacl::text AS default_acl
FROM pg_default_acl d
JOIN pg_roles r ON r.oid = d.defaclrole
LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace
WHERE r.rolname = 'postgres' AND d.defaclobjtype = 'f'
  AND (d.defaclnamespace = 0 OR n.nspname = 'public');

-- Existing RPCs must retain their explicit ACLs. This migration is idempotent;
-- do not grant back PUBLIC or blanket anon/authenticated execution.
