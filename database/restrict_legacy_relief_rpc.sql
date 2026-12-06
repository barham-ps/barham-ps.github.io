-- Applied to the shared production database after verifying BOTH live sites use v2.
-- v2 functions are owned by postgres, and call these helpers internally.
-- No row changes; do not re-grant obsolete public surfaces on fresh deployment.
REVOKE EXECUTE ON FUNCTION public.family_identity_register(text,text,text,text,integer,text,boolean),
 public.family_identity_update(text,text,text,integer) FROM PUBLIC, anon, authenticated;
-- Rollback only if a verified legacy client requires it: GRANT EXECUTE ON the
-- two exact signatures above TO anon, authenticated. Never grant to PUBLIC.
