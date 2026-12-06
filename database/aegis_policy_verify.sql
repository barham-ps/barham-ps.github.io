-- Read-only catalog reasoning; returns aggregate checks, never family records.
WITH private_tables AS (
 SELECT c.oid,c.relrowsecurity FROM pg_class c
 JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='family_identity_private' AND c.relkind='r'
), violations AS (
 SELECT oid FROM private_tables WHERE NOT relrowsecurity
 OR has_table_privilege('anon',oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
 OR has_table_privilege('authenticated',oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
)
SELECT (SELECT count(*) FROM private_tables) AS checked_tables,
 (SELECT count(*) FROM violations) AS violations,
 EXISTS(SELECT 1 FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
 JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='family_identity_private'
 AND c.relname='omega_audit_chain' AND t.tgname='aegis_audit_no_rewrite' AND t.tgenabled IN ('O','A')) AS append_guard;
