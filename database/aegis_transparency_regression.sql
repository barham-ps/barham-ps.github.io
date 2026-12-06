-- Does not read or modify real rows. Statement triggers must reject even zero matches.
BEGIN;
DO $$
DECLARE blocked integer := 0;
BEGIN
 BEGIN
  UPDATE family_identity_private.omega_audit_chain SET position=position WHERE false;
 EXCEPTION WHEN SQLSTATE '55000' THEN blocked:=blocked+1; END;
 BEGIN
  DELETE FROM family_identity_private.omega_audit_chain WHERE false;
 EXCEPTION WHEN SQLSTATE '55000' THEN blocked:=blocked+1; END;
 -- No TRUNCATE statement against production, even in a rollback.
 IF blocked<>2 THEN RAISE EXCEPTION 'append-only guard failed'; END IF;
END $$;
ROLLBACK;
