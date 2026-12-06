-- Authorized synthetic checks; all inserted rows are rolled back.
-- The identity sequence may advance; no actual person/record is read or modified.
BEGIN;
DO $$
DECLARE u uuid:=gen_random_uuid(); i integer; denied boolean:=false; n bigint; first_id bigint; second_id bigint; a record; b record; head record;
BEGIN
 FOR i IN 1..12 LOOP PERFORM family_identity_private.omega_reserve_export(u); END LOOP;
 BEGIN PERFORM family_identity_private.omega_reserve_export(u); EXCEPTION WHEN SQLSTATE '54000' THEN denied:=true; END;
 IF NOT denied THEN RAISE EXCEPTION 'minute budget failed'; END IF;
 UPDATE family_identity_private.omega_export_budget SET minute_hits=0,hour_hits=100 WHERE actor=u;
 denied:=false;
 BEGIN PERFORM family_identity_private.omega_reserve_export(u); EXCEPTION WHEN SQLSTATE '54000' THEN denied:=true; END;
 IF NOT denied THEN RAISE EXCEPTION 'hour budget failed'; END IF;
 INSERT INTO family_identity_private.admin_events(actor,action) VALUES(u,'omega_synthetic_fixture') RETURNING event_id INTO first_id;
 INSERT INTO family_identity_private.admin_events(actor,action) VALUES(u,'omega_synthetic_fixture') RETURNING event_id INTO second_id;
 SELECT * INTO STRICT a FROM family_identity_private.omega_audit_chain WHERE event_id=first_id;
 SELECT * INTO STRICT b FROM family_identity_private.omega_audit_chain WHERE event_id=second_id;
 SELECT * INTO STRICT head FROM family_identity_private.omega_audit_head WHERE singleton;
 IF a.position+1<>b.position OR a.digest<>b.previous_digest OR b.digest<>head.digest OR b.position<>head.position THEN RAISE EXCEPTION 'audit chain ordering failed'; END IF;
 IF EXISTS(SELECT 1 FROM family_identity_private.omega_audit_chain c JOIN family_identity_private.admin_events e ON e.event_id=c.event_id WHERE e.event_id IN(first_id,second_id) AND c.digest<>family_identity_private.omega_event_digest(c.previous_digest,e.event_id,e.actor,e.action,e.happened_at)) THEN RAISE EXCEPTION 'audit digest mismatch'; END IF;
 UPDATE family_identity_private.admin_events SET action='omega_synthetic_mutation' WHERE event_id=first_id;
 IF NOT EXISTS(SELECT 1 FROM family_identity_private.omega_audit_chain c JOIN family_identity_private.admin_events e ON e.event_id=c.event_id WHERE e.event_id=first_id AND c.digest<>family_identity_private.omega_event_digest(c.previous_digest,e.event_id,e.actor,e.action,e.happened_at)) THEN RAISE EXCEPTION 'tamper detection failed'; END IF;
END $$;
ROLLBACK;
