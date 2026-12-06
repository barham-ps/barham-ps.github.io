-- OMEGA Vault: private globally serialized export budgets and tamper-evident audit chain.
-- Additive only. Existing encrypted records, sessions, and audit rows are untouched.
LOCK TABLE family_identity_private.admin_events IN SHARE ROW EXCLUSIVE MODE;
CREATE TABLE family_identity_private.omega_export_budget (
 actor uuid PRIMARY KEY, minute_bucket timestamptz NOT NULL, minute_hits integer NOT NULL CHECK(minute_hits>=0),
 hour_bucket timestamptz NOT NULL, hour_hits integer NOT NULL CHECK(hour_hits>=0)
);
CREATE TABLE family_identity_private.omega_audit_head (
 singleton boolean PRIMARY KEY CHECK(singleton), position bigint NOT NULL CHECK(position>=0), start_event_id bigint NOT NULL,
 digest bytea NOT NULL CHECK(octet_length(digest)=32)
);
INSERT INTO family_identity_private.omega_audit_head SELECT true,0,coalesce(max(event_id),0),decode(repeat('00',32),'hex') FROM family_identity_private.admin_events;
CREATE TABLE family_identity_private.omega_audit_chain (
 position bigint PRIMARY KEY CHECK(position>0), event_id bigint UNIQUE NOT NULL,
 previous_digest bytea NOT NULL CHECK(octet_length(previous_digest)=32), digest bytea NOT NULL CHECK(octet_length(digest)=32)
);
ALTER TABLE family_identity_private.omega_export_budget ENABLE ROW LEVEL SECURITY;
ALTER TABLE family_identity_private.omega_audit_head ENABLE ROW LEVEL SECURITY;
ALTER TABLE family_identity_private.omega_audit_chain ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON family_identity_private.omega_export_budget,family_identity_private.omega_audit_head,family_identity_private.omega_audit_chain FROM PUBLIC,anon,authenticated,service_role;

CREATE FUNCTION family_identity_private.omega_reserve_export(p_actor uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path='' AS $$
DECLARE stamp timestamptz:=clock_timestamp(); m integer; h integer;
BEGIN
 IF p_actor IS NULL THEN RAISE EXCEPTION 'Unauthorized' USING ERRCODE='42501'; END IF;
 INSERT INTO family_identity_private.omega_export_budget AS b VALUES(p_actor,date_trunc('minute',stamp),1,date_trunc('hour',stamp),1)
 ON CONFLICT(actor) DO UPDATE SET
   minute_hits=CASE WHEN b.minute_bucket>=excluded.minute_bucket THEN b.minute_hits+1 ELSE 1 END,
   minute_bucket=greatest(b.minute_bucket,excluded.minute_bucket),
   hour_hits=CASE WHEN b.hour_bucket>=excluded.hour_bucket THEN b.hour_hits+1 ELSE 1 END,
   hour_bucket=greatest(b.hour_bucket,excluded.hour_bucket)
 RETURNING minute_hits,hour_hits INTO m,h;
 IF m>12 OR h>100 THEN RAISE EXCEPTION 'Export temporarily limited; retry later' USING ERRCODE='54000'; END IF;
END $$;
REVOKE ALL ON FUNCTION family_identity_private.omega_reserve_export(uuid) FROM PUBLIC,anon,authenticated,service_role;

CREATE FUNCTION family_identity_private.omega_event_digest(p_previous bytea,p_event_id bigint,p_actor uuid,p_action text,p_time timestamptz) RETURNS bytea
LANGUAGE sql IMMUTABLE SECURITY INVOKER SET search_path='' AS $$
 SELECT extensions.digest(p_previous || convert_to(jsonb_build_array(p_event_id,p_actor,p_action,extract(epoch from p_time))::text,'UTF8'),'sha256')
$$;
REVOKE ALL ON FUNCTION family_identity_private.omega_event_digest(bytea,bigint,uuid,text,timestamptz) FROM PUBLIC,anon,authenticated,service_role;
CREATE FUNCTION family_identity_private.omega_append_audit() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path='' AS $$
DECLARE n bigint; prev bytea; next_hash bytea;
BEGIN
 -- The singleton row lock serializes concurrent appends and commits atomically with the audit event.
 SELECT position,digest INTO STRICT n,prev FROM family_identity_private.omega_audit_head WHERE singleton FOR UPDATE;
 next_hash:=family_identity_private.omega_event_digest(prev,NEW.event_id,NEW.actor,NEW.action,NEW.happened_at);
 INSERT INTO family_identity_private.omega_audit_chain VALUES(n+1,NEW.event_id,prev,next_hash);
 UPDATE family_identity_private.omega_audit_head SET position=n+1,digest=next_hash WHERE singleton;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION family_identity_private.omega_append_audit() FROM PUBLIC,anon,authenticated,service_role;
CREATE TRIGGER omega_chain_admin_event AFTER INSERT ON family_identity_private.admin_events FOR EACH ROW EXECUTE FUNCTION family_identity_private.omega_append_audit();

-- Existing report bodies and permissions retained, with a quota reservation before decryption.
CREATE OR REPLACE FUNCTION public.family_identity_admin_institution_report(p_institution uuid, p_confirm boolean)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare o family_identity_private.institutions%rowtype;k text;result jsonb;n integer;
begin
 perform family_identity_private.require_admin();
 if p_confirm is distinct from true then raise exception 'Confirmation required';end if;
 select * into o from family_identity_private.institutions where id=p_institution and active for share;
 if not found then raise exception 'Recipient unavailable';end if;
 perform family_identity_private.omega_reserve_export(auth.uid());
 k:=family_identity_private.key();
 if k is null then raise exception 'Report unavailable';end if;
 with decoded as materialized (
  select extensions.pgp_sym_decrypt(r.encrypted_identity,k)::jsonb as i,extensions.pgp_sym_decrypt(r.encrypted_contact,k)::jsonb as c,r.persons,r.needs_mask,r.review_status,r.created_at,r.updated_at,g.agreed_at
  from family_identity_private.institution_consents g join family_identity_private.records r on r.identity_hash=g.identity_hash
  where g.institution_id=o.id and g.expires_at>statement_timestamp()
 )
 select jsonb_build_object('registered',count(*),'persons',coalesce(sum(persons),0),'generated_at',statement_timestamp(),'institution',o.name,'email',o.email,
 'records',coalesce(jsonb_agg(jsonb_build_object('name',i->>'name','identity',i->>'id','phone',c->>'phone','area',c->>'area','persons',persons,'needs_mask',needs_mask,'review_status',review_status,'created_at',created_at,'updated_at',updated_at,'agreed_at',agreed_at) order by i->>'name'),'[]'::jsonb)) into result from decoded;
 n:=(result->>'registered')::integer;
 insert into family_identity_private.institution_exports(institution_id,actor,families) values(o.id,auth.uid(),n);
 perform family_identity_private.log_admin('prepare_institution_register');
 return result;
end $function$;

CREATE OR REPLACE FUNCTION public.family_identity_admin_private_report(p_confirm boolean, p_kind text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare k text; result jsonb;
begin
 perform family_identity_private.require_admin();
 if p_confirm is distinct from true or p_kind is null or p_kind not in ('view','xlsx','pdf') then
   raise exception 'Confirmation required' using errcode='42501';
 end if;
 perform family_identity_private.omega_reserve_export(auth.uid());
 k:=family_identity_private.key();
 if k is null then raise exception 'Report unavailable'; end if;
 with decoded as materialized (
   select extensions.pgp_sym_decrypt(r.encrypted_identity,k)::jsonb as i,
          extensions.pgp_sym_decrypt(r.encrypted_contact,k)::jsonb as c,
          r.persons,r.created_at,r.updated_at,r.identity_hash,r.needs_mask,r.review_status
   from family_identity_private.records r
 ), detail as (
   select i->>'name' as name, i->>'id' as identity,
          c->>'phone' as phone, c->>'area' as area,
          persons,created_at,updated_at,identity_hash,needs_mask,review_status
   from decoded
 )
 select jsonb_build_object('registered',count(*),'persons',coalesce(sum(persons),0),
   'generated_at',statement_timestamp(),
   'records',coalesce(jsonb_agg(jsonb_build_object('name',name,'identity',identity,'phone',phone,'area',area,'persons',persons,'created_at',created_at,'updated_at',updated_at,'ref',encode(identity_hash,'hex'),'needs_mask',needs_mask,'review_status',review_status) order by name,identity_hash),'[]'::jsonb))
 into result from detail;
 perform family_identity_private.log_admin('private_register_'||p_kind);
 return result;
end $function$;

-- Rollback: restore the preceding report function definitions from the two
-- original database files, then remove omega_chain_admin_event; retain private
-- audit evidence. Do not drop or truncate existing family records.
