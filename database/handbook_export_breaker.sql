-- Additive production breaker, default open to preserve existing services.
-- Operator-only toggle; never expose the setting as a public RPC or service-role grant.
ALTER TABLE family_identity_private.settings ADD COLUMN IF NOT EXISTS exports_open boolean NOT NULL DEFAULT true;
CREATE OR REPLACE FUNCTION family_identity_private.assert_exports_open()
RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path='' AS $$
DECLARE enabled boolean;
BEGIN
 SELECT exports_open INTO enabled FROM family_identity_private.settings WHERE singleton FOR SHARE;
 IF enabled IS DISTINCT FROM true THEN RAISE EXCEPTION 'Export temporarily unavailable' USING ERRCODE='55000'; END IF;
END $$;
REVOKE ALL ON FUNCTION family_identity_private.assert_exports_open() FROM PUBLIC,anon,authenticated,service_role;
CREATE OR REPLACE FUNCTION family_identity_private.omega_reserve_export(p_actor uuid)
 RETURNS void
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
DECLARE stamp timestamptz:=clock_timestamp(); m integer; h integer;
BEGIN
 IF p_actor IS NULL THEN RAISE EXCEPTION 'Unauthorized' USING ERRCODE='42501'; END IF;
 PERFORM family_identity_private.assert_exports_open();
 INSERT INTO family_identity_private.omega_export_budget AS b VALUES(p_actor,date_trunc('minute',stamp),1,date_trunc('hour',stamp),1)
 ON CONFLICT(actor) DO UPDATE SET
   minute_hits=CASE WHEN b.minute_bucket>=excluded.minute_bucket THEN b.minute_hits+1 ELSE 1 END,
   minute_bucket=greatest(b.minute_bucket,excluded.minute_bucket),
   hour_hits=CASE WHEN b.hour_bucket>=excluded.hour_bucket THEN b.hour_hits+1 ELSE 1 END,
   hour_bucket=greatest(b.hour_bucket,excluded.hour_bucket)
 RETURNING minute_hits,hour_hits INTO m,h;
 IF m>12 OR h>100 THEN RAISE EXCEPTION 'Export temporarily limited; retry later' USING ERRCODE='54000'; END IF;
END $function$
;
CREATE OR REPLACE FUNCTION public.family_identity_admin_report()
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare k text; result jsonb;
begin
 if auth.uid() is null or not coalesce(public.family_is_admin(),false) or coalesce(auth.jwt()->>'aal','')<>'aal2' then
   raise exception 'Unauthorized' using errcode='42501';
 end if;
 PERFORM family_identity_private.omega_reserve_export(auth.uid());
 k:=family_identity_private.key();
 if k is null then raise exception 'Report unavailable'; end if;
 with decoded as materialized (
   select extensions.pgp_sym_decrypt(r.encrypted_identity,k)::jsonb as i,
          extensions.pgp_sym_decrypt(r.encrypted_contact,k)::jsonb as c,
          r.persons,r.created_at,r.updated_at,r.identity_hash,r.needs_mask,r.review_status
   from family_identity_private.records r
 ), detail as (
   select i->>'name' as name, '*****'||right(i->>'id',4) as identity,
          '******'||right(c->>'phone',4) as phone, c->>'area' as area,
          persons,created_at,updated_at,identity_hash,needs_mask,review_status
   from decoded
 )
 select jsonb_build_object('registered',count(*),'persons',coalesce(sum(persons),0),
   'generated_at',statement_timestamp(),
   'records',coalesce(jsonb_agg(jsonb_build_object('name',name,'identity',identity,'phone',phone,'area',area,'persons',persons,'created_at',created_at,'updated_at',updated_at,'ref',encode(identity_hash,'hex'),'needs_mask',needs_mask,'review_status',review_status) order by name,identity_hash),'[]'::jsonb))
 into result from detail;
 perform family_identity_private.log_admin('view_register');
 return result;
end $function$
;
-- Acceptance gate: temporarily close inside the migration transaction, assert denial,
-- then restore prior value. Never decrypt or read real beneficiary records.
DO $$
DECLARE prior boolean; rejected boolean:=false;
BEGIN
 SELECT exports_open INTO STRICT prior FROM family_identity_private.settings WHERE singleton FOR UPDATE;
 UPDATE family_identity_private.settings SET exports_open=false WHERE singleton;
 BEGIN
  PERFORM family_identity_private.omega_reserve_export(gen_random_uuid());
 EXCEPTION WHEN SQLSTATE '55000' THEN rejected:=true;
 END;
 IF NOT rejected THEN RAISE EXCEPTION 'Export breaker acceptance failed'; END IF;
 UPDATE family_identity_private.settings SET exports_open=prior WHERE singleton;
 IF prior THEN PERFORM family_identity_private.assert_exports_open(); END IF;
END $$;
