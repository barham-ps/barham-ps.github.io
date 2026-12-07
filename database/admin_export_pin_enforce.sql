-- Apply after both origins publish the matching PIN confirmation UI.
CREATE OR REPLACE FUNCTION public.family_identity_admin_private_report(p_confirm boolean, p_kind text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare k text; result jsonb;
begin
 perform family_identity_private.require_recent_totp();
 if p_confirm is distinct from true or p_kind is null or p_kind not in ('view','xlsx','pdf') then
   raise exception 'Confirmation required' using errcode='42501';
 end if;
 IF p_kind<>'view' THEN PERFORM family_identity_private.consume_export_pin('relief_'||p_kind); END IF;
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

CREATE OR REPLACE FUNCTION public.family_identity_admin_institution_report(p_institution uuid, p_confirm boolean)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare o family_identity_private.institutions%rowtype;k text;result jsonb;n integer;
begin
 perform family_identity_private.require_recent_totp();
 if p_confirm is distinct from true then raise exception 'Confirmation required';end if;
 select * into o from family_identity_private.institutions where id=p_institution and active for share;
 if not found then raise exception 'Recipient unavailable';end if;
 PERFORM family_identity_private.consume_export_pin('relief_institution');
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

CREATE OR REPLACE FUNCTION public.family_identity_admin_export_event(p_kind text)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
begin
 perform family_identity_private.require_admin();
 if p_kind is null or p_kind not in ('xlsx','pdf','aggregate','outreach_draft') then raise exception 'Invalid'; end if;
 if p_kind <> 'outreach_draft' then
  perform family_identity_private.require_recent_totp();
  perform family_identity_private.consume_export_pin('relief_'||p_kind);
  perform family_identity_private.omega_reserve_export(auth.uid());
 end if;
 perform family_identity_private.log_admin('prepare_'||p_kind);
end $function$;

DO $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM family_identity_private.admin_export_pin_config WHERE singleton)
 THEN RAISE EXCEPTION 'PIN verifier not configured'; END IF;
END $$;
