-- Handbook (pp. 54–55): a short, session-bound MFA window for sensitive reads and exports.
-- Only signed authentication claims from the active Supabase session are used.
-- No change to the registration path or existing beneficiary records.
CREATE OR REPLACE FUNCTION family_identity_private.recent_totp(p_claims jsonb,p_now timestamptz)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path='' AS $$
 SELECT coalesce(p_claims->>'aal'='aal2' AND EXISTS(
  SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p_claims->'amr')='array' THEN p_claims->'amr' ELSE '[]'::jsonb END) m
  WHERE m->>'method'='totp' AND CASE WHEN jsonb_typeof(m->'timestamp')='number' AND m->>'timestamp' ~ '^[0-9]{1,12}$'
   THEN (m->>'timestamp')::numeric BETWEEN extract(epoch FROM p_now)-300 AND extract(epoch FROM p_now)+30 ELSE false END
 ),false)
$$;
REVOKE ALL ON FUNCTION family_identity_private.recent_totp(jsonb,timestamptz) FROM PUBLIC,anon,authenticated,service_role;
CREATE OR REPLACE FUNCTION family_identity_private.require_recent_totp()
RETURNS void LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path='' AS $$
BEGIN
 PERFORM family_identity_private.require_admin();
 IF NOT family_identity_private.recent_totp(auth.jwt(),statement_timestamp()) THEN
  RAISE EXCEPTION 'Recent MFA required' USING ERRCODE='PT403';
 END IF;
END $$;
REVOKE ALL ON FUNCTION family_identity_private.require_recent_totp() FROM PUBLIC,anon,authenticated,service_role;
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
 PERFORM family_identity_private.require_recent_totp();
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
  perform family_identity_private.omega_reserve_export(auth.uid());
 end if;
 perform family_identity_private.log_admin('prepare_'||p_kind);
end $function$;
-- Synthetic assertions: never read beneficiary records.
DO $$
DECLARE n timestamptz := to_timestamp(1800000000);
BEGIN
 IF NOT family_identity_private.recent_totp('{"aal":"aal2","amr":[{"method":"totp","timestamp":1799999999}]}'::jsonb,n)
 OR family_identity_private.recent_totp('{"aal":"aal1","amr":[{"method":"totp","timestamp":1799999999}]}'::jsonb,n)
 OR family_identity_private.recent_totp('{"aal":"aal2","amr":[{"method":"totp","timestamp":1799999699}]}'::jsonb,n)
 OR family_identity_private.recent_totp('{"aal":"aal2","amr":[{"method":"totp","timestamp":1800000031}]}'::jsonb,n)
 OR family_identity_private.recent_totp('{"aal":"aal2","amr":[{"method":"password","timestamp":1800000000}]}'::jsonb,n)
 OR family_identity_private.recent_totp('{"aal":"aal2","amr":[{"method":"totp","timestamp":"1800000000"}]}'::jsonb,n)
 OR family_identity_private.recent_totp('{"aal":"aal2","amr":{}}'::jsonb,n)
 OR family_identity_private.recent_totp(NULL,n)
 THEN RAISE EXCEPTION 'Recent MFA policy regression'; END IF;
END $$;

-- Fail the migration if these restricted functions are unintentionally callable by the public.
DO $$
BEGIN
 IF has_function_privilege('anon','public.family_identity_admin_private_report(boolean,text)','EXECUTE')
 OR has_function_privilege('anon','public.family_identity_admin_institution_report(uuid,boolean)','EXECUTE')
 OR has_function_privilege('anon','public.family_identity_admin_report()','EXECUTE')
 OR has_function_privilege('anon','public.family_identity_admin_export_event(text)','EXECUTE')
 OR has_function_privilege('authenticated','family_identity_private.require_recent_totp()','EXECUTE')
 OR has_function_privilege('authenticated','family_identity_private.recent_totp(jsonb,timestamptz)','EXECUTE')
 THEN RAISE EXCEPTION 'Recent MFA privilege regression'; END IF;
END $$;
