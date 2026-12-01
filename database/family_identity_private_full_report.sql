-- Complete private report, only for MFA-authorized administrators. Existing records are untouched.
CREATE OR REPLACE FUNCTION public.family_identity_admin_private_report(p_confirm boolean, p_kind text)
 RETURNS jsonb
 LANGUAGE plpgsql
 VOLATILE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare k text; result jsonb;
begin
 perform family_identity_private.require_admin();
 if p_confirm is distinct from true or p_kind is null or p_kind not in ('view','xlsx','pdf') then
   raise exception 'Confirmation required' using errcode='42501';
 end if;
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
revoke all on function public.family_identity_admin_private_report(boolean,text) from public, anon;
grant execute on function public.family_identity_admin_private_report(boolean,text) to authenticated;
