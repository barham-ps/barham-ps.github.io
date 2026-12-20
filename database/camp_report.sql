-- Apply after camp_intake.sql. Retain the installed PIN, audit and MFA gates.
begin;
create or replace function family_identity_private.camp_report_rows()
returns jsonb language plpgsql security invoker set search_path='' as $$
declare result jsonb; k text;
begin
  perform family_identity_private.require_recent_totp();
  k:=family_identity_private.key();
  with decoded as materialized (
    select source_row,extensions.pgp_sym_decrypt(payload,k)::jsonb as d
    from family_identity_private.camp_intake
  ), checked as (
    select source_row,d,
      count(*) over(partition by d->>'identity')>1 as repeated_id,
      count(*) over(partition by d->>'phone')>1 as repeated_phone,
      exists(select 1 from family_identity_private.records r
        where r.identity_hash=family_identity_private.fingerprint(d->>'identity','identity')
        or r.phone_hash=family_identity_private.fingerprint(d->>'phone','phone')) as registered_match
    from decoded
  )
  select coalesce(jsonb_agg(jsonb_build_object('row',source_row,'name',d->>'name',
    'identity',d->>'identity','phone',d->>'phone','repeated_id',repeated_id,
    'repeated_phone',repeated_phone,'registered_match',registered_match) order by source_row),'[]'::jsonb)
  into result from checked;
  return result;
end $$;
revoke all on function family_identity_private.camp_report_rows() from public,anon,authenticated;
do $migration$
declare source text;
begin
  select pg_get_functiondef('public.family_identity_admin_summary()'::regprocedure) into source;
  if position('return result||public.family_identity_status();' in source)=0 then
    raise exception 'Review installed summary before applying';
  end if;
  execute replace(source,'return result||public.family_identity_status();',
    'return result||public.family_identity_status()||jsonb_build_object(''camp_count'',(select count(*) from family_identity_private.camp_intake));');
  select pg_get_functiondef('public.family_identity_admin_private_report(boolean,text)'::regprocedure) into source;
  if position('return result;' in source)=0 or position('consume_export_pin' in source)=0
     or position('require_recent_totp' in source)=0 or position('omega_reserve_export' in source)=0 then
    raise exception 'Review installed access controls before applying';
  end if;
  execute replace(source,'return result;',
    'return result||jsonb_build_object(''camp'',family_identity_private.camp_report_rows());');
end $migration$;
commit;
