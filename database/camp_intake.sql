-- Private intake only. The source does not establish household size or consent.
begin;
create table family_identity_private.camp_intake (
  batch_sha256 text not null check(batch_sha256 ~ '^[a-f0-9]{64}$'),
  source_row integer not null check(source_row>0),
  payload bytea not null,
  imported_at timestamptz not null default now(),
  primary key(batch_sha256,source_row)
);
alter table family_identity_private.camp_intake enable row level security;
revoke all on family_identity_private.camp_intake from public,anon,authenticated;
create function public.family_identity_admin_camp_view(p_confirm boolean)
returns jsonb language plpgsql security definer set search_path='' as $$
declare result jsonb; k text;
begin
  perform family_identity_private.require_recent_totp();
  if p_confirm is distinct from true then raise exception 'Confirmation required' using errcode='42501'; end if;
  perform family_identity_private.omega_reserve_export(auth.uid());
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
  perform family_identity_private.log_admin('private_register_view');
  return result;
end $$;
revoke all on function public.family_identity_admin_camp_view(boolean) from public,anon,authenticated;
grant execute on function public.family_identity_admin_camp_view(boolean) to authenticated;
commit;
