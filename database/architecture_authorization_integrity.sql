-- Audit integrity and reviewed authorization surface drift.
-- No user row content, raw event digest, or policy text is persisted by the guard.
create table family_private.architecture_surface_baseline (
  singleton boolean primary key default true check(singleton),
  approved_at timestamptz not null default clock_timestamp(),
  fingerprint bytea not null check(octet_length(fingerprint)=32)
);
alter table family_private.architecture_surface_baseline enable row level security;
revoke all on family_private.architecture_surface_baseline from public,anon,authenticated,service_role;

create function family_private.architecture_surface_fingerprint()
returns bytea language sql stable security invoker set search_path=''
as $surface$
with items as (
  select pg_catalog.jsonb_build_array('rpc',n.nspname,p.proname,pg_catalog.pg_get_function_identity_arguments(p.oid),r.rolname,pg_catalog.pg_get_functiondef(p.oid))::text as item
  from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid=p.pronamespace
  cross join pg_catalog.pg_roles r
  where n.nspname in ('public','family_private','family_identity_private') and p.prokind='f' and r.rolname in ('anon','authenticated') and pg_catalog.has_function_privilege(r.oid,p.oid,'EXECUTE')
  union all
  select pg_catalog.jsonb_build_array('policy',schemaname,tablename,policyname,permissive,roles,cmd,qual,with_check)::text
  from pg_catalog.pg_policies where schemaname in ('public','family_private','family_identity_private','storage')
  union all
  select pg_catalog.jsonb_build_array('grant',n.nspname,c.relname,r.rolname,a.privilege_type)::text
  from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid=c.relnamespace
  cross join pg_catalog.pg_roles r cross join (values ('SELECT'),('INSERT'),('UPDATE'),('DELETE'),('TRUNCATE'),('REFERENCES'),('TRIGGER')) a(privilege_type)
  where n.nspname in ('public','family_private','family_identity_private') and c.relkind in ('r','p','v','m','f') and r.rolname in ('anon','authenticated') and pg_catalog.has_table_privilege(r.oid,c.oid,a.privilege_type)
)
select pg_catalog.sha256(pg_catalog.convert_to(coalesce(pg_catalog.string_agg(item,E'\n' order by item collate "C"),''),'UTF8')) from items;
$surface$;
revoke all on function family_private.architecture_surface_fingerprint() from public,anon,authenticated,service_role;

insert into family_private.architecture_surface_baseline(fingerprint) values(family_private.architecture_surface_fingerprint());

create function family_private.architecture_integrity_snapshot()
returns jsonb language sql stable security invoker set search_path=''
as $integrity$
with ordered as (
 select c.*,pg_catalog.lag(c.digest,1,pg_catalog.decode(pg_catalog.repeat('00',32),'hex')) over(order by c.position) as expected_prev,
 pg_catalog.row_number() over(order by c.position) as expected_position
 from family_identity_private.omega_audit_chain c
), checks as (
 select count(*) as entries,count(*) filter(where e.event_id is null or c.position<>c.expected_position or c.previous_digest<>c.expected_prev or c.digest is distinct from family_identity_private.omega_event_digest(c.previous_digest,e.event_id,e.actor,e.action,e.happened_at)) as discrepancies
 from ordered c left join family_identity_private.admin_events e on e.event_id=c.event_id
)
select pg_catalog.jsonb_build_object(
 'audit_discrepancies',(select discrepancies from checks),
 'audit_head_count_mismatch',case when (select count(*) from family_identity_private.omega_audit_head)=1 then 0 else 1 end,
 'audit_missing_events',(select count(*) from family_identity_private.admin_events e cross join family_identity_private.omega_audit_head h where e.event_id>h.start_event_id and not exists(select 1 from family_identity_private.omega_audit_chain c where c.event_id=e.event_id)),
 'audit_head_mismatch',(select count(*) from checks cross join family_identity_private.omega_audit_head h where h.position is distinct from checks.entries or h.digest is distinct from coalesce((select digest from ordered order by position desc limit 1),pg_catalog.decode(pg_catalog.repeat('00',32),'hex'))),
 'authorization_surface_drift',case when (select fingerprint from family_private.architecture_surface_baseline where singleton) is not distinct from family_private.architecture_surface_fingerprint() then 0 else 1 end
);
$integrity$;
revoke all on function family_private.architecture_integrity_snapshot() from public,anon,authenticated,service_role;

create or replace function family_private.record_architecture_guard()
returns boolean language plpgsql security invoker set search_path=''
as $guard$
declare metrics jsonb; ok boolean;
begin
  metrics := family_private.architecture_guard_snapshot() || family_private.architecture_integrity_snapshot();
  select coalesce(pg_catalog.bool_and(value::bigint=0),false) into ok from pg_catalog.jsonb_each_text(metrics);
  insert into family_private.architecture_guard_runs(passed,counters) values(ok,metrics);
  return ok;
end;
$guard$;
revoke all on function family_private.record_architecture_guard() from public,anon,authenticated,service_role;
select family_private.record_architecture_guard();
