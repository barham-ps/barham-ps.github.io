-- Default-deny for future client-facing tables and sequences.
-- Existing grants and service_role defaults are deliberately unchanged.
alter default privileges for role postgres in schema public revoke all on tables from anon, authenticated;
alter default privileges for role postgres in schema public revoke all on sequences from anon, authenticated;

create table family_private.architecture_guard_runs (
  checked_at timestamptz primary key default clock_timestamp(),
  passed boolean not null,
  counters jsonb not null
);
alter table family_private.architecture_guard_runs enable row level security;
revoke all on family_private.architecture_guard_runs from public, anon, authenticated, service_role;

create function family_private.architecture_guard_snapshot()
returns jsonb
language sql stable security invoker set search_path = ''
as $guard$
with roles as (
  select oid, rolname from pg_catalog.pg_roles where rolname in ('anon','authenticated')
), relations as (
  select c.oid,n.nspname,c.relrowsecurity
  from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid=c.relnamespace
  where n.nspname in ('public','family_private','family_identity_private') and c.relkind in ('r','p')
), privileged as (
  select p.oid,p.proacl,p.proowner,p.proconfig
  from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid=p.pronamespace
  where n.nspname in ('public','family_private','family_identity_private') and p.prosecdef
)
select pg_catalog.jsonb_build_object(
  'tables_without_rls',(select count(*) from relations where not relrowsecurity),
  'private_schema_access',(select count(*) from pg_catalog.pg_namespace n cross join roles r where n.nspname in ('family_private','family_identity_private') and pg_catalog.has_schema_privilege(r.oid,n.oid,'USAGE,CREATE')),
  'public_schema_create',(select count(*) from pg_catalog.pg_namespace n cross join roles r where n.nspname='public' and pg_catalog.has_schema_privilege(r.oid,n.oid,'CREATE')),
  'private_table_grants',(select count(*) from relations c cross join roles r where c.nspname <> 'public' and pg_catalog.has_table_privilege(r.oid,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')),
  'dangerous_table_grants',(select count(*) from relations c cross join roles r where pg_catalog.has_table_privilege(r.oid,c.oid,'TRUNCATE,REFERENCES,TRIGGER')),
  'client_default_grants',(select count(*) from pg_catalog.pg_default_acl d cross join lateral pg_catalog.aclexplode(d.defaclacl) a where d.defaclrole=(select oid from pg_catalog.pg_roles where rolname='postgres') and d.defaclobjtype in ('r','S','f') and (d.defaclnamespace=0 or d.defaclnamespace=(select oid from pg_catalog.pg_namespace where nspname='public')) and (a.grantee=0 or a.grantee in (select oid from roles))),
  'public_storage_buckets',(select count(*) from storage.buckets where public),
  'definer_without_path',(select count(*) from privileged p where not exists(select 1 from pg_catalog.unnest(coalesce(p.proconfig,array[]::text[])) s where s like 'search_path=%')),
  'definer_public_execute',(select count(*) from privileged p cross join lateral pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a where a.grantee=0 and a.privilege_type='EXECUTE')
);
$guard$;
revoke all on function family_private.architecture_guard_snapshot() from public,anon,authenticated,service_role;

create function family_private.record_architecture_guard()
returns boolean
language plpgsql security invoker set search_path = ''
as $guard$
declare metrics jsonb; ok boolean;
begin
  metrics := family_private.architecture_guard_snapshot();
  select coalesce(pg_catalog.bool_and(value::bigint=0),false) into ok from pg_catalog.jsonb_each_text(metrics);
  insert into family_private.architecture_guard_runs(passed,counters) values(ok,metrics);
  return ok;
end;
$guard$;
revoke all on function family_private.record_architecture_guard() from public,anon,authenticated,service_role;

select family_private.record_architecture_guard();
select cron.schedule('architecture-security-guard-daily','17 3 * * *','select family_private.record_architecture_guard();');
