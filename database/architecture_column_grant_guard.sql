-- Extend monitoring to column-level grants, required bucket presence and the active RLS event trigger.
-- The baseline is explicitly refreshed for the expanded fingerprint format only.
do $verify$
begin
  if (select fingerprint from family_private.architecture_surface_baseline where singleton) is distinct from family_private.architecture_surface_fingerprint() then
    raise exception 'Authorization drift detected before fingerprint format upgrade';
  end if;
end;
$verify$;
create or replace function family_private.architecture_guard_snapshot()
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
  'private_column_grants',(select count(*) from relations c cross join roles r where c.nspname <> 'public' and pg_catalog.has_any_column_privilege(r.oid,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')),
  'required_private_buckets_missing',5-(select count(*) from storage.buckets where id in ('family-news','family-archive','family-martyr-photos','family-public-content','family-request-files') and not public),
  'rls_auto_enable_missing',case when exists(select 1 from pg_catalog.pg_event_trigger where evtname='ensure_rls' and evtenabled in ('O','A') and evtevent='ddl_command_end') then 0 else 1 end,
  'dangerous_table_grants',(select count(*) from relations c cross join roles r where pg_catalog.has_table_privilege(r.oid,c.oid,'TRUNCATE,REFERENCES,TRIGGER')),
  'client_default_grants',(select count(*) from pg_catalog.pg_default_acl d cross join lateral pg_catalog.aclexplode(d.defaclacl) a where d.defaclrole=(select oid from pg_catalog.pg_roles where rolname='postgres') and d.defaclobjtype in ('r','S','f') and (d.defaclnamespace=0 or d.defaclnamespace=(select oid from pg_catalog.pg_namespace where nspname='public')) and (a.grantee=0 or a.grantee in (select oid from roles))),
  'public_storage_buckets',(select count(*) from storage.buckets where public),
  'definer_without_path',(select count(*) from privileged p where not exists(select 1 from pg_catalog.unnest(coalesce(p.proconfig,array[]::text[])) s where s like 'search_path=%')),
  'definer_public_execute',(select count(*) from privileged p cross join lateral pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a where a.grantee=0 and a.privilege_type='EXECUTE')
);
$guard$;
revoke all on function family_private.architecture_guard_snapshot() from public,anon,authenticated,service_role;


create or replace function family_private.architecture_surface_fingerprint()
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
  union all
  select pg_catalog.jsonb_build_array('column_grant',n.nspname,c.relname,col.attname,r.rolname,a.privilege_type)::text
  from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid=c.relnamespace join pg_catalog.pg_attribute col on col.attrelid=c.oid
  cross join pg_catalog.pg_roles r cross join (values ('SELECT'),('INSERT'),('UPDATE'),('REFERENCES')) a(privilege_type)
  where n.nspname in ('public','family_private','family_identity_private') and c.relkind in ('r','p','v','m','f') and col.attnum>0 and not col.attisdropped and r.rolname in ('anon','authenticated') and pg_catalog.has_column_privilege(r.oid,c.oid,col.attnum,a.privilege_type)
)
select pg_catalog.sha256(pg_catalog.convert_to(coalesce(pg_catalog.string_agg(item,E'\n' order by item collate "C"),''),'UTF8')) from items;
$surface$;
revoke all on function family_private.architecture_surface_fingerprint() from public,anon,authenticated,service_role;


update family_private.architecture_surface_baseline set fingerprint=family_private.architecture_surface_fingerprint(), approved_at=clock_timestamp() where singleton;
select family_private.record_architecture_guard();
