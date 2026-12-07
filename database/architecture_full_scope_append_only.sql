-- Guard scope upgrade; do not rebaseline unexplained pre-existing drift.
do $verify$
begin
 if (select fingerprint from family_private.architecture_surface_baseline where singleton) is distinct from family_private.architecture_surface_fingerprint() then
   raise exception 'Unreviewed authorization drift before upgrade';
 end if;
end;
$verify$;

-- Append-only protection for the digest chain (not the personal event records).
create function family_identity_private.reject_audit_chain_mutation()
returns trigger language plpgsql security invoker set search_path=''
as $body$
begin
 raise exception 'Audit chain is append only' using errcode='55000';
end;
$body$;
revoke all on function family_identity_private.reject_audit_chain_mutation() from public,anon,authenticated,service_role;
create trigger enforce_audit_chain_append_only before update or delete or truncate
on family_identity_private.omega_audit_chain for each statement execute function family_identity_private.reject_audit_chain_mutation();

CREATE OR REPLACE FUNCTION family_private.architecture_guard_snapshot()
 RETURNS jsonb
 LANGUAGE sql
 STABLE
 SET search_path TO ''
AS $function$
with roles as (
  select oid, rolname from pg_catalog.pg_roles where rolname in ('anon','authenticated')
), relations as (
  select c.oid,n.nspname,c.relrowsecurity
  from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid=c.relnamespace
  where n.nspname in ('public','family_private','family_identity_private','household_relief_private') and c.relkind in ('r','p')
), privileged as (
  select p.oid,p.proacl,p.proowner,p.proconfig
  from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid=p.pronamespace
  where n.nspname in ('public','family_private','family_identity_private','household_relief_private') and p.prosecdef
)
select pg_catalog.jsonb_build_object(
  'tables_without_rls',(select count(*) from relations where not relrowsecurity),
  'private_schema_access',(select count(*) from pg_catalog.pg_namespace n cross join roles r where n.nspname in ('family_private','family_identity_private') and pg_catalog.has_schema_privilege(r.oid,n.oid,'USAGE,CREATE')),
  'public_schema_create',(select count(*) from pg_catalog.pg_namespace n cross join roles r where n.nspname in ('public','household_relief_private') and pg_catalog.has_schema_privilege(r.oid,n.oid,'CREATE')),
  'private_table_grants',(select count(*) from relations c cross join roles r where c.nspname <> 'public' and pg_catalog.has_table_privilege(r.oid,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')),
  'private_column_grants',(select count(*) from relations c cross join roles r where c.nspname <> 'public' and pg_catalog.has_any_column_privilege(r.oid,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')),
  'required_private_buckets_missing',5-(select count(*) from storage.buckets where id in ('family-news','family-archive','family-martyr-photos','family-public-content','family-request-files') and not public),
  'rls_auto_enable_missing',case when exists(select 1 from pg_catalog.pg_event_trigger where evtname='ensure_rls' and evtenabled in ('O','A') and evtevent='ddl_command_end') then 0 else 1 end,
  'unsafe_client_views',(select count(*) from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid=c.relnamespace cross join roles r where n.nspname in ('public','family_private','family_identity_private','household_relief_private') and (c.relkind in ('m','f') or (c.relkind='v' and not coalesce(c.reloptions @> array['security_invoker=true'],false))) and pg_catalog.has_table_privilege(r.oid,c.oid,'SELECT,INSERT,UPDATE,DELETE')),
  'audit_append_only_trigger_missing',case when exists(select 1 from pg_catalog.pg_trigger where tgrelid='family_identity_private.omega_audit_chain'::regclass and tgname='enforce_audit_chain_append_only' and tgenabled in ('O','A') and not tgisinternal) then 0 else 1 end,
  'dangerous_table_grants',(select count(*) from relations c cross join roles r where pg_catalog.has_table_privilege(r.oid,c.oid,'TRUNCATE,REFERENCES,TRIGGER')),
  'client_default_grants',(select count(*) from pg_catalog.pg_default_acl d cross join lateral pg_catalog.aclexplode(d.defaclacl) a where d.defaclrole=(select oid from pg_catalog.pg_roles where rolname='postgres') and d.defaclobjtype in ('r','S','f') and (d.defaclnamespace=0 or d.defaclnamespace in (select oid from pg_catalog.pg_namespace where nspname in ('public','family_private','family_identity_private','household_relief_private'))) and (a.grantee=0 or a.grantee in (select oid from roles))),
  'public_storage_buckets',(select count(*) from storage.buckets where public),
  'definer_without_path',(select count(*) from privileged p where not exists(select 1 from pg_catalog.unnest(coalesce(p.proconfig,array[]::text[])) s where s like 'search_path=%')),
  'definer_public_execute',(select count(*) from privileged p cross join lateral pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a where a.grantee=0 and a.privilege_type='EXECUTE')
);
$function$
;
CREATE OR REPLACE FUNCTION family_private.architecture_surface_fingerprint()
 RETURNS bytea
 LANGUAGE sql
 STABLE
 SET search_path TO ''
AS $function$
with items as (
  select pg_catalog.jsonb_build_array('rpc',n.nspname,p.proname,pg_catalog.pg_get_function_identity_arguments(p.oid),r.rolname,pg_catalog.pg_get_functiondef(p.oid))::text as item
  from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid=p.pronamespace
  cross join pg_catalog.pg_roles r
  where n.nspname in ('public','family_private','family_identity_private','household_relief_private') and p.prokind='f' and r.rolname in ('anon','authenticated','service_role') and pg_catalog.has_function_privilege(r.oid,p.oid,'EXECUTE')
  union all
  select pg_catalog.jsonb_build_array('routine_definition',n.nspname,p.proname,pg_catalog.pg_get_function_identity_arguments(p.oid),pg_catalog.pg_get_functiondef(p.oid))::text
  from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid=p.pronamespace
  where n.nspname in ('public','family_private','family_identity_private','household_relief_private') and p.prokind in ('f','p')
  union all
  select pg_catalog.jsonb_build_array('schema_grant',n.nspname,r.rolname,a.privilege)::text
  from pg_catalog.pg_namespace n cross join pg_catalog.pg_roles r cross join (values ('USAGE'),('CREATE')) a(privilege)
  where n.nspname in ('public','family_private','family_identity_private','household_relief_private') and r.rolname in ('anon','authenticated','service_role') and pg_catalog.has_schema_privilege(r.oid,n.oid,a.privilege)
  union all
  select pg_catalog.jsonb_build_array('sequence_grant',n.nspname,c.relname,r.rolname,a.privilege)::text
  from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid=c.relnamespace cross join pg_catalog.pg_roles r cross join (values ('USAGE'),('SELECT'),('UPDATE')) a(privilege)
  where n.nspname in ('public','family_private','family_identity_private','household_relief_private') and c.relkind='S' and r.rolname in ('anon','authenticated','service_role') and pg_catalog.has_sequence_privilege(r.oid,c.oid,a.privilege)
  union all
  select pg_catalog.jsonb_build_array('trigger',n.nspname,c.relname,t.tgname,t.tgenabled,pg_catalog.pg_get_triggerdef(t.oid))::text
  from pg_catalog.pg_trigger t join pg_catalog.pg_class c on c.oid=t.tgrelid join pg_catalog.pg_namespace n on n.oid=c.relnamespace
  where n.nspname in ('public','family_private','family_identity_private','household_relief_private') and not t.tgisinternal
  union all
  select pg_catalog.jsonb_build_array('policy',schemaname,tablename,policyname,permissive,roles,cmd,qual,with_check)::text
  from pg_catalog.pg_policies where schemaname in ('public','family_private','family_identity_private','household_relief_private','storage')
  union all
  select pg_catalog.jsonb_build_array('grant',n.nspname,c.relname,r.rolname,a.privilege_type)::text
  from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid=c.relnamespace
  cross join pg_catalog.pg_roles r cross join (values ('SELECT'),('INSERT'),('UPDATE'),('DELETE'),('TRUNCATE'),('REFERENCES'),('TRIGGER')) a(privilege_type)
  where n.nspname in ('public','family_private','family_identity_private','household_relief_private') and c.relkind in ('r','p','v','m','f') and r.rolname in ('anon','authenticated','service_role') and pg_catalog.has_table_privilege(r.oid,c.oid,a.privilege_type)
  union all
  select pg_catalog.jsonb_build_array('column_grant',n.nspname,c.relname,col.attname,r.rolname,a.privilege_type)::text
  from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid=c.relnamespace join pg_catalog.pg_attribute col on col.attrelid=c.oid
  cross join pg_catalog.pg_roles r cross join (values ('SELECT'),('INSERT'),('UPDATE'),('REFERENCES')) a(privilege_type)
  where n.nspname in ('public','family_private','family_identity_private','household_relief_private') and c.relkind in ('r','p','v','m','f') and col.attnum>0 and not col.attisdropped and r.rolname in ('anon','authenticated','service_role') and pg_catalog.has_column_privilege(r.oid,c.oid,col.attnum,a.privilege_type)
)
select pg_catalog.sha256(pg_catalog.convert_to(coalesce(pg_catalog.string_agg(item,E'\n' order by item collate "C"),''),'UTF8')) from items;
$function$
;
revoke all on function family_private.architecture_guard_snapshot() from public,anon,authenticated,service_role;
revoke all on function family_private.architecture_surface_fingerprint() from public,anon,authenticated,service_role;
update family_private.architecture_surface_baseline set fingerprint=family_private.architecture_surface_fingerprint(),approved_at=clock_timestamp() where singleton;
select family_private.record_architecture_guard();
