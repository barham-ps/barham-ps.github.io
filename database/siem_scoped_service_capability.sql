-- Staged production capability. No credentials, login or existing service revocation.
DO $$ BEGIN
 IF (select fingerprint from family_private.architecture_surface_baseline where singleton) IS DISTINCT FROM family_private.architecture_surface_fingerprint() THEN RAISE EXCEPTION 'Unreviewed authorization drift'; END IF;
END $$;
CREATE ROLE barham_siem_writer NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA family_private TO barham_siem_writer;
CREATE FUNCTION family_private.siem_ingest_scoped_v1(p_id uuid,p_kind text,p_event_at timestamptz)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path='' AS $$
DECLARE stamp timestamptz; per_min bigint; per_day bigint; heartbeat boolean;
BEGIN
 IF p_id IS NULL OR p_kind IS NULL OR p_kind NOT IN ('malformed_request','blocked_method','blocked_path','canary','scanner','rate_limited','csp_violation','asset_unavailable','health_probe') OR p_event_at IS NULL OR p_event_at < clock_timestamp()-interval '10 minutes' OR p_event_at > clock_timestamp()+interval '1 minute' THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(621129);
 IF EXISTS (SELECT 1 FROM family_private.siem_edge_events WHERE event_id=p_id) THEN RETURN true; END IF;
 stamp := clock_timestamp(); heartbeat := p_kind='health_probe';
 SELECT count(*) FILTER(WHERE received_at>stamp-interval '1 minute'),count(*)
 INTO per_min,per_day FROM family_private.siem_edge_events
 WHERE received_at>stamp-interval '24 hours' AND (kind='health_probe')=heartbeat;
 IF NOT family_private.siem_budget_allows_v2(heartbeat,per_min,per_day) THEN RETURN false; END IF;
 INSERT INTO family_private.siem_edge_events(event_id,kind) VALUES(p_id,p_kind);
 RETURN true;
END $$;
REVOKE ALL ON FUNCTION family_private.siem_ingest_scoped_v1(uuid,text,timestamptz) FROM PUBLIC,anon,authenticated,service_role;
GRANT EXECUTE ON FUNCTION family_private.siem_ingest_scoped_v1(uuid,text,timestamptz) TO barham_siem_writer;
DO $$ BEGIN
 IF NOT has_function_privilege('barham_siem_writer','family_private.siem_ingest_scoped_v1(uuid,text,timestamptz)','EXECUTE') OR has_function_privilege('barham_siem_writer','public.family_siem_ingest(uuid,text,timestamptz)','EXECUTE') OR has_function_privilege('anon','family_private.siem_ingest_scoped_v1(uuid,text,timestamptz)','EXECUTE') OR has_function_privilege('authenticated','family_private.siem_ingest_scoped_v1(uuid,text,timestamptz)','EXECUTE') OR has_function_privilege('service_role','family_private.siem_ingest_scoped_v1(uuid,text,timestamptz)','EXECUTE') THEN RAISE EXCEPTION 'Unexpected scoped function grants'; END IF;
 IF EXISTS (select 1 from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname in ('public','family_private','family_identity_private','household_relief_private','auth','storage','vault') and c.relkind in ('r','p','v','m','f') and (has_table_privilege('barham_siem_writer',c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR has_any_column_privilege('barham_siem_writer',c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))) THEN RAISE EXCEPTION 'Unexpected service table or column grants'; END IF;
 IF EXISTS (select 1 from pg_proc f join pg_namespace n on n.oid=f.pronamespace where n.nspname in ('family_private','family_identity_private','household_relief_private','public') and f.prosecdef and f.oid<>'family_private.siem_ingest_scoped_v1(uuid,text,timestamptz)'::regprocedure and has_schema_privilege('barham_siem_writer',n.oid,'USAGE') and has_function_privilege('barham_siem_writer',f.oid,'EXECUTE')) THEN RAISE EXCEPTION 'Unexpected definer privileges'; END IF;
END $$;
CREATE OR REPLACE FUNCTION family_private.architecture_surface_fingerprint()
 RETURNS bytea
 LANGUAGE sql
 STABLE
 SET search_path TO ''
AS $function$
with items as (
  select pg_catalog.jsonb_build_array('service_role_attributes',rolname,rolcanlogin,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolreplication,rolbypassrls)::text as item from pg_catalog.pg_roles where rolname='barham_siem_writer'
  union all
  select pg_catalog.jsonb_build_array('service_role_membership',r.rolname,m.rolname,a.admin_option,a.inherit_option,a.set_option)::text from pg_catalog.pg_auth_members a join pg_catalog.pg_roles r on r.oid=a.roleid join pg_catalog.pg_roles m on m.oid=a.member where r.rolname='barham_siem_writer' or m.rolname='barham_siem_writer'
  union all
  select pg_catalog.jsonb_build_array('rpc',n.nspname,p.proname,pg_catalog.pg_get_function_identity_arguments(p.oid),r.rolname,pg_catalog.pg_get_functiondef(p.oid))::text as item
  from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid=p.pronamespace
  cross join pg_catalog.pg_roles r
  where n.nspname in ('public','family_private','family_identity_private','household_relief_private') and p.prokind='f' and r.rolname in ('anon','authenticated','service_role','barham_siem_writer') and pg_catalog.has_function_privilege(r.oid,p.oid,'EXECUTE')
  union all
  select pg_catalog.jsonb_build_array('routine_definition',n.nspname,p.proname,pg_catalog.pg_get_function_identity_arguments(p.oid),pg_catalog.pg_get_functiondef(p.oid))::text
  from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid=p.pronamespace
  where n.nspname in ('public','family_private','family_identity_private','household_relief_private') and p.prokind in ('f','p')
  union all
  select pg_catalog.jsonb_build_array('schema_grant',n.nspname,r.rolname,a.privilege)::text
  from pg_catalog.pg_namespace n cross join pg_catalog.pg_roles r cross join (values ('USAGE'),('CREATE')) a(privilege)
  where n.nspname in ('public','family_private','family_identity_private','household_relief_private') and r.rolname in ('anon','authenticated','service_role','barham_siem_writer') and pg_catalog.has_schema_privilege(r.oid,n.oid,a.privilege)
  union all
  select pg_catalog.jsonb_build_array('sequence_grant',n.nspname,c.relname,r.rolname,a.privilege)::text
  from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid=c.relnamespace cross join pg_catalog.pg_roles r cross join (values ('USAGE'),('SELECT'),('UPDATE')) a(privilege)
  where n.nspname in ('public','family_private','family_identity_private','household_relief_private') and c.relkind='S' and r.rolname in ('anon','authenticated','service_role','barham_siem_writer') and pg_catalog.has_sequence_privilege(r.oid,c.oid,a.privilege)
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
  where n.nspname in ('public','family_private','family_identity_private','household_relief_private') and c.relkind in ('r','p','v','m','f') and r.rolname in ('anon','authenticated','service_role','barham_siem_writer') and pg_catalog.has_table_privilege(r.oid,c.oid,a.privilege_type)
  union all
  select pg_catalog.jsonb_build_array('column_grant',n.nspname,c.relname,col.attname,r.rolname,a.privilege_type)::text
  from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid=c.relnamespace join pg_catalog.pg_attribute col on col.attrelid=c.oid
  cross join pg_catalog.pg_roles r cross join (values ('SELECT'),('INSERT'),('UPDATE'),('REFERENCES')) a(privilege_type)
  where n.nspname in ('public','family_private','family_identity_private','household_relief_private') and c.relkind in ('r','p','v','m','f') and col.attnum>0 and not col.attisdropped and r.rolname in ('anon','authenticated','service_role','barham_siem_writer') and pg_catalog.has_column_privilege(r.oid,c.oid,col.attnum,a.privilege_type)
)
select pg_catalog.sha256(pg_catalog.convert_to(coalesce(pg_catalog.string_agg(item,E'\n' order by item collate "C"),''),'UTF8')) from items;
$function$
;
REVOKE ALL ON FUNCTION family_private.architecture_surface_fingerprint() FROM PUBLIC,anon,authenticated,service_role;
UPDATE family_private.architecture_surface_baseline SET fingerprint=family_private.architecture_surface_fingerprint(),approved_at=clock_timestamp() WHERE singleton;
SELECT family_private.record_architecture_guard();
