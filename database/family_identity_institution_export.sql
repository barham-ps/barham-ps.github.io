-- Controlled institution-specific exports. Family registry rows remain unchanged.
create table if not exists family_identity_private.institutions (
 id uuid primary key default gen_random_uuid(),
 name text not null check(char_length(name) between 2 and 150),
 email text not null check(char_length(email) between 5 and 254),
 active boolean not null default true,
 created_at timestamptz not null default now(),
 unique(name,email)
);
create table if not exists family_identity_private.institution_consents (
 identity_hash bytea not null references family_identity_private.records on delete cascade,
 institution_id uuid not null references family_identity_private.institutions on delete cascade,
 agreed_at timestamptz not null default now(),
 expires_at timestamptz not null default now()+interval '90 days',
 primary key(identity_hash,institution_id)
);
create index if not exists institution_consents_recipient_idx on family_identity_private.institution_consents(institution_id,expires_at);
create table if not exists family_identity_private.institution_exports (
 id bigint generated always as identity primary key,
 institution_id uuid not null references family_identity_private.institutions,
 actor uuid not null,
 families integer not null check(families>=0),
 created_at timestamptz not null default now()
);
alter table family_identity_private.institutions enable row level security;
alter table family_identity_private.institution_consents enable row level security;
alter table family_identity_private.institution_exports enable row level security;
revoke all on all tables in schema family_identity_private from public,anon,authenticated;

create or replace function public.family_identity_admin_institutions() returns jsonb language plpgsql security definer set search_path='' as $$
declare result jsonb;
begin
 perform family_identity_private.require_admin();
 select coalesce(jsonb_agg(jsonb_build_object('id',i.id,'name',i.name,'email',i.email,'active',i.active,'consents',(select count(*) from family_identity_private.institution_consents c where c.institution_id=i.id and c.expires_at>now())) order by i.name),'[]'::jsonb) into result from family_identity_private.institutions i;
 return result;
end $$;
create or replace function public.family_identity_admin_add_institution(p_name text,p_email text,p_verified boolean) returns uuid language plpgsql security definer set search_path='' as $$
declare result uuid;
begin
 perform family_identity_private.require_admin();
 p_name:=btrim(p_name);p_email:=lower(btrim(p_email));
 if p_verified is distinct from true or not coalesce(char_length(p_name) between 2 and 150 and char_length(p_email) between 5 and 254 and p_email ~ '^[^[:space:]@?&#]+@[^[:space:]@?&#]+[.][^[:space:]@?&#]+$',false) then raise exception 'Invalid recipient'; end if;
 insert into family_identity_private.institutions(name,email) values(p_name,p_email) returning id into result;
 perform family_identity_private.log_admin('institution_added');
 return result;
end $$;
create or replace function public.family_identity_admin_disable_institution(p_id uuid) returns void language plpgsql security definer set search_path='' as $$
begin
 perform family_identity_private.require_admin();
 update family_identity_private.institutions set active=false where id=p_id;
 if not found then raise exception 'Not found'; end if;
 perform family_identity_private.log_admin('institution_disabled');
end $$;

create or replace function family_identity_private.share_session(p_token text) returns bytea language plpgsql set search_path='' as $$
declare i bytea;
begin
 if not coalesce(p_token ~ '^[0-9a-f]{64}$',false) then raise exception 'Unauthorized' using errcode='42501'; end if;
 select identity_hash into i from family_identity_private.sessions where token_hash=extensions.digest(p_token,'sha256') and expires_at>now();
 if not found then raise exception 'Unauthorized' using errcode='42501'; end if;
 return i;
end $$;
create or replace function public.family_identity_share_options(p_token text) returns jsonb language plpgsql security definer set search_path='' as $$
declare i bytea;result jsonb;
begin
 i:=family_identity_private.share_session(p_token);
 select coalesce(jsonb_agg(jsonb_build_object('id',o.id,'name',o.name,'email',o.email,'consented',c.expires_at>now(),'expires_at',c.expires_at) order by o.name),'[]'::jsonb) into result
 from family_identity_private.institutions o left join family_identity_private.institution_consents c on c.institution_id=o.id and c.identity_hash=i where o.active;
 return result;
end $$;
create or replace function public.family_identity_share_set(p_token text,p_institution uuid,p_consent boolean) returns jsonb language plpgsql security definer set search_path='' as $$
declare i bytea;
begin
 i:=family_identity_private.share_session(p_token);
 if p_consent is null then return '{"ok":false}'::jsonb;end if;
 if p_consent then
  perform 1 from family_identity_private.institutions where id=p_institution and active for share;
  if not found then return '{"ok":false}'::jsonb;end if;
  insert into family_identity_private.institution_consents(identity_hash,institution_id) values(i,p_institution) on conflict(identity_hash,institution_id) do update set agreed_at=now(),expires_at=now()+interval '90 days';
 else
  delete from family_identity_private.institution_consents where identity_hash=i and institution_id=p_institution;
 end if;
 return '{"ok":true}'::jsonb;
end $$;
create or replace function public.family_identity_admin_institution_report(p_institution uuid,p_confirm boolean) returns jsonb language plpgsql security definer set search_path='' as $$
declare o family_identity_private.institutions%rowtype;k text;result jsonb;n integer;
begin
 perform family_identity_private.require_admin();
 if p_confirm is distinct from true then raise exception 'Confirmation required';end if;
 select * into o from family_identity_private.institutions where id=p_institution and active for share;
 if not found then raise exception 'Recipient unavailable';end if;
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
end $$;
revoke execute on function family_identity_private.share_session(text) from public,anon,authenticated;
revoke execute on function public.family_identity_admin_institutions(),public.family_identity_admin_add_institution(text,text,boolean),public.family_identity_admin_disable_institution(uuid),public.family_identity_admin_institution_report(uuid,boolean),public.family_identity_share_options(text),public.family_identity_share_set(text,uuid,boolean) from public,anon,authenticated;
grant execute on function public.family_identity_admin_institutions(),public.family_identity_admin_add_institution(text,text,boolean),public.family_identity_admin_disable_institution(uuid),public.family_identity_admin_institution_report(uuid,boolean) to authenticated;
grant execute on function public.family_identity_share_options(text),public.family_identity_share_set(text,uuid,boolean) to anon,authenticated;
