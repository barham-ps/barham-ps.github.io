-- Staged migration. Do not apply before approving retention, access and identity-verification procedures.
begin;
create schema if not exists family_identity_private;
revoke all on schema family_identity_private from public, anon, authenticated;
create table family_identity_private.settings(singleton boolean primary key default true check(singleton), registration_open boolean not null default false, updates_open boolean not null default false);
insert into family_identity_private.settings default values;
-- Key stays in Vault; no secret in repository or public client.
select vault.create_secret(encode(extensions.gen_random_bytes(32),'hex'),'family_identity_encryption_v1','Family identity encryption/HMAC root');
create table family_identity_private.approvals (
  token_hash bytea primary key, identity_hash bytea not null unique, phone_hash bytea not null,
  expires_at timestamptz not null default now()+interval '48 hours'
);
create table family_identity_private.records (
  identity_hash bytea primary key, phone_hash bytea not null unique,
  encrypted_identity bytea not null, encrypted_contact bytea not null,
  persons integer not null check(persons between 1 and 50), password_hash text not null,
  expires_at timestamptz not null default now()+interval '180 days',
  failures integer not null default 0, blocked_until timestamptz,
  updated_at timestamptz not null default now()
);
create table family_identity_private.sessions (
  token_hash bytea primary key, identity_hash bytea not null unique references family_identity_private.records on delete cascade,
  expires_at timestamptz not null default now()+interval '5 minutes'
);
create table family_identity_private.rate_guard (singleton boolean primary key default true check(singleton), minute timestamptz not null default date_trunc('minute',now()), attempts integer not null default 0);
insert into family_identity_private.rate_guard default values;
alter table family_identity_private.settings enable row level security;
alter table family_identity_private.approvals enable row level security;
alter table family_identity_private.records enable row level security;
alter table family_identity_private.sessions enable row level security;
alter table family_identity_private.rate_guard enable row level security;
revoke all on all tables in schema family_identity_private from public, anon, authenticated;
create function family_identity_private.key() returns text language sql stable set search_path='' as $$
select decrypted_secret from vault.decrypted_secrets where name='family_identity_encryption_v1' limit 1
$$;
create function family_identity_private.fingerprint(v text, purpose text) returns bytea language sql stable set search_path='' as $$
select extensions.hmac(purpose||':'||v,family_identity_private.key(),'sha256')
$$;
create function family_identity_private.valid_values(i text,p text,a text,s integer) returns boolean language sql immutable set search_path='' as $$
select coalesce(i ~ '^[0-9]{9}$' and i <> '000000000' and p ~ '^05[69][0-9]{7}$' and char_length(btrim(a)) between 2 and 100 and s between 1 and 50,false)
$$;
create function family_identity_private.valid_pw(p text) returns boolean language sql immutable set search_path='' as $$
select coalesce(char_length(p)>=10 and octet_length(p)<=72 and btrim(p)<>'',false)
$$;
create function family_identity_private.allow_attempt() returns boolean language plpgsql set search_path='' as $$
declare n integer;
begin
 update family_identity_private.rate_guard set attempts=case when minute=date_trunc('minute',now()) then attempts+1 else 1 end,minute=date_trunc('minute',now()) where singleton returning attempts into n;
 return n<=120;
end $$;
create function public.family_identity_status() returns jsonb language sql security definer stable set search_path='' as $$
select jsonb_build_object('registration_open',registration_open,'updates_open',updates_open) from family_identity_private.settings where singleton
$$;
create function public.family_identity_admin_settings(p_registration boolean,p_updates boolean) returns void language plpgsql security definer set search_path='' as $$
begin
 if not coalesce(public.family_is_admin(),false) or coalesce(auth.jwt()->>'aal','')<>'aal2' then raise exception 'Unauthorized'; end if;
 update family_identity_private.settings set registration_open=coalesce(p_registration,false),updates_open=coalesce(p_updates,false) where singleton;
 if not coalesce(p_updates,false) then delete from family_identity_private.sessions; end if;
end $$;
-- Issue only after verifying the household representative through a confidential administrative process.
create function public.family_identity_admin_approve(p_id text,p_phone text) returns text language plpgsql security definer set search_path='' as $$
declare t text; i bytea; ph bytea;
begin
 if not coalesce(public.family_is_admin(),false) or coalesce(auth.jwt()->>'aal','')<>'aal2' then raise exception 'Unauthorized'; end if;
 if not family_identity_private.valid_values(p_id,p_phone,'NA',1) then raise exception 'Invalid'; end if;
 i:=family_identity_private.fingerprint(p_id,'identity'); ph:=family_identity_private.fingerprint(p_phone,'phone');
 if exists(select 1 from family_identity_private.records where identity_hash=i or phone_hash=ph) then return null;end if;
 t:=encode(extensions.gen_random_bytes(16),'hex');
 insert into family_identity_private.approvals(token_hash,identity_hash,phone_hash) values(extensions.digest(t,'sha256'),i,ph) on conflict(identity_hash) do update set token_hash=excluded.token_hash,phone_hash=excluded.phone_hash,expires_at=now()+interval '48 hours';
 return t;
end $$;
create function public.family_identity_register(p_id text,p_name text,p_phone text,p_area text,p_size integer,p_invite text,p_password text,p_consent boolean) returns jsonb language plpgsql security definer set search_path='' as $$
declare i bytea; ph bytea; k text; invitation family_identity_private.approvals%rowtype; result_count integer;
begin
 if not (select registration_open from family_identity_private.settings where singleton) then return '{"ok":false}'::jsonb;end if;
 if not family_identity_private.valid_values(p_id,p_phone,p_area,p_size) or not family_identity_private.valid_pw(p_password) or p_consent is distinct from true or p_name is null or char_length(p_name) not between 7 and 120 or p_name !~ '^[^[:space:]]+( [^[:space:]]+){3}$' or p_invite is null or p_invite !~ '^[0-9a-f]{32}$' then return '{"ok":false}'::jsonb;end if;
 if not family_identity_private.allow_attempt() then return '{"ok":false}'::jsonb;end if;
 k:=family_identity_private.key();i:=family_identity_private.fingerprint(p_id,'identity');ph:=family_identity_private.fingerprint(p_phone,'phone');
 select * into invitation from family_identity_private.approvals where token_hash=extensions.digest(p_invite,'sha256') and identity_hash=i and phone_hash=ph and expires_at>now() for update;
 if not found then return '{"ok":false}'::jsonb;end if;
 insert into family_identity_private.records(identity_hash,phone_hash,encrypted_identity,encrypted_contact,persons,password_hash) values(i,ph,extensions.pgp_sym_encrypt(jsonb_build_object('id',p_id,'name',p_name)::text,k,'cipher-algo=aes256'),extensions.pgp_sym_encrypt(jsonb_build_object('phone',p_phone,'area',btrim(p_area))::text,k,'cipher-algo=aes256'),p_size,extensions.crypt(p_password,extensions.gen_salt('bf',12))) on conflict do nothing;
 get diagnostics result_count=row_count;
 if result_count<>1 then return '{"ok":false}'::jsonb;end if;
 delete from family_identity_private.approvals where identity_hash=i;
 return '{"ok":true}'::jsonb;
end $$;
create function public.family_identity_login(p_id text,p_password text) returns jsonb language plpgsql security definer set search_path='' as $$
declare r family_identity_private.records%rowtype; i bytea; k text; t text;
begin
 if not (select updates_open from family_identity_private.settings where singleton) or not coalesce(p_id ~ '^[0-9]{9}$',false) or not family_identity_private.valid_pw(p_password) then return '{"ok":false}'::jsonb;end if;
 if not family_identity_private.allow_attempt() then return '{"ok":false}'::jsonb;end if;
 i:=family_identity_private.fingerprint(p_id,'identity');
 select * into r from family_identity_private.records where identity_hash=i and expires_at>now() for update;
 if not found then
 perform extensions.crypt(p_password,'$2a$12$abcdefghijklmnopqrstuu');return '{"ok":false}'::jsonb;
 end if;
 if r.blocked_until>now() then return '{"ok":false}'::jsonb;end if;
 if extensions.crypt(p_password,r.password_hash)<>r.password_hash then
 update family_identity_private.records set failures=case when blocked_until is not null and blocked_until<=now() then 1 else failures+1 end,blocked_until=case when failures+1>=5 and (blocked_until is null or blocked_until>now()) then now()+interval '15 minutes' else null end where identity_hash=i;
 return '{"ok":false}'::jsonb;
 end if;
 update family_identity_private.records set failures=0,blocked_until=null where identity_hash=i;
 t:=encode(extensions.gen_random_bytes(32),'hex');
 insert into family_identity_private.sessions(token_hash,identity_hash) values(extensions.digest(t,'sha256'),i) on conflict(identity_hash) do update set token_hash=excluded.token_hash,expires_at=now()+interval '5 minutes';
 k:=family_identity_private.key();
 return jsonb_build_object('ok',true,'token',t,'size',r.persons)||extensions.pgp_sym_decrypt(r.encrypted_identity,k)::jsonb||extensions.pgp_sym_decrypt(r.encrypted_contact,k)::jsonb;
end $$;
create function public.family_identity_update(p_token text,p_phone text,p_area text,p_size integer) returns jsonb language plpgsql security definer set search_path='' as $$
declare i bytea; ph bytea; k text;
begin
 if not (select updates_open from family_identity_private.settings where singleton) or not family_identity_private.valid_values('123456789',p_phone,p_area,p_size) or not coalesce(p_token ~ '^[0-9a-f]{64}$',false) then return '{"ok":false}'::jsonb;end if;
 select s.identity_hash into i from family_identity_private.sessions s where s.token_hash=extensions.digest(p_token,'sha256') and s.expires_at>now();
 if not found then return '{"ok":false}'::jsonb;end if;
 perform 1 from family_identity_private.records where identity_hash=i and expires_at>now() for update;
 if not found then return '{"ok":false}'::jsonb;end if;
 perform 1 from family_identity_private.sessions where identity_hash=i and token_hash=extensions.digest(p_token,'sha256') and expires_at>now() for update;
 if not found then return '{"ok":false}'::jsonb;end if;
 ph:=family_identity_private.fingerprint(p_phone,'phone');k:=family_identity_private.key();
 begin
 update family_identity_private.records set phone_hash=ph,encrypted_contact=extensions.pgp_sym_encrypt(jsonb_build_object('phone',p_phone,'area',btrim(p_area))::text,k,'cipher-algo=aes256'),persons=p_size,updated_at=now() where identity_hash=i;
 exception when unique_violation then return '{"ok":false}'::jsonb;end;
 delete from family_identity_private.sessions where identity_hash=i;
 return '{"ok":true}'::jsonb;
end $$;
create function public.family_identity_admin_summary() returns jsonb language plpgsql security definer set search_path='' as $$
declare result jsonb;
begin
 if not coalesce(public.family_is_admin(),false) or coalesce(auth.jwt()->>'aal','')<>'aal2' then raise exception 'Unauthorized';end if;
 select jsonb_build_object('registered',count(*),'persons',coalesce(sum(persons),0)) into result from family_identity_private.records where expires_at>now();
 return result||public.family_identity_status();
end $$;
create function family_identity_private.purge() returns void language plpgsql set search_path='' as $$
begin
 delete from family_identity_private.sessions where expires_at<=now();
 delete from family_identity_private.approvals where expires_at<=now();
 delete from family_identity_private.records where expires_at<=now();
end $$;
revoke execute on all functions in schema family_identity_private from public,anon,authenticated;
revoke execute on function public.family_identity_status(),public.family_identity_register(text,text,text,text,integer,text,text,boolean),public.family_identity_login(text,text),public.family_identity_update(text,text,text,integer),public.family_identity_admin_settings(boolean,boolean),public.family_identity_admin_approve(text,text),public.family_identity_admin_summary() from public,anon,authenticated;
grant execute on function public.family_identity_status(),public.family_identity_register(text,text,text,text,integer,text,text,boolean),public.family_identity_login(text,text),public.family_identity_update(text,text,text,integer) to anon,authenticated;
grant execute on function public.family_identity_admin_settings(boolean,boolean),public.family_identity_admin_approve(text,text),public.family_identity_admin_summary() to authenticated;
-- Schedule expiry cleanup when this reviewed migration is applied.
select cron.schedule('family-identity-expiry','30 2 * * *','select family_identity_private.purge()');
commit;
