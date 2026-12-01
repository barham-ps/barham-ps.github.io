-- Family registry v2: additive, no existing family deleted or password changed.
alter table family_identity_private.records add column if not exists needs_mask integer not null default 0 check (needs_mask between 0 and 127);
alter table family_identity_private.records add column if not exists review_status text not null default 'pending' check (review_status in ('pending','verified','review'));
create table if not exists family_identity_private.admin_events (
 event_id bigint generated always as identity primary key, actor uuid not null, action text not null, happened_at timestamptz not null default now()
);
create table if not exists family_identity_private.reset_tokens (
 identity_hash bytea primary key references family_identity_private.records on delete cascade, token_hash bytea unique not null, expires_at timestamptz not null
);
create table if not exists family_identity_private.attempt_buckets (
 bucket integer primary key check(bucket between 0 and 127), minute timestamptz not null, attempts integer not null
);
alter table family_identity_private.admin_events enable row level security;
alter table family_identity_private.reset_tokens enable row level security;
alter table family_identity_private.attempt_buckets enable row level security;
revoke all on all tables in schema family_identity_private from public, anon, authenticated;
create or replace function family_identity_private.require_admin() returns void language plpgsql stable set search_path='' as $$
begin if auth.uid() is null or not coalesce(public.family_is_admin(),false) or coalesce(auth.jwt()->>'aal','') <> 'aal2' then raise exception 'Unauthorized' using errcode='42501'; end if; end $$;
create or replace function family_identity_private.log_admin(p_action text) returns void language sql set search_path='' as $$
 insert into family_identity_private.admin_events(actor,action) values(auth.uid(),p_action)
$$;
create or replace function family_identity_private.allow_attempt(p_identity text) returns boolean language plpgsql set search_path='' as $$
declare b integer; n integer;
begin
 b:=get_byte(family_identity_private.fingerprint(p_identity,'rate'),0)%128;
 insert into family_identity_private.attempt_buckets as t(bucket,minute,attempts) values(b,date_trunc('minute',now()),1)
 on conflict(bucket) do update set attempts=case when t.minute=excluded.minute then least(t.attempts+1,1000) else 1 end,minute=excluded.minute returning attempts into n;
 return n<=20;
end $$;
CREATE OR REPLACE FUNCTION public.family_identity_register(p_id text, p_name text, p_phone text, p_area text, p_size integer, p_password text, p_consent boolean)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare i bytea; ph bytea; k text; result_count integer;
begin
 p_name:=regexp_replace(btrim(p_name),'[[:space:]]+',' ','g');
 if not (select registration_open from family_identity_private.settings where singleton) then return '{"ok":false}'::jsonb;end if;
 if not family_identity_private.valid_values(p_id,p_phone,p_area,p_size) or not family_identity_private.valid_pw(p_password) or p_consent is distinct from true or p_name is null or char_length(p_name) not between 7 and 120 or p_name ~ '[[:digit:][:punct:][:cntrl:]]' or p_name !~ '^[^[:space:]]+( [^[:space:]]+){3,}$' then return '{"ok":false}'::jsonb;end if;
 if not family_identity_private.allow_attempt(p_id) then return '{"ok":false}'::jsonb;end if;
 k:=family_identity_private.key();i:=family_identity_private.fingerprint(p_id,'identity');ph:=family_identity_private.fingerprint(p_phone,'phone');
 insert into family_identity_private.records(identity_hash,phone_hash,encrypted_identity,encrypted_contact,persons,password_hash) values(i,ph,extensions.pgp_sym_encrypt(jsonb_build_object('id',p_id,'name',p_name)::text,k,'cipher-algo=aes256'),extensions.pgp_sym_encrypt(jsonb_build_object('phone',p_phone,'area',btrim(p_area))::text,k,'cipher-algo=aes256'),p_size,extensions.crypt(p_password,extensions.gen_salt('bf',12))) on conflict do nothing;
 get diagnostics result_count=row_count;
 if result_count<>1 then return '{"ok":false}'::jsonb;end if;
 return '{"ok":true}'::jsonb;
end $function$;
CREATE OR REPLACE FUNCTION public.family_identity_login(p_id text, p_password text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare r family_identity_private.records%rowtype; i bytea; k text; t text;
begin
 if not (select updates_open from family_identity_private.settings where singleton) or not coalesce(p_id ~ '^[0-9]{9}$',false) or not family_identity_private.valid_pw(p_password) then return '{"ok":false}'::jsonb;end if;
 if not family_identity_private.allow_attempt(p_id) then return '{"ok":false}'::jsonb;end if;
 i:=family_identity_private.fingerprint(p_id,'identity');
 select * into r from family_identity_private.records where identity_hash=i for update;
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
 return jsonb_build_object('ok',true,'token',t,'size',r.persons,'needs_mask',r.needs_mask)||extensions.pgp_sym_decrypt(r.encrypted_identity,k)::jsonb||extensions.pgp_sym_decrypt(r.encrypted_contact,k)::jsonb;
end $function$;
CREATE OR REPLACE FUNCTION public.family_identity_update(p_token text, p_phone text, p_area text, p_size integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare i bytea; ph bytea; k text;
begin
 if not (select updates_open from family_identity_private.settings where singleton) or not family_identity_private.valid_values('123456789',p_phone,p_area,p_size) or not coalesce(p_token ~ '^[0-9a-f]{64}$',false) then return '{"ok":false}'::jsonb;end if;
 select s.identity_hash into i from family_identity_private.sessions s where s.token_hash=extensions.digest(p_token,'sha256') and s.expires_at>now();
 if not found then return '{"ok":false}'::jsonb;end if;
 perform 1 from family_identity_private.records where identity_hash=i for update;
 if not found then return '{"ok":false}'::jsonb;end if;
 perform 1 from family_identity_private.sessions where identity_hash=i and token_hash=extensions.digest(p_token,'sha256') and expires_at>now() for update;
 if not found then return '{"ok":false}'::jsonb;end if;
 ph:=family_identity_private.fingerprint(p_phone,'phone');k:=family_identity_private.key();
 begin
 update family_identity_private.records set phone_hash=ph,encrypted_contact=extensions.pgp_sym_encrypt(jsonb_build_object('phone',p_phone,'area',btrim(p_area))::text,k,'cipher-algo=aes256'),persons=p_size,review_status='pending',updated_at=now() where identity_hash=i;
 exception when unique_violation then return '{"ok":false}'::jsonb;end;
 delete from family_identity_private.sessions where identity_hash=i;
 return '{"ok":true}'::jsonb;
end $function$;
CREATE OR REPLACE FUNCTION public.family_identity_admin_settings(p_registration boolean, p_updates boolean)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
begin
 if not coalesce(public.family_is_admin(),false) or coalesce(auth.jwt()->>'aal','')<>'aal2' then raise exception 'Unauthorized'; end if;
 update family_identity_private.settings set registration_open=coalesce(p_registration,false),updates_open=coalesce(p_updates,false) where singleton;
 if not coalesce(p_updates,false) then delete from family_identity_private.sessions; end if;
 perform family_identity_private.log_admin('service_settings');
end $function$;
CREATE OR REPLACE FUNCTION public.family_identity_admin_summary()
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare result jsonb;
begin
 if not coalesce(public.family_is_admin(),false) or coalesce(auth.jwt()->>'aal','')<>'aal2' then raise exception 'Unauthorized';end if;
 select jsonb_build_object('registered',count(*),'persons',coalesce(sum(persons),0),'verified',count(*) filter(where review_status='verified'),'pending',count(*) filter(where review_status<>'verified'),'today',count(*) filter(where updated_at >= date_trunc('day',now() at time zone 'Asia/Gaza') at time zone 'Asia/Gaza'),'needs',count(*) filter(where needs_mask<>0)) into result from family_identity_private.records;
 return result||public.family_identity_status();
end $function$;
CREATE OR REPLACE FUNCTION public.family_identity_admin_report()
 RETURNS jsonb
 LANGUAGE plpgsql
 VOLATILE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare k text; result jsonb;
begin
 if auth.uid() is null or not coalesce(public.family_is_admin(),false) or coalesce(auth.jwt()->>'aal','')<>'aal2' then
   raise exception 'Unauthorized' using errcode='42501';
 end if;
 k:=family_identity_private.key();
 if k is null then raise exception 'Report unavailable'; end if;
 with decoded as materialized (
   select extensions.pgp_sym_decrypt(r.encrypted_identity,k)::jsonb as i,
          extensions.pgp_sym_decrypt(r.encrypted_contact,k)::jsonb as c,
          r.persons,r.created_at,r.updated_at,r.identity_hash,r.needs_mask,r.review_status
   from family_identity_private.records r
 ), detail as (
   select i->>'name' as name, '*****'||right(i->>'id',4) as identity,
          '******'||right(c->>'phone',4) as phone, c->>'area' as area,
          persons,created_at,updated_at,identity_hash,needs_mask,review_status
   from decoded
 )
 select jsonb_build_object('registered',count(*),'persons',coalesce(sum(persons),0),
   'generated_at',statement_timestamp(),
   'records',coalesce(jsonb_agg(jsonb_build_object('name',name,'identity',identity,'phone',phone,'area',area,'persons',persons,'created_at',created_at,'updated_at',updated_at,'ref',encode(identity_hash,'hex'),'needs_mask',needs_mask,'review_status',review_status) order by name,identity_hash),'[]'::jsonb))
 into result from detail;
 perform family_identity_private.log_admin('view_register');
 return result;
end $function$;
CREATE OR REPLACE FUNCTION family_identity_private.purge()
 RETURNS void
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
begin
 delete from family_identity_private.sessions where expires_at<=now();
 delete from family_identity_private.reset_tokens where expires_at<=now();
end $function$;

create or replace function public.family_identity_register_v2(p_id text,p_name text,p_phone text,p_area text,p_size integer,p_password text,p_consent boolean,p_needs integer) returns jsonb language plpgsql security definer set search_path='' as $$
declare r jsonb;
begin
 if p_needs is null or p_needs not between 0 and 127 then return '{"ok":false}'::jsonb; end if;
 r:=public.family_identity_register(p_id,p_name,p_phone,p_area,p_size,p_password,p_consent);
 if (r->>'ok')::boolean then update family_identity_private.records set needs_mask=p_needs where identity_hash=family_identity_private.fingerprint(p_id,'identity'); end if;
 return r;
end $$;
create or replace function public.family_identity_update_v2(p_token text,p_phone text,p_area text,p_size integer,p_needs integer) returns jsonb language plpgsql security definer set search_path='' as $$
declare r jsonb; i bytea;
begin
 if p_needs is null or p_needs not between 0 and 127 then return '{"ok":false}'::jsonb; end if;
 select identity_hash into i from family_identity_private.sessions where token_hash=extensions.digest(p_token,'sha256') and expires_at>now();
 r:=public.family_identity_update(p_token,p_phone,p_area,p_size);
 if (r->>'ok')::boolean then update family_identity_private.records set needs_mask=p_needs where identity_hash=i; end if;
 return r;
end $$;
create or replace function public.family_identity_admin_review(p_ref text,p_status text) returns void language plpgsql security definer set search_path='' as $$
begin
 perform family_identity_private.require_admin();
 if p_ref !~ '^[0-9a-f]{64}$' or p_status not in ('pending','verified','review') then raise exception 'Invalid'; end if;
 update family_identity_private.records set review_status=p_status where identity_hash=decode(p_ref,'hex');
 if not found then raise exception 'Not found'; end if;
 perform family_identity_private.log_admin('review_'||p_status);
end $$;
create or replace function public.family_identity_admin_correct(p_ref text,p_name text,p_area text,p_size integer) returns void language plpgsql security definer set search_path='' as $$
declare r family_identity_private.records%rowtype; k text; i jsonb; c jsonb;
begin
 perform family_identity_private.require_admin();
 p_name:=regexp_replace(btrim(p_name),'[[:space:]]+',' ','g');
 if p_ref !~ '^[0-9a-f]{64}$' or p_name is null or char_length(p_name) not between 7 and 120 or p_name ~ '[[:digit:][:punct:][:cntrl:]]' or p_name !~ '^[^[:space:]]+( [^[:space:]]+){3,}$' or not coalesce(char_length(btrim(p_area)) between 2 and 100 and p_size between 1 and 50,false) then raise exception 'Invalid'; end if;
 select * into r from family_identity_private.records where identity_hash=decode(p_ref,'hex') for update;
 if not found then raise exception 'Not found'; end if;
 k:=family_identity_private.key(); i:=extensions.pgp_sym_decrypt(r.encrypted_identity,k)::jsonb; c:=extensions.pgp_sym_decrypt(r.encrypted_contact,k)::jsonb;
 update family_identity_private.records set encrypted_identity=extensions.pgp_sym_encrypt((i||jsonb_build_object('name',p_name))::text,k,'cipher-algo=aes256'),encrypted_contact=extensions.pgp_sym_encrypt((c||jsonb_build_object('area',btrim(p_area)))::text,k,'cipher-algo=aes256'),persons=p_size,review_status='pending',updated_at=now() where identity_hash=r.identity_hash;
 delete from family_identity_private.sessions where identity_hash=r.identity_hash;
 perform family_identity_private.log_admin('correct_family');
end $$;
create or replace function public.family_identity_admin_reset(p_ref text,p_verified boolean) returns text language plpgsql security definer set search_path='' as $$
declare t text; i bytea;
begin
 perform family_identity_private.require_admin();
 if p_verified is distinct from true or not coalesce(p_ref ~ '^[0-9a-f]{64}$',false) then raise exception 'Invalid'; end if;
 select identity_hash into i from family_identity_private.records where identity_hash=decode(p_ref,'hex') for update;
 if not found then raise exception 'Not found'; end if;
 t:=encode(extensions.gen_random_bytes(24),'hex');
 insert into family_identity_private.reset_tokens(identity_hash,token_hash,expires_at) values(i,extensions.digest(t,'sha256'),now()+interval '15 minutes') on conflict(identity_hash) do update set token_hash=excluded.token_hash,expires_at=excluded.expires_at;
 perform family_identity_private.log_admin('issue_password_reset');
 return t;
end $$;
create or replace function public.family_identity_reset_password(p_id text,p_token text,p_password text) returns jsonb language plpgsql security definer set search_path='' as $$
declare i bytea;
begin
 if not coalesce(p_id ~ '^[0-9]{9}$' and p_token ~ '^[0-9a-f]{48}$',false) or not family_identity_private.valid_pw(p_password) then return '{"ok":false}'::jsonb; end if;
 if not family_identity_private.allow_attempt(p_id) then return '{"ok":false}'::jsonb; end if;
 i:=family_identity_private.fingerprint(p_id,'identity');
 perform 1 from family_identity_private.records where identity_hash=i for update;
 if not found then return '{"ok":false}'::jsonb; end if;
 delete from family_identity_private.reset_tokens where identity_hash=i and token_hash=extensions.digest(p_token,'sha256') and expires_at>now();
 if not found then return '{"ok":false}'::jsonb; end if;
 update family_identity_private.records set password_hash=extensions.crypt(p_password,extensions.gen_salt('bf',12)),failures=0,blocked_until=null where identity_hash=i;
 delete from family_identity_private.sessions where identity_hash=i;
 return '{"ok":true}'::jsonb;
end $$;
create or replace function public.family_identity_admin_activity() returns jsonb language plpgsql security definer set search_path='' as $$
declare r jsonb;
begin
 perform family_identity_private.require_admin();
 select coalesce(jsonb_agg(to_jsonb(e) order by e.happened_at desc),'[]'::jsonb) into r from (select action,happened_at from family_identity_private.admin_events order by event_id desc limit 100) e;
 return r;
end $$;
create or replace function public.family_identity_admin_export_event(p_kind text) returns void language plpgsql security definer set search_path='' as $$
begin
 perform family_identity_private.require_admin();
 if p_kind not in ('xlsx','pdf','aggregate','outreach_draft') then raise exception 'Invalid'; end if;
 perform family_identity_private.log_admin('prepare_'||p_kind);
end $$;
revoke execute on all functions in schema family_identity_private from public,anon,authenticated;
revoke execute on function public.family_identity_register_v2(text,text,text,text,integer,text,boolean,integer),public.family_identity_update_v2(text,text,text,integer,integer),public.family_identity_reset_password(text,text,text),public.family_identity_admin_review(text,text),public.family_identity_admin_correct(text,text,text,integer),public.family_identity_admin_reset(text,boolean),public.family_identity_admin_activity(),public.family_identity_admin_export_event(text) from public,anon,authenticated;
grant execute on function public.family_identity_register_v2(text,text,text,text,integer,text,boolean,integer),public.family_identity_update_v2(text,text,text,integer,integer),public.family_identity_reset_password(text,text,text) to anon,authenticated;
grant execute on function public.family_identity_admin_review(text,text),public.family_identity_admin_correct(text,text,text,integer),public.family_identity_admin_reset(text,boolean),public.family_identity_admin_activity(),public.family_identity_admin_export_event(text) to authenticated;

