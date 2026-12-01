-- Expand name validation and add a protected, masked report snapshot.
create or replace function public.family_identity_register(p_id text,p_name text,p_phone text,p_area text,p_size integer,p_password text,p_consent boolean) returns jsonb language plpgsql security definer set search_path='' as $$
declare i bytea; ph bytea; k text; result_count integer;
begin
 p_name:=regexp_replace(btrim(p_name),'[[:space:]]+',' ','g');
 if not (select registration_open from family_identity_private.settings where singleton) then return '{"ok":false}'::jsonb;end if;
 if not family_identity_private.valid_values(p_id,p_phone,p_area,p_size) or not family_identity_private.valid_pw(p_password) or p_consent is distinct from true or p_name is null or char_length(p_name) not between 7 and 120 or p_name !~ '^[^[:space:]]+( [^[:space:]]+){3,}$' then return '{"ok":false}'::jsonb;end if;
 if not family_identity_private.allow_attempt() then return '{"ok":false}'::jsonb;end if;
 k:=family_identity_private.key();i:=family_identity_private.fingerprint(p_id,'identity');ph:=family_identity_private.fingerprint(p_phone,'phone');
 insert into family_identity_private.records(identity_hash,phone_hash,encrypted_identity,encrypted_contact,persons,password_hash) values(i,ph,extensions.pgp_sym_encrypt(jsonb_build_object('id',p_id,'name',p_name)::text,k,'cipher-algo=aes256'),extensions.pgp_sym_encrypt(jsonb_build_object('phone',p_phone,'area',btrim(p_area))::text,k,'cipher-algo=aes256'),p_size,extensions.crypt(p_password,extensions.gen_salt('bf',12))) on conflict do nothing;
 get diagnostics result_count=row_count;
 if result_count<>1 then return '{"ok":false}'::jsonb;end if;
 return '{"ok":true}'::jsonb;
end $$;
create or replace function public.family_identity_admin_report() returns jsonb
language plpgsql security definer stable set search_path='' as $$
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
          r.persons,r.created_at,r.updated_at,r.identity_hash
   from family_identity_private.records r
 ), detail as (
   select i->>'name' as name, '*****'||right(i->>'id',4) as identity,
          '******'||right(c->>'phone',4) as phone, c->>'area' as area,
          persons,created_at,updated_at,identity_hash
   from decoded
 )
 select jsonb_build_object('registered',count(*),'persons',coalesce(sum(persons),0),
   'generated_at',statement_timestamp(),
   'records',coalesce(jsonb_agg(jsonb_build_object('name',name,'identity',identity,'phone',phone,'area',area,'persons',persons,'created_at',created_at,'updated_at',updated_at) order by name,identity_hash),'[]'::jsonb))
 into result from detail;
 return result;
end $$;
revoke all on function public.family_identity_admin_report() from public,anon,authenticated;
grant execute on function public.family_identity_admin_report() to authenticated;
