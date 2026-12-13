create or replace function public.family_gmail_store_refresh(p_refresh text) returns boolean language plpgsql security invoker set search_path='' as $$
declare sid uuid;
begin
 if p_refresh is null or length(p_refresh)<16 or length(p_refresh)>4096 or p_refresh ~ '[[:space:]]' then raise exception 'Invalid credential'; end if;
 perform pg_advisory_xact_lock(hashtextextended('family-gmail-refresh',0));
 select id into sid from vault.secrets where name='family_gmail_refresh';
 if sid is null then perform vault.create_secret(p_refresh,'family_gmail_refresh','Direct Gmail offline credential'); else perform vault.update_secret(sid,p_refresh); end if;
 return true;
end; $$;
create or replace function public.family_gmail_get_refresh() returns text language sql security invoker set search_path='' as $$
 select decrypted_secret from vault.decrypted_secrets where name='family_gmail_refresh';
$$;
revoke all on function public.family_gmail_store_refresh(text), public.family_gmail_get_refresh() from public, anon, authenticated;
grant execute on function public.family_gmail_store_refresh(text), public.family_gmail_get_refresh() to service_role;