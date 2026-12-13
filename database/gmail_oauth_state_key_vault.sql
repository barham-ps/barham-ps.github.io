do $$ begin
 perform pg_advisory_xact_lock(hashtextextended('family-gmail-oauth-state-key',0));
 if not exists(select 1 from vault.secrets where name='family_gmail_oauth_state_key') then
 perform vault.create_secret(encode(extensions.gen_random_bytes(32),'hex'),'family_gmail_oauth_state_key','Gmail OAuth state encryption key');
 end if;
end $$;
create or replace function public.family_gmail_get_state_key() returns text language sql security invoker set search_path='' as $$
 select decrypted_secret from vault.decrypted_secrets where name='family_gmail_oauth_state_key';
$$;
revoke all on function public.family_gmail_get_state_key() from public, anon, authenticated;
grant execute on function public.family_gmail_get_state_key() to service_role;