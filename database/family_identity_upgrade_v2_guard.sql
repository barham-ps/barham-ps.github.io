create or replace function family_identity_private.allow_attempt(p_identity text) returns boolean language plpgsql set search_path='' as $$
declare b integer; n integer;
begin
 b:=get_byte(family_identity_private.fingerprint(p_identity,'rate'),0)%32;
 insert into family_identity_private.attempt_buckets as t(bucket,minute,attempts) values(b,date_trunc('minute',now()),1)
 on conflict(bucket) do update set attempts=case when t.minute=excluded.minute then least(t.attempts+1,1000) else 1 end,minute=excluded.minute returning attempts into n;
 return n<=8;
end $$;
CREATE OR REPLACE FUNCTION public.family_identity_admin_settings(p_registration boolean, p_updates boolean)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
begin
 perform family_identity_private.require_admin();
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
 perform family_identity_private.require_admin();
 select jsonb_build_object('registered',count(*),'persons',coalesce(sum(persons),0),'verified',count(*) filter(where review_status='verified'),'pending',count(*) filter(where review_status<>'verified'),'today',count(*) filter(where updated_at >= date_trunc('day',now() at time zone 'Asia/Gaza') at time zone 'Asia/Gaza'),'needs',count(*) filter(where needs_mask<>0)) into result from family_identity_private.records;
 return result||public.family_identity_status();
end $function$;
