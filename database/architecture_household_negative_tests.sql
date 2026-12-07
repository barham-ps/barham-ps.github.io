begin;
set local role authenticated;
select set_config('request.jwt.claims','{"role":"authenticated","aal":"aal1","sub":"00000000-0000-4000-8000-000000000001","session_id":"00000000-0000-4000-8000-000000000002"}',true);
do $test$
declare stmt text;
begin
 foreach stmt in array array[
 'select public.relief_household_admin_summary()',
 'select public.relief_household_admin_issue()',
 'select public.relief_household_admin_settings(false,false)',
 'select public.relief_household_admin_revoke(''00000000-0000-4000-8000-000000000003'')',
 'select public.relief_household_admin_purge_expired()',
 'select household_relief_private.admin_summary()',
 'select household_relief_private.admin_issue()',
 'select household_relief_private.admin_settings(false,false)',
 'select household_relief_private.admin_revoke(''00000000-0000-4000-8000-000000000003'')',
 'select household_relief_private.admin_purge_expired()'
 ] loop
  begin
   execute stmt;
   raise exception 'Unexpected unauthorized success: %',stmt;
  exception when insufficient_privilege then null;
  end;
 end loop;
end;
$test$;
rollback;
select 10 as denied_unauthorized_household_requests;