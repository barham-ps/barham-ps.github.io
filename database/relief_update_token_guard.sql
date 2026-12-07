CREATE OR REPLACE FUNCTION public.family_identity_update_v2(p_token text, p_phone text, p_area text, p_size integer, p_needs integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare r jsonb; i bytea;
begin
 -- Reject malformed or oversized credentials before hashing or reading session state.
 if p_token is null or octet_length(p_token) <> 64 or p_token !~ '^[0-9a-f]{64}$' then return '{"ok":false}'::jsonb; end if;
 if p_needs is null or p_needs not between 0 and 127 then return '{"ok":false}'::jsonb; end if;
 select identity_hash into i from family_identity_private.sessions where token_hash=extensions.digest(p_token,'sha256') and expires_at>now();
 r:=public.family_identity_update(p_token,p_phone,p_area,p_size);
 if (r->>'ok')::boolean then update family_identity_private.records set needs_mask=p_needs where identity_hash=i; end if;
 return r;
end $function$;
