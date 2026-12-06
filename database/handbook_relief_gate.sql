-- Additive CAPTCHA rollout and server-side revocation. Run as a single migration.
-- The flag defaults off; do not enable until the Turnstile secret and end-to-end test succeed.
ALTER TABLE family_identity_private.settings ADD COLUMN IF NOT EXISTS captcha_required boolean NOT NULL DEFAULT false;
CREATE TABLE IF NOT EXISTS family_identity_private.captcha_redemptions (
 token_hash bytea PRIMARY KEY CHECK(octet_length(token_hash)=32),
 expires_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS captcha_redemptions_expiry ON family_identity_private.captcha_redemptions(expires_at);
ALTER TABLE family_identity_private.captcha_redemptions ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON family_identity_private.captcha_redemptions FROM PUBLIC,anon,authenticated,service_role;
CREATE OR REPLACE FUNCTION public.family_identity_register_v2(p_id text, p_name text, p_phone text, p_area text, p_size integer, p_password text, p_consent boolean, p_needs integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare r jsonb;
begin
 if coalesce((select captcha_required from family_identity_private.settings where singleton),true) then return '{"ok":false}'::jsonb; end if;
 if p_needs is null or p_needs not between 0 and 127 then return '{"ok":false}'::jsonb; end if;
 r:=public.family_identity_register(p_id,p_name,p_phone,p_area,p_size,p_password,p_consent);
 if (r->>'ok')::boolean then update family_identity_private.records set needs_mask=p_needs where identity_hash=family_identity_private.fingerprint(p_id,'identity'); end if;
 return r;
end $function$
;
CREATE OR REPLACE FUNCTION public.family_identity_status()
 RETURNS jsonb
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
select jsonb_build_object('registration_open',registration_open,'updates_open',updates_open,'captcha_required',captcha_required) from family_identity_private.settings where singleton
$function$
;
CREATE OR REPLACE FUNCTION public.family_identity_register_verified(
 p_id text,p_name text,p_phone text,p_area text,p_size integer,p_password text,p_consent boolean,p_needs integer,p_captcha_digest text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path='' AS $$
DECLARE r jsonb; accepted integer;
BEGIN
 IF coalesce(auth.jwt()->>'role','') <> 'service_role' THEN RAISE EXCEPTION 'Unauthorized' USING ERRCODE='42501'; END IF;
 IF NOT coalesce(p_captcha_digest ~ '^[0-9a-f]{64}$' AND p_needs between 0 and 127,false) THEN RETURN '{"ok":false}'::jsonb; END IF;
 DELETE FROM family_identity_private.captcha_redemptions WHERE expires_at<=clock_timestamp();
 INSERT INTO family_identity_private.captcha_redemptions VALUES(decode(p_captcha_digest,'hex'),clock_timestamp()+interval '10 minutes') ON CONFLICT DO NOTHING;
 GET DIAGNOSTICS accepted=ROW_COUNT;
 IF accepted<>1 THEN RETURN '{"ok":false}'::jsonb; END IF;
 r:=public.family_identity_register(p_id,p_name,p_phone,p_area,p_size,p_password,p_consent);
 IF (r->>'ok')::boolean THEN UPDATE family_identity_private.records SET needs_mask=p_needs WHERE identity_hash=family_identity_private.fingerprint(p_id,'identity'); END IF;
 RETURN r;
END $$;
REVOKE ALL ON FUNCTION public.family_identity_register_verified(text,text,text,text,integer,text,boolean,integer,text) FROM PUBLIC,anon,authenticated;
GRANT EXECUTE ON FUNCTION public.family_identity_register_verified(text,text,text,text,integer,text,boolean,integer,text) TO service_role;

-- Only the high-entropy bearer token can revoke its own session. Identical reply for missing/expired token.
CREATE OR REPLACE FUNCTION public.family_identity_logout(p_token text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path='' AS $$
BEGIN
 IF coalesce(p_token ~ '^[0-9a-f]{64}$',false) THEN
  DELETE FROM family_identity_private.sessions WHERE token_hash=extensions.digest(p_token,'sha256');
 END IF;
 RETURN '{"ok":true}'::jsonb;
END $$;
REVOKE ALL ON FUNCTION public.family_identity_logout(text) FROM PUBLIC,anon,authenticated,service_role;
GRANT EXECUTE ON FUNCTION public.family_identity_logout(text) TO anon,authenticated;

-- Enforce stronger new credentials without denying existing accounts.
CREATE OR REPLACE FUNCTION family_identity_private.valid_new_pw(p text) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path='' AS $
 SELECT coalesce(family_identity_private.valid_pw(p) AND char_length(p)>=15,false)
$;
REVOKE ALL ON FUNCTION family_identity_private.valid_new_pw(text) FROM PUBLIC,anon,authenticated,service_role;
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
 if not family_identity_private.valid_values(p_id,p_phone,p_area,p_size) or not family_identity_private.valid_new_pw(p_password) or p_consent is distinct from true or p_name is null or char_length(p_name) not between 7 and 120 or p_name ~ '[[:digit:][:punct:][:cntrl:]]' or p_name !~ '^[^[:space:]]+( [^[:space:]]+){3,}; no real records or session tokens are accessed.
DO $$
DECLARE prior boolean;
BEGIN
 IF has_function_privilege('anon','public.family_identity_register_verified(text,text,text,text,integer,text,boolean,integer,text)','EXECUTE')
 OR has_function_privilege('authenticated','public.family_identity_register_verified(text,text,text,text,integer,text,boolean,integer,text)','EXECUTE')
 OR NOT has_function_privilege('service_role','public.family_identity_register_verified(text,text,text,text,integer,text,boolean,integer,text)','EXECUTE') THEN RAISE EXCEPTION 'Verified registration ACL failed'; END IF;
 SELECT captcha_required INTO STRICT prior FROM family_identity_private.settings WHERE singleton FOR UPDATE;
 UPDATE family_identity_private.settings SET captcha_required=true WHERE singleton;
 IF public.family_identity_register_v2(NULL,NULL,NULL,NULL,NULL,NULL,false,0) <> '{"ok":false}'::jsonb THEN RAISE EXCEPTION 'CAPTCHA direct gateway denied test failed'; END IF;
 UPDATE family_identity_private.settings SET captcha_required=prior WHERE singleton;
 IF family_identity_private.valid_new_pw(repeat('x',14)) OR NOT family_identity_private.valid_new_pw(repeat('x',15)) OR NOT family_identity_private.valid_pw(repeat('x',10)) THEN RAISE EXCEPTION 'New and existing password compatibility failed'; END IF;
 IF public.family_identity_logout('invalid-synthetic-token') <> '{"ok":true}'::jsonb THEN RAISE EXCEPTION 'Logout uniform response failed'; END IF;
END $$;
 then return '{"ok":false}'::jsonb;end if;
 if not family_identity_private.allow_attempt(p_id) then return '{"ok":false}'::jsonb;end if;
 k:=family_identity_private.key();i:=family_identity_private.fingerprint(p_id,'identity');ph:=family_identity_private.fingerprint(p_phone,'phone');
 insert into family_identity_private.records(identity_hash,phone_hash,encrypted_identity,encrypted_contact,persons,password_hash) values(i,ph,extensions.pgp_sym_encrypt(jsonb_build_object('id',p_id,'name',p_name)::text,k,'cipher-algo=aes256'),extensions.pgp_sym_encrypt(jsonb_build_object('phone',p_phone,'area',btrim(p_area))::text,k,'cipher-algo=aes256'),p_size,extensions.crypt(p_password,extensions.gen_salt('bf',12))) on conflict do nothing;
 get diagnostics result_count=row_count;
 if result_count<>1 then return '{"ok":false}'::jsonb;end if;
 return '{"ok":true}'::jsonb;
end $function$
;
CREATE OR REPLACE FUNCTION public.family_identity_reset_password(p_id text, p_token text, p_password text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare i bytea;
begin
 if not coalesce(p_id ~ '^[0-9]{9}; no real records or session tokens are accessed.
DO $$
DECLARE prior boolean;
BEGIN
 IF has_function_privilege('anon','public.family_identity_register_verified(text,text,text,text,integer,text,boolean,integer,text)','EXECUTE')
 OR has_function_privilege('authenticated','public.family_identity_register_verified(text,text,text,text,integer,text,boolean,integer,text)','EXECUTE')
 OR NOT has_function_privilege('service_role','public.family_identity_register_verified(text,text,text,text,integer,text,boolean,integer,text)','EXECUTE') THEN RAISE EXCEPTION 'Verified registration ACL failed'; END IF;
 SELECT captcha_required INTO STRICT prior FROM family_identity_private.settings WHERE singleton FOR UPDATE;
 UPDATE family_identity_private.settings SET captcha_required=true WHERE singleton;
 IF public.family_identity_register_v2(NULL,NULL,NULL,NULL,NULL,NULL,false,0) <> '{"ok":false}'::jsonb THEN RAISE EXCEPTION 'CAPTCHA direct gateway denied test failed'; END IF;
 UPDATE family_identity_private.settings SET captcha_required=prior WHERE singleton;
 IF public.family_identity_logout('invalid-synthetic-token') <> '{"ok":true}'::jsonb THEN RAISE EXCEPTION 'Logout uniform response failed'; END IF;
END $$;
 and p_token ~ '^[0-9a-f]{48}; no real records or session tokens are accessed.
DO $$
DECLARE prior boolean;
BEGIN
 IF has_function_privilege('anon','public.family_identity_register_verified(text,text,text,text,integer,text,boolean,integer,text)','EXECUTE')
 OR has_function_privilege('authenticated','public.family_identity_register_verified(text,text,text,text,integer,text,boolean,integer,text)','EXECUTE')
 OR NOT has_function_privilege('service_role','public.family_identity_register_verified(text,text,text,text,integer,text,boolean,integer,text)','EXECUTE') THEN RAISE EXCEPTION 'Verified registration ACL failed'; END IF;
 SELECT captcha_required INTO STRICT prior FROM family_identity_private.settings WHERE singleton FOR UPDATE;
 UPDATE family_identity_private.settings SET captcha_required=true WHERE singleton;
 IF public.family_identity_register_v2(NULL,NULL,NULL,NULL,NULL,NULL,false,0) <> '{"ok":false}'::jsonb THEN RAISE EXCEPTION 'CAPTCHA direct gateway denied test failed'; END IF;
 UPDATE family_identity_private.settings SET captcha_required=prior WHERE singleton;
 IF public.family_identity_logout('invalid-synthetic-token') <> '{"ok":true}'::jsonb THEN RAISE EXCEPTION 'Logout uniform response failed'; END IF;
END $$;
,false) or not family_identity_private.valid_new_pw(p_password) then return '{"ok":false}'::jsonb; end if;
 if not family_identity_private.allow_attempt(p_id) then return '{"ok":false}'::jsonb; end if;
 i:=family_identity_private.fingerprint(p_id,'identity');
 perform 1 from family_identity_private.records where identity_hash=i for update;
 if not found then return '{"ok":false}'::jsonb; end if;
 delete from family_identity_private.reset_tokens where identity_hash=i and token_hash=extensions.digest(p_token,'sha256') and expires_at>now();
 if not found then return '{"ok":false}'::jsonb; end if;
 update family_identity_private.records set password_hash=extensions.crypt(p_password,extensions.gen_salt('bf',12)),failures=0,blocked_until=null where identity_hash=i;
 delete from family_identity_private.sessions where identity_hash=i;
 return '{"ok":true}'::jsonb;
end $function$
;
-- Monotonic fixed window: delayed transactions cannot rewind a rate bucket.
CREATE OR REPLACE FUNCTION family_identity_private.allow_attempt(p_identity text) RETURNS boolean
LANGUAGE plpgsql SET search_path='' AS $
DECLARE b integer; n integer; stamp timestamptz:=date_trunc('minute',clock_timestamp());
BEGIN
 IF NOT coalesce(p_identity ~ '^[0-9]{9}; no real records or session tokens are accessed.
DO $$
DECLARE prior boolean;
BEGIN
 IF has_function_privilege('anon','public.family_identity_register_verified(text,text,text,text,integer,text,boolean,integer,text)','EXECUTE')
 OR has_function_privilege('authenticated','public.family_identity_register_verified(text,text,text,text,integer,text,boolean,integer,text)','EXECUTE')
 OR NOT has_function_privilege('service_role','public.family_identity_register_verified(text,text,text,text,integer,text,boolean,integer,text)','EXECUTE') THEN RAISE EXCEPTION 'Verified registration ACL failed'; END IF;
 SELECT captcha_required INTO STRICT prior FROM family_identity_private.settings WHERE singleton FOR UPDATE;
 UPDATE family_identity_private.settings SET captcha_required=true WHERE singleton;
 IF public.family_identity_register_v2(NULL,NULL,NULL,NULL,NULL,NULL,false,0) <> '{"ok":false}'::jsonb THEN RAISE EXCEPTION 'CAPTCHA direct gateway denied test failed'; END IF;
 UPDATE family_identity_private.settings SET captcha_required=prior WHERE singleton;
 IF public.family_identity_logout('invalid-synthetic-token') <> '{"ok":true}'::jsonb THEN RAISE EXCEPTION 'Logout uniform response failed'; END IF;
END $$;
,false) THEN RETURN false; END IF;
 b:=get_byte(family_identity_private.fingerprint(p_identity,'rate'),0)%32;
 INSERT INTO family_identity_private.attempt_buckets AS t(bucket,minute,attempts) VALUES(b,stamp,1)
 ON CONFLICT(bucket) DO UPDATE SET attempts=CASE WHEN t.minute>=excluded.minute THEN least(t.attempts+1,1000) ELSE 1 END,
 minute=greatest(t.minute,excluded.minute) RETURNING attempts INTO n;
 RETURN n<=8;
END $;

-- Atomic acceptance checks; no real records or session tokens are accessed.
DO $$
DECLARE prior boolean;
BEGIN
 IF has_function_privilege('anon','public.family_identity_register_verified(text,text,text,text,integer,text,boolean,integer,text)','EXECUTE')
 OR has_function_privilege('authenticated','public.family_identity_register_verified(text,text,text,text,integer,text,boolean,integer,text)','EXECUTE')
 OR NOT has_function_privilege('service_role','public.family_identity_register_verified(text,text,text,text,integer,text,boolean,integer,text)','EXECUTE') THEN RAISE EXCEPTION 'Verified registration ACL failed'; END IF;
 SELECT captcha_required INTO STRICT prior FROM family_identity_private.settings WHERE singleton FOR UPDATE;
 UPDATE family_identity_private.settings SET captcha_required=true WHERE singleton;
 IF public.family_identity_register_v2(NULL,NULL,NULL,NULL,NULL,NULL,false,0) <> '{"ok":false}'::jsonb THEN RAISE EXCEPTION 'CAPTCHA direct gateway denied test failed'; END IF;
 UPDATE family_identity_private.settings SET captcha_required=prior WHERE singleton;
 IF public.family_identity_logout('invalid-synthetic-token') <> '{"ok":true}'::jsonb THEN RAISE EXCEPTION 'Logout uniform response failed'; END IF;
END $$;
