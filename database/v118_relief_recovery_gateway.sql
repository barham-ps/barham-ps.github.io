-- Phase one: deploy the token check without breaking older deployed clients.
-- The existing password reset function remains unchanged until the new clients
-- have been deployed on both hosts; phase two revokes direct public execution.
CREATE TABLE IF NOT EXISTS family_identity_private.recovery_attempt_buckets (
  bucket integer PRIMARY KEY CHECK (bucket BETWEEN 0 AND 31),
  minute timestamptz NOT NULL,
  attempts integer NOT NULL CHECK (attempts BETWEEN 1 AND 1000)
);
ALTER TABLE family_identity_private.recovery_attempt_buckets ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON family_identity_private.recovery_attempt_buckets FROM PUBLIC,anon,authenticated,service_role;

CREATE OR REPLACE FUNCTION public.family_identity_recovery_preflight(p_id text,p_token text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path='' AS $$
DECLARE b integer; n integer; stamp timestamptz:=date_trunc('minute',clock_timestamp());
BEGIN
 IF NOT coalesce(p_id ~ '^[0-9]{9}$' AND p_id <> '000000000' AND p_token ~ '^[0-9a-f]{48}$',false)
 THEN RETURN false; END IF;
 -- Isolated, capped, keyed buckets: no identifier or raw recovery token stored.
 b:=get_byte(family_identity_private.fingerprint(p_id,'recovery-rate'),0)%32;
 INSERT INTO family_identity_private.recovery_attempt_buckets AS t(bucket,minute,attempts)
 VALUES(b,stamp,1)
 ON CONFLICT(bucket) DO UPDATE SET
 attempts=CASE WHEN t.minute>=excluded.minute THEN least(t.attempts+1,1000) ELSE 1 END,
 minute=greatest(t.minute,excluded.minute) RETURNING attempts INTO n;
 IF n>8 THEN RETURN false; END IF;
 -- Read-only token check. No password or email; actual reset atomically consumes
 -- and revalidates the token, revokes sessions, and checks expiry again.
 RETURN EXISTS (SELECT 1 FROM family_identity_private.reset_tokens
 WHERE identity_hash=family_identity_private.fingerprint(p_id,'identity')
 AND token_hash=extensions.digest(p_token,'sha256') AND expires_at>clock_timestamp());
END $$;
REVOKE ALL ON FUNCTION public.family_identity_recovery_preflight(text,text) FROM PUBLIC,anon,authenticated,service_role;
GRANT EXECUTE ON FUNCTION public.family_identity_recovery_preflight(text,text) TO service_role;
DO $$
BEGIN
 IF public.family_identity_recovery_preflight(NULL,NULL) IS DISTINCT FROM false
 OR has_function_privilege('anon','public.family_identity_recovery_preflight(text,text)','EXECUTE')
 OR has_function_privilege('authenticated','public.family_identity_recovery_preflight(text,text)','EXECUTE')
 OR NOT has_function_privilege('service_role','public.family_identity_recovery_preflight(text,text)','EXECUTE')
 OR NOT has_function_privilege('service_role','public.family_identity_reset_password(text,text,text)','EXECUTE')
 THEN RAISE EXCEPTION 'Recovery gateway permission check failed'; END IF;
END $$;
