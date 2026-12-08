-- Owner-only export. Do not publish the result or copy it into public CI.
-- Set the prior trusted checkpoint position below; 0 denotes the genesis digest.
-- Review omega_audit_verify.sql first in the same repeatable-read transaction.
WITH anchor_request AS (SELECT 0::bigint AS prior_position)
SELECT jsonb_build_object(
 'schema',1,'prior_position',r.prior_position,
 'prior_digest',CASE WHEN r.prior_position=0 THEN repeat('00',32) ELSE
   (SELECT encode(c.digest,'hex') FROM family_identity_private.omega_audit_chain c WHERE c.position=r.prior_position) END,
 'position',h.position,'digest',encode(h.digest,'hex'))
 AS private_checkpoint
FROM family_identity_private.omega_audit_head h CROSS JOIN anchor_request r
WHERE h.position>=r.prior_position;
