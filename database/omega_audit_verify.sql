-- Read-only integrity result, no rows, identity values, or raw hashes returned.
WITH ordered AS (
 SELECT c.*,lag(c.digest,1,decode(repeat('00',32),'hex')) OVER(ORDER BY c.position) AS expected_prev,
 row_number() OVER(ORDER BY c.position) AS expected_position
 FROM family_identity_private.omega_audit_chain c
), checks AS (
 SELECT count(*) AS entries,count(*) FILTER (WHERE e.event_id IS NULL OR c.position<>c.expected_position OR c.previous_digest<>c.expected_prev OR c.digest IS DISTINCT FROM family_identity_private.omega_event_digest(c.previous_digest,e.event_id,e.actor,e.action,e.happened_at)) AS discrepancies
 FROM ordered c LEFT JOIN family_identity_private.admin_events e ON e.event_id=c.event_id
)
SELECT checks.entries, checks.discrepancies,
 (SELECT count(*) FROM family_identity_private.admin_events e WHERE e.event_id>h.start_event_id AND NOT EXISTS(SELECT 1 FROM family_identity_private.omega_audit_chain c WHERE c.event_id=e.event_id)) AS missing_new_events,
 h.position=checks.entries AND h.digest=coalesce((SELECT digest FROM ordered ORDER BY position DESC LIMIT 1),decode(repeat('00',32),'hex')) AS head_matches
FROM checks CROSS JOIN family_identity_private.omega_audit_head h;
