-- Applied to production; clean never means a mere file signature match.
ALTER TABLE public.family_member_requests
ADD CONSTRAINT family_request_clean_scan_evidence_check
CHECK (
  attachment_scan_status IS DISTINCT FROM 'clean'
  OR (
    attachment_requested IS TRUE
    AND attachment_scan_note IS NOT DISTINCT FROM 'clamav_clean'
    AND attachment_scanned_at IS NOT NULL
    AND attachment_sha256 IS NOT NULL
    AND attachment_sha256 ~ '^[0-9a-f]{64}$'
  )
) NOT VALID;
ALTER TABLE public.family_member_requests VALIDATE CONSTRAINT family_request_clean_scan_evidence_check;
