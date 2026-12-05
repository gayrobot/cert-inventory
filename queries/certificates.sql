-- Certificate inventory: the columns cert-inventory reads.
-- Run with: osqueryi --json "$(cat queries/certificates.sql)" > certs.json
-- Read-only. On macOS this lists the certificates in the keychains osquery
-- reads by default (which ones: see docs once P2 has run).
SELECT
  common_name,
  subject,
  issuer,
  ca,
  self_signed,
  not_valid_before,
  not_valid_after,
  signing_algorithm,
  key_algorithm,
  key_strength,
  key_usage,
  sha1,
  path
FROM certificates;
