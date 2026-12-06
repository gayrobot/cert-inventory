-- Certificate inventory: the columns cert-inventory reads.
-- Run with: osqueryi --json "$(grep -v '^--' queries/certificates.sql)" > certs.json
-- Read-only. On macOS (osquery 5.24.1, macOS 27.2) this reads the System
-- keychain, SystemRootCertificates, the legacy X509Anchors file and
-- apsd.keychain. It does not read data-protection keychains. See
-- docs/p2-osquery-findings.md.
-- The same SQL is inline in queries/fleet/certificates.yml.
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
