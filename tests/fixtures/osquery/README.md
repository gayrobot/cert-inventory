# osquery fixtures

`macos_sample.json` mixes real and simulated rows, all in the exact shape
`osqueryi --json` prints on macOS (18 string columns, keys sorted):

- **Real** (copied verbatim from `tests/fixtures/vm/certificates_test_only.json`,
  captured in phase P2 on a macOS 27.2 VM with osquery 5.24.1): `Test P-256 Root
  CA`, `Test P-384 Root CA`, `device01.example.test`. These are test
  certificates with `example.test` names, made by `scripts/make_test_certs.sh`
  and installed only in the VM.
- **Real**: `Apple Platform TLS RSA Root CA - G1`, a public Apple root, copied
  from `tests/fixtures/vm/certificates_all.json`.
- **Simulated**, for cases the real store doesn't contain: an EC key with only a
  bare size (`Test Odd Curve CA`), an unrecognised algorithm OID (`Test Unknown
  Algorithm`), and Ed25519 (`Test Ed25519 Signer`). No EdDSA or DSA key exists
  in the macOS 27.2 store, so the strings osquery prints for them are not
  observed; `ED25519` is a guess, and anything else would be reported unknown.

`hostile_names.json` is simulated: a certificate whose name and issuer carry
terminal escapes, bidi overrides, zero-width and control characters.

`tests/fixtures/vm/` holds the raw P2 captures. See
`docs/p2-osquery-findings.md`.
