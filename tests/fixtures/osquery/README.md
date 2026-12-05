# osquery fixtures

**Simulated.** Written by hand to look like `osqueryi --json` output of
`queries/certificates.sql`. Every name is an `example.test` name and every
fingerprint is made up.

The exact strings (`key_algorithm`, `key_strength`, `key_usage`, ...) are
assumptions until phase P2 captures real output from a macOS VM and replaces
these files.

- `macos_sample.json`: one row per case P1 must handle: P-256 CA, P-384 CA,
  RSA-2048 device identity, an EC key with only a bare size, an unrecognised
  algorithm, Ed25519, RSA-4096 root.
- `hostile_names.json`: a certificate whose name and issuer carry terminal
  escapes, bidi overrides, zero-width and control characters.
