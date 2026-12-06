# cryptography 50.0.2 (with cffi 2.1.1, pycparser 3.12)

Reviewed 2026-12-05 for phase P3, the server-chain collector.

## Why

The server collector receives DER certificates from a TLS handshake and has to
read their keys, names, extensions and signatures. The handoff's rule is that
certificates are never parsed by hand, and the standard library can't parse a
DER certificate. `cryptography` is the package the handoff names for this.

## What it is used for

- `x509.load_der_x509_certificate` / `load_pem_x509_certificates`: parse.
- Public key type and size or curve; Basic Constraints, Key Usage, Extended
  Key Usage, Subject and Authority Key Identifiers.
- `Certificate.verify_directly_issued_by`: link a served chain by signature,
  not by the order the server sent it, and match a chain's top to a Chrome Root
  Store anchor.

Not used: any private-key operation, TLS, hazmat ciphers. The test suite also
uses it to generate throwaway `example.test` PKI on loopback.

## Where it is imported

Only `cert_inventory/x509util.py`, `cert_inventory/rootstore.py`,
`cert_inventory/collectors/server.py`, `cert_inventory/collectors/files.py`
and `scripts/update_root_store.py`. The files collector parses PEM and DER
certificate files with the same `x509util` code. The CLI imports each of those
collectors lazily, only when a host or certificate file is named. Tests check
that importing the CLI, and an osquery run, do not import `cryptography`, so
the osquery collector still runs with nothing installed.

## Footprint

| package | version | released | licence | why it's here |
|---|---|---|---|---|
| cryptography | 50.0.2 | 2026-09-30 | Apache-2.0 OR BSD-3-Clause | direct |
| cffi | 2.1.1 | 2026-08-03 | MIT-0 | required by cryptography on CPython |
| pycparser | 3.12 | 2026-10-22 | BSD-3-Clause | required by cffi |

All three resolve under the repo's release cooldown (`exclude-newer =
2026-11-23`). The newest cryptography release at review time was 51.0.1,
excluded by the cooldown. Installs are wheels only (`no-build = true`), so no
package runs build code; the lock covers macOS and Linux.

## Maintainer and supply chain

`cryptography` is maintained by the Python Cryptographic Authority (pyca),
publishes from GitHub Actions with PyPI trusted publishing, and bundles its own
OpenSSL in its wheels. cffi and pycparser are long-standing, small, and pulled
in by many packages.

## Known behaviour to watch

Three anchors in the Chrome Root Store snapshot (Starfield Root CA G2, Go Daddy
Root CA G2, SECOM Security Communication RootCA2) have a serial number of zero.
cryptography 50 parses them with a `CryptographyDeprecationWarning` and says a
future release will refuse them. `rootstore.load_snapshot` silences that one
warning. If an upgrade starts refusing them, loading the snapshot raises and
the server collector stops with an error (fail closed). That upgrade then
needs a decision, not a silent skip.

## Pin and update

Exact pin in `pyproject.toml`, hash-locked in `uv.lock`, installed in CI with
`uv sync --locked`. An upgrade is a reviewed change to this file and the lock.
