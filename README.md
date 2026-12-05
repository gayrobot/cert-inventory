# cert-inventory

A read-only certificate inventory. It reads the certificates a machine or server
already holds and marks the ones whose key or signing algorithm falls outside
the list a post-quantum cryptography inventory checks against.

```
collectors  ->  records  ->  rules.toml  ->  report (table, JSON)
```

Status: early. The device collector (osquery's `certificates` table) works on
saved output. A server-chain collector may follow.

## Run it

Needs Python 3.11 or later and nothing else (macOS's built-in `python3` is 3.9;
use Homebrew's or `uv run`). Nothing is installed and nothing on the machine is
changed: the tool reads a file.

1. On the Mac to inventory, with osquery installed, save the query's output:

   ```bash
   osqueryi --json "$(cat queries/certificates.sql)" > certs.json
   ```

   Or run `queries/certificates.sql` as a live query in Fleet and export the
   results as JSON.

2. Read it:

   ```bash
   python3 -m cert_inventory osquery certs.json
   ```

   Add `--json` for machine-readable output, `--host NAME` to label the host,
   `--rules PATH` to use another rules file.

Each certificate gets one of four verdicts:

| verdict | meaning |
|---|---|
| flag | the key algorithm is outside the list the advisory says to inventory against |
| unknown | the tool couldn't tell (unrecognised algorithm, unnamed curve, missing field). Listed for review, never counted as not flagged |
| note | worth knowing, not among the advisory's examples as reported (RSA below 3072 bits) |
| not flagged | no rule in `rules.toml` matched |

Try it on the simulated fixture:

```bash
python3 -m cert_inventory osquery tests/fixtures/osquery/macos_sample.json
```

## Rules

`rules.toml` holds every rule as data, with its source. Until the advisory PDF
has been read, every advisory rule says `page = "unverified"`.

| rule | severity | source |
|---|---|---|
| Elliptic curve other than P-384 or P-521 | flag | advisory, inventory action |
| EdDSA | flag | advisory, inventory action |
| DSA | flag | advisory, inventory action |
| RSA below 3072 bits | note | CNSA 1.0; not among the advisory's examples as reported |
| CA key on P-256 in a served HTTPS chain | flag, "Chrome 2027-03-15" | Chrome post |
| CA key on P-256 in a device keychain | flag, "Chrome: unknown for private roots" | Chrome post is silent on private roots |

Certificate names and issuers are untrusted input: escape sequences and control
characters are stripped before anything is printed.

## Why

On 2026-12-02 the NSA published advisory PP-26-4956, "Immediate Actions to Push
Toward Post-Quantum". Its first action is an inventory of where cryptography is
used, internal systems included, flagging algorithms not approved in CNSA 2.0 or
CNSA 1.0. Certificates are one part of that inventory, and the part an IT team
usually owns: device and Wi-Fi identities, internal CAs, code signing.

On 2026-12-03 the Chrome Security Team said Chrome intends to stop trusting CA
keys using ECDSA P-256 as of 2027-03-15
([post](https://blog.google/security/keeping-https-connections-safe-in-chrome/)).
That date is one rule inside this tool, not its purpose.

## What this tool never claims

- **Flagged does not mean broken or vulnerable.** It means the certificate's
  algorithm is outside the list the advisory says to inventory against.
- **Not flagged does not mean safe.** It means no rule in `rules.toml` matched.
- **Device, Wi-Fi and code-signing certificates do not stop working on
  2027-03-15.** Chrome's change is about HTTPS server chains that Chrome
  validates. Those other certificates are in this inventory because of the
  advisory, not because of Chrome's date.
- **Companies are not bound by the advisory.** It is addressed to owners,
  operators and vendors of National Security Systems. It is used here as a
  well-sourced checklist.
- **Nothing here says why the advisory was issued.**

## Real, simulated, assumed

- **Real:** osquery output from a macOS virtual machine (not yet: phase P2).
  TLS handshakes to hostnames the user names (not yet: phase P3).
- **Simulated:** test certificates generated locally with `example.test` names,
  and the hand-written fixture output in `tests/fixtures/`.
- **Assumed:** the advisory's flag list as press write-ups report it, until the
  PDF has been read and `rules.toml` corrected against it. Also assumed: whether
  Chrome's cutoff covers privately installed roots. The post says sites must act
  to stay "trusted by default" and says nothing more, so rules about private
  roots are tagged "unknown".

## Scope

Certificates only. The advisory also lists SSH keys, IPsec and firmware; this
tool does not look at them. It reads; it never installs, removes or changes a
certificate, and never contacts a host the user didn't name.

## Licence

MIT. See [LICENSE](LICENSE).
