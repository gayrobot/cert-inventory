# cert-inventory

A read-only certificate inventory. It reads the certificates a machine or server
already holds and marks the ones whose key or signing algorithm falls outside
the list a post-quantum cryptography inventory checks against.

```
collectors  ->  records  ->  rules.toml  ->  report (table, JSON)
```

Status: early. The device collector (osquery's `certificates` table) is being
built first. A server-chain collector may follow.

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
