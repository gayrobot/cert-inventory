# cert-inventory

A read-only certificate inventory. It reads the certificates a machine or server
already holds and marks the ones whose key or signing algorithm falls outside
the list a post-quantum cryptography inventory checks against.

```
inputs (certificate files, osquery output, servers)  ->  records  ->  rules.toml  ->  report
```

The tool doesn't collect anything from a Mac by itself. It reads certificates
you hand it, in one of three forms, and reports on all of them together:

| input | what it is | how you get it |
|---|---|---|
| `files` | PEM or DER certificate files | exported from the device by its own tools, an MDM, or anything else |
| `osquery` | saved JSON from osquery's `certificates` table | `osqueryi` on the device, or a Fleet report |
| `server` | the TLS chain a server sends | the tool connects to the hosts you name |

Certificate files are the default: every OS can export them with what it
ships, so you don't need osquery. osquery is one optional source among others.

Status: early. Tested on simulated certificates and on one macOS 27.2 VM.

## Run it

Two machines may be involved. **The device** is the Mac (or other machine)
whose certificates you want to inventory. You export its certificates there
and copy the file off. **Your workstation** is where you run this tool on that
file. They can be the same machine. Neither one is changed: exporting reads a
keychain, and the tool reads a file.

### 1. On the device: export its certificates

macOS, with nothing installed (read-only; prints every certificate in the
keychain as PEM):

```bash
security find-certificate -a -p /Library/Keychains/System.keychain > system.pem
security find-certificate -a -p /System/Library/Keychains/SystemRootCertificates.keychain > roots.pem
```

Linux: most distributions already keep their CA bundle as one PEM file, such as
`/etc/ssl/certs/ca-certificates.crt`. Copy it.

Anything else that hands you `.pem`, `.crt`, `.cer` or `.der` files works too:
an MDM's certificate export, a CA's issued-certificate archive, a code-signing
certificate.

These export commands haven't been run in the test VM yet, and they may not
read the same keychains osquery reads (see "What osquery sees on a Mac").

### 2. On your workstation: read the files

```bash
uv run python -m cert_inventory files system.pem roots.pem --host mac01
```

`uv run` uses the pinned Python 3.13 and installs `cryptography` (the only
dependency, used to parse certificates) into `.venv` in this folder. Add
`--json` for machine-readable output, `--rules PATH` for another rules file.
Without `--host`, each file's name is the host label.

Try it on the simulated osquery fixture in this repo:

```bash
uv run python -m cert_inventory osquery tests/fixtures/osquery/macos_sample.json
```

### 3. Add servers, public or internal, by naming them

```bash
uv run python -m cert_inventory files system.pem --server intranet.example.test --server vpn.example.test:8443
```

Or servers alone: `uv run python -m cert_inventory server intranet.example.test`.

### If you already run osquery or Fleet

Save the output of [`queries/certificates.sql`](queries/certificates.sql) as
JSON on the device and read it the same way:

```bash
osqueryi --json "$(grep -v '^--' queries/certificates.sql)" > certs.json
```

```bash
uv run python -m cert_inventory osquery certs.json
```

In Fleet, run the same SQL as a live query and export the results as JSON, or
add [`queries/fleet/certificates.yml`](queries/fleet/certificates.yml) to your
GitOps repo as a report. That file follows Fleet's v4.96.0 docs but hasn't
been applied to a live Fleet server yet.

The osquery input needs only Python 3.11 or later, with no packages, so
`python3 -m cert_inventory osquery certs.json` works without `uv` (macOS's
built-in `python3` is 3.9; use Homebrew's).

All three inputs combine into one report: `files`, `osquery` and `server` each
take the other two as repeatable `--files`, `--osquery` and `--server`
options.

### Verdicts

Each certificate gets one of four verdicts:

| verdict | meaning |
|---|---|
| flag | the key algorithm is one the advisory names as an example to check for (p. 1), or a Chrome rule matched (tagged) |
| unknown | the tool couldn't tell (unrecognised algorithm, unnamed curve, missing field). Listed for review, never counted as not flagged |
| note | outside the advisory's CNSA 1.0 table (p. 7) but not among its examples (p. 1): RSA below 3072 bits |
| not flagged | no rule in `rules.toml` matched |

Try it on the simulated fixture:

```bash
python3 -m cert_inventory osquery tests/fixtures/osquery/macos_sample.json
```

## Rules

`rules.toml` holds every rule as data, with its source and the advisory page it
comes from (NSA PP-26-4956, December 2026, Ver 1.0; the PDF's sha256 is in the
file).

| rule | severity | source |
|---|---|---|
| Elliptic curve other than P-384 or P-521 | flag | advisory p. 1, action 1 |
| EdDSA | flag | advisory p. 1, action 1 |
| DSA | flag | advisory p. 1, action 1 |
| RSA below 3072 bits | note, tagged with the reason | advisory p. 7, Table II (CNSA 1.0 minimum 3072); not among the p. 1 examples; p. 2, footnote 3: 2K "may be required for legacy support" |
| CA key on P-256 in a served HTTPS chain | flag, "Chrome 2027-03-15" | Chrome post |
| CA key on P-256 in a device store, and the same certificate is in the Chrome Root Store | flag, "Chrome 2027-03-15, for Chrome's HTTPS use of this root" | Chrome post; Chrome Root Store snapshot |
| CA key on P-256 in a device store, not in the Chrome Root Store | flag, "Chrome: post silent on roots not in its store" | Chrome post is silent on roots outside its store, private or public |

Why RSA below 3072 is a note and not a flag: it is below the CNSA 1.0 minimum
in the advisory's Table II (p. 7), but page 1's examples of what to check for
don't name RSA, and page 2 says 2K "may be required for legacy support in
certain instances". Each note carries those three reasons as tags.

Page 1 also names deprecated Diffie-Hellman groups and pairing-based
cryptography. Neither has a rule: a certificate key of either kind isn't
recognised, so it is reported as unknown and listed for review. Page 1 leaves
P-521 out of its examples, while Table II (p. 7) lists only P-384; the rules
follow page 1.

"Device store" means a certificate read from a device, through a certificate
file or osquery; both get the same rules. "In the Chrome Root Store" means the
certificate has the same SHA-1 fingerprint as one of the snapshot's 95 trust
anchors. A re-issued copy of a store root with the same key doesn't match, and
gets the "post silent on roots not in its store" tag; the verdict
is a flag either way. On the macOS 27.2 VM, Amazon Root CA 3 and GlobalSign ECC
Root CA - R4 match; Trustwave Global ECC P256 is in Apple's store but not
Chrome's.

## Server chains

The tool connects only to hosts named on the command line, reads the chain the
server sends, and closes. The connection **does not verify** the chain: the
tool inspects, it doesn't judge trust. It doesn't fetch missing intermediates
or follow anything. OpenSSL's security level is lowered for these handshakes
so that old keys and suites are still read and reported rather than refused.
If a named host can't be reached, the report says so and the exit code is 1.

- **The path is built, not assumed.** Servers send certificates out of order and
  include extras. The tool links them by name and signature from the leaf up,
  and lists anything left over as "served, not in path".
- **The root usually isn't sent.** The tool looks for it in a pinned, dated
  snapshot of the Chrome Root Store (`data/chrome_root_store.json`: the 95
  `trust_anchors` from one Chromium commit, recorded in the file). Found: the
  root's key is reported and the rules apply to it. Not found: the chain is
  labelled **private or unknown root**, with a placeholder row whose verdict is
  unknown. That is the finding IT usually cares about, and also what a
  TLS-inspection proxy looks like from inside a network.
- **A served intermediate can itself be a store root** (cross-signing). Then
  Chrome may end its path there rather than at the top the server sent; the
  tool notes it.
- **A server can hold both an ECDSA and an RSA certificate.** The tool probes
  three times: TLS 1.2 offering only ECDSA suites, TLS 1.2 offering only RSA
  suites, and the default. Each different chain is reported, including the same
  leaf served with different intermediates.
  TLS 1.3 gives the standard library no way to ask for a key type, so a
  TLS 1.3-only server is reported as "one chain seen" rather than guessed about.

To look at one server by hand instead:

```bash
openssl s_client -connect example.test:443 -servername example.test -showcerts </dev/null
```

Certificate names and issuers are untrusted input: escape sequences and control
characters are stripped before anything is printed.

## Why

In December 2026 the NSA published Cybersecurity Advisory PP-26-4956,
"Immediate Actions to Push Toward Post-Quantum". Its first action (p. 1) is an
inventory of where cryptography is used, internet-facing and internal systems
alike, "particularly checking for algorithms not approved in CNSA 2.0 or CNSA
1.0". Certificates are one part of that inventory, and the part an IT team
usually owns: device and Wi-Fi identities, internal CAs, code signing.

On 2026-12-03 the Chrome Security Team said Chrome intends to stop trusting CA
keys using ECDSA P-256 as of 2027-03-15
([post](https://blog.google/security/keeping-https-connections-safe-in-chrome/)).
That date is one rule inside this tool, not its purpose.

## What this tool never claims

- **Flagged does not mean broken or vulnerable.** It means the certificate's
  key uses an algorithm the advisory names as one to check for, or a Chrome
  rule matched.
- **Not flagged does not mean safe.** It means no rule in `rules.toml` matched.
- **Device, Wi-Fi and code-signing certificates do not stop working on
  2027-03-15.** Chrome's change is about HTTPS server chains that Chrome
  validates. Those other certificates are in this inventory because of the
  advisory, not because of Chrome's date.
- **Nothing here says companies are bound by the advisory.** The PDF speaks
  to "organizations" (p. 1), says CNSA 2.0 is the guidance specific to national
  security systems (footnote 1, p. 1), and names National Security Systems,
  Department of War and Defense Industrial Base systems in its Purpose section
  (p. 7). It is used here as a well-sourced checklist.
- **Nothing here says why the advisory was issued.**

## Real, simulated, assumed

- **Real:** osquery 5.24.1 output from a macOS 27.2 virtual machine, with three
  test certificates installed in its System keychain
  (`tests/fixtures/vm/`, `docs/p2-osquery-findings.md`).
  TLS handshakes to hostnames the user names, when you run the server
  collector. The Chrome Root Store snapshot, taken from Chromium's source.
- **Real:** the two `security find-certificate` exports above, run in the same
  VM. The files collector reads the same 156 certificates from them as osquery
  does from those two keychains, with the same verdicts
  (`tests/fixtures/vm/files/`, `tests/test_vm_file_exports.py`).
- **Not yet run for real:** the Linux bundle export.
- **Simulated:** test certificates generated locally with `example.test` names,
  the hand-written fixture output in `tests/fixtures/`, and the chains the tests
  serve on loopback.
- **Read from the source:** the advisory PDF (Ver 1.0, all seven pages);
  each advisory rule in `rules.toml` cites its page.
- **Assumed:** whether Chrome's cutoff covers privately installed roots. The post says sites must act
  to stay "trusted by default" and says nothing more, so rules about private
  roots are tagged "unknown".

## What osquery sees on a Mac

From the P2 run (osquery 5.24.1, macOS 27.2):

- It reads the System keychain, Apple's `SystemRootCertificates`, the legacy
  `X509Anchors` file (mostly expired roots with md2, md5 and SHA-1 signatures,
  so expect many notes from it) and `apsd.keychain`. Trust settings don't
  matter: an untrusted certificate is still listed.
- It does **not** read the data-protection keychains. Any certificate macOS
  keeps only there is invisible to this tool.
- **Not yet known:** whether it reads users' login keychains (the VM's was
  empty), and where MDM-installed identity certificates land.
- A few certificates appear under two paths. Each appearance is a row.

On a stock macOS 27.2 VM, the tool flags four certificates: the P-256 test
root and three public P-256 roots in Apple's store (Amazon Root CA 3,
GlobalSign ECC Root CA R4, Trustwave Global ECC P256).

## Scope

Certificates only. The advisory also lists SSH keys, IPsec and firmware; this
tool does not look at them. It reads; it never installs, removes or changes a
certificate, and never contacts a host the user didn't name.

## Licence

MIT. See [LICENSE](LICENSE).
