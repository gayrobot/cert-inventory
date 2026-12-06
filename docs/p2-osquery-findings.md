# P2: what osquery's `certificates` table really returns on macOS

Captured 2026-12-05 in a tart VM. These strings replace the guesses in the P1
hand-made fixtures. The raw captures are in `tests/fixtures/vm/`.

## Setup

| Item | Value |
|---|---|
| VM | `cert-inv-p2`, cloned from `savory-golden`, with `tart set --random-serial --random-mac`. It ran on tart's default NAT network (not `--net-host`, so it couldn't take the endpoint lab's Fleet bridge). It is stopped and kept. |
| macOS | 27.2, build 26B123 (`sw_vers`) |
| osquery | 5.24.1 (`osqueryd --version`; `osquery_info.version` = "5.24.1", `build_platform` = "darwin") |
| osquery provenance | The golden image already had it. The staged pkg's sha256 matches `golden.toml` (`950cc119…bd4f`). On the host, `pkgutil --check-signature` reports "Developer ID Installer: OSQUERY A Series of LF Projects, LLC (3522FA9PXF)", notarized. In the guest, `codesign -dv` on the installed app reports `Identifier=io.osquery.agent`, `TeamIdentifier=3522FA9PXF`. osquery was not reinstalled. |
| osquery daemon | The golden image's LaunchDaemon starts `osqueryd` at boot, pointed at the endpoint lab's Fleet with no enrol secret. It was booted out with `launchctl bootout system/io.osquery.agent`, and the one orphaned `osqueryd` (ppid 1) was killed before any capture. Nothing was enrolled. |
| Commands | `sudo osqueryi --flagfile=/dev/null --json "<query>"`, run through `tart exec` (admin can sudo without a password). `--flagfile=/dev/null` keeps osqueryi off `/var/osquery/osquery.flags`, which holds Fleet's TLS settings. stderr was empty for every run. |
| Host | osquery never ran on the host. The host only ran `openssl` (scripts/make_test_certs.sh), `pkgutil --check-signature`, `shasum`, tart and gitleaks. |

### Test certificates

`scripts/make_test_certs.sh <key-dir> <cert-dir>` (OpenSSL 4.1.0 on the host;
both directories were in the session scratchpad, outside the repo; the script
refuses a directory inside the repo). Only the three public PEMs went into the
VM, by `tart exec -i` into `/tmp`, removed after install. No private key went
into the VM or the repo.

| File | Subject | Key | Signed by | Extensions |
|---|---|---|---|---|
| test-p256-root.pem | CN=Test P-256 Root CA, O=example.test | EC P-256 | itself, ecdsa-with-SHA256 | CA:TRUE (critical), keyCertSign, cRLSign |
| test-p384-root.pem | CN=Test P-384 Root CA, O=example.test | EC P-384 | itself, ecdsa-with-SHA384 | CA:TRUE (critical), keyCertSign, cRLSign |
| device01.pem | CN=device01.example.test, O=example.test | RSA 2048 | Test P-384 Root CA, ecdsa-with-SHA384 | CA:FALSE, digitalSignature, keyEncipherment, EKU clientAuth, SAN DNS:device01.example.test |

Installing them in `/Library/Keychains/System.keychain`:

- `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain` (tried once, P-384 root only) **hung**: it waits for an authorization dialog that a `tart exec` session can't show. It was killed after about two minutes. It had already added the certificate to the keychain, but no trust setting (`security dump-trust-settings -d`: "No Trust Settings were found").
- `sudo security add-certificates -k /Library/Keychains/System.keychain <pem>` worked at once (exit 0) for the other two.
- So all three certs are in the System keychain **without trust settings**, and osquery listed them anyway: the table doesn't depend on trust.
- device01 went in as a certificate only, not an identity (no private key in the keychain). Whether osquery reports an identity's certificate any differently isn't tested here.

## Output shape

- 278 rows for `SELECT * FROM certificates`, 18 columns each (5,004 values).
- **Every value is a JSON string**, including the ones the schema declares INTEGER (`ca`, `self_signed`) and `key_strength`. Example: `"ca":"1"`.
- `SELECT *` returns these 18 columns: `authority_key_id, ca, common_name, issuer, issuer2, key_algorithm, key_strength, key_usage, not_valid_after, not_valid_before, path, self_signed, serial, sha1, signing_algorithm, subject, subject2, subject_key_id`. The schema (`tests/fixtures/vm/certificates_schema.txt`) also has HIDDEN columns `sid, store_location, store, username, store_id`, which `SELECT *` leaves out. They are Windows store fields.
- osqueryi prints one row per line inside a JSON array. Keys are sorted alphabetically.
- `subject` / `issuer` are slash form (`/CN=Test P-384 Root CA/O=example.test`). `subject2` / `issuer2` are OpenSSL one-line form (`CN = Test P-384 Root CA, O = example.test`). Note the order: the slash form follows the certificate's RDN order, so Apple roots read `/C=US/O=Apple Inc./…/CN=Apple Root CA`.
- `common_name` is `""` on 30 rows (old roots with no CN; mostly in X509Anchors).
- `sha1` is lowercase hex. `serial` is uppercase hex. `subject_key_id` / `authority_key_id` are `""` when the extension is absent.
- 272 distinct `sha1` across 278 rows: 6 certificates appear under both X509Anchors and SystemRootCertificates. A record key should include `path`, or the parser should de-duplicate on purpose.
- Run as root and as `admin`, the output was byte-identical.

## Keychains read (`path` column)

| path | rows | what it is |
|---|---|---|
| `/System/Library/Keychains/SystemRootCertificates.keychain` | 151 | Apple's root store (1 expired) |
| `/System/Library/Keychains/X509Anchors` | 120 | legacy anchors file, still shipped in 27.2; 86 of 120 expired, signed with md2 (4), md5 (23), sha1 (93) |
| `/Library/Keychains/System.keychain` | 5 | the System keychain: 3 test certs + `com.apple.systemdefault` + `com.apple.kerberos.kdc` (per-machine, made at first boot) |
| `/Library/Keychains/apsd.keychain` | 2 | Apple Push Service device certs (CN is a UUID, issuer "Apple iPhone Device CA", RSA-1024, sha1WithRSAEncryption) |

- **Yes, osquery reads the System keychain by default.** No flag or `WHERE path` is needed.
- **No login keychain rows.** But `admin`'s `~/Library/Keychains/login.keychain-db` held no certificates (`security find-certificate -a` found 0), so this run doesn't show whether osquery reads login keychains. **Still open.** Testing it would need a cert in a user keychain, which this task didn't allow.
- **Not read:** the data-protection keychains (`/Library/Keychains/system-keychain-2.db`, the per-user `~/Library/Keychains/<UUID>/` directories). osquery reads the legacy file-based keychains only. Any certificate macOS stores only there is invisible to the tool. **Unverified which certificates land there**, including MDM-installed identities.
- **MDM-installed identities: not tested.** The VM isn't MDM-enrolled. If an MDM payload puts a certificate in the System keychain, the evidence above says osquery will list it. If it goes to the data-protection keychain, it probably won't. This needs an enrolled VM (the endpoint lab's E8 has MDM).
- The apsd and systemdefault/kdc certs are per-VM and public (no private key in the export). They are in the fixture as captured. They are not secrets, but their serials and UUIDs identify this one VM.

## Exact strings

### The three test certificates

| common_name | key_algorithm | key_strength | signing_algorithm | key_usage | ca | self_signed | not_valid_after |
|---|---|---|---|---|---|---|---|
| Test P-256 Root CA | `id-ecPublicKey` | `prime256v1` | `ecdsa-with-SHA256` | `CRL Sign, Key Cert Sign` | `1` | `1` | `2111872003` |
| Test P-384 Root CA | `id-ecPublicKey` | `secp384r1` | `ecdsa-with-SHA384` | `CRL Sign, Key Cert Sign` | `1` | `1` | `2111872003` |
| device01.example.test | `rsaEncryption` | `2048` | `ecdsa-with-SHA384` | `Key Encipherment, Digital Signature` | `0` | `0` | `1867792003` |

`not_valid_after` 2111872003 = 2036-12-02 23:06:43 UTC and 1867792003 =
2029-03-09 23:06:43 UTC, matching `openssl x509 -enddate` to the second.

### Apple and other roots

| common_name | path | key_algorithm | key_strength | signing_algorithm | key_usage | ca | self_signed | not_valid_after |
|---|---|---|---|---|---|---|---|---|
| Apple Platform TLS RSA Root CA - G1 | SystemRootCertificates | `rsaEncryption` | `4096` | `sha384WithRSAEncryption` | `CRL Sign, Key Cert Sign` | `1` | `1` | `2522534400` (2049-12-08) |
| Apple Root CA | SystemRootCertificates | `rsaEncryption` | `2048` | `sha1WithRSAEncryption` | `CRL Sign, Key Cert Sign` | `1` | `1` | `2054670036` (2035-02-09) |
| Apple Platform Code Signing ECC Root CA - G1 | SystemRootCertificates | `id-ecPublicKey` | `secp384r1` | `ecdsa-with-SHA384` | `CRL Sign, Key Cert Sign` | `1` | `1` | `2522534400` (2049-12-08) |
| Apple Platform Bootstrap ECC Root CA - G1 | SystemRootCertificates | `id-ecPublicKey` | `secp521r1` | `ecdsa-with-SHA512` | `CRL Sign, Key Cert Sign` | `1` | `1` | `2680387200` (2054-12-09) |
| Amazon Root CA 3 | SystemRootCertificates | `id-ecPublicKey` | `prime256v1` | `ecdsa-with-SHA256` | `CRL Sign, Key Cert Sign, Digital Signature` | `1` | `1` | `2221603200` (2040-05-26) |
| GlobalSign (ECC Root CA - R4) | SystemRootCertificates | `id-ecPublicKey` | `prime256v1` | `ecdsa-with-SHA256` | `CRL Sign, Key Cert Sign, Digital Signature` | `1` | `1` | `2147483647` (2038-01-19 03:14:07) |
| Developer ID Certification Authority | SystemRootCertificates | `rsaEncryption` | `2048` | `sha256WithRSAEncryption` | `CRL Sign, Key Cert Sign, Digital Signature` | `1` | `0` | `1801519935` (2027-02-01) |
| com.apple.systemdefault | System.keychain | `rsaEncryption` | `2048` | `sha256WithRSAEncryption` | `Data Encipherment, Key Encipherment, Digital Signature` | `0` | `0` | `2424140236` |

There is **no Apple-issued EC P-256 root**. The P-256 roots in the store are
Trustwave Global ECC P256, Amazon Root CA 3 and GlobalSign ECC Root CA - R4,
plus the test root. GlobalSign R4's `2147483647` looks like a clamped 32-bit
value, but the certificate really expires `Jan 19 03:14:07 2038 GMT` (checked
with `openssl x509 -enddate` on the PEM exported from the VM).

### Every value seen in the full capture

- `key_algorithm`: `rsaEncryption` (230), `id-ecPublicKey` (48). No EdDSA, DSA or other algorithm is in the macOS 27.2 store, so the strings osquery would print for those are **not observed**. The parser must report any other value as unknown.
- `key_strength`: RSA gives bits: `2048` (111), `4096` (72), `1024` (46), `1000` (1, an expired md2 root in X509Anchors with no CN). **EC gives the curve's OpenSSL short name, not bits:** `secp384r1` (43), `prime256v1` (4), `secp521r1` (1).
- `signing_algorithm`: `sha1WithRSAEncryption` (118), `sha256WithRSAEncryption` (55), `ecdsa-with-SHA384` (41), `sha384WithRSAEncryption` (27), `md5WithRSAEncryption` (23), `ecdsa-with-SHA256` (7), `md2WithRSAEncryption` (4), `sha512WithRSAEncryption` (2), `ecdsa-with-SHA512` (1).
- `key_usage`: a comma-and-space list in osquery's fixed order, which is the reverse of the bit order (`Encipher Only, CRL Sign, Key Cert Sign, Key Agreement, Data Encipherment, Key Encipherment, Non Repudiation, Digital Signature, Decipher Only` is the full set). `""` when the extension is absent (42 rows). The parser should split on `", "` rather than match whole strings.
- `ca` / `self_signed` pairs: `1`/`1` (272), `0`/`0` (5), `1`/`0` (1, Developer ID CA, signed by Apple Root CA).
- `not_valid_before` / `not_valid_after`: **Unix epoch seconds, as decimal strings.** Not ASN.1 time or date text. The smallest `not_valid_after` is `1218121260` (2008).

## What the plan assumed that osquery doesn't do

1. **Dates are epoch seconds**, not date text. The P1 fixtures' date strings need replacing.
2. **EC `key_strength` is a curve name** (`prime256v1`, `secp384r1`, `secp521r1`), not `256` / `384`. Rules keyed on EC bit size won't match. Match the curve name, and treat any other curve string as unknown.
3. **Every column is a string**, `ca` and `self_signed` included (`"0"` / `"1"`).
4. **`self_signed` isn't reliable.** `com.apple.systemdefault` and `com.apple.kerberos.kdc` have subject equal to issuer, but osquery reports `self_signed` `"0"`. Both lack subject and authority key IDs, which is a likely cause (unverified). For the P-256 CA-key tag, use `ca` plus the key fields. Don't gate on `self_signed`.
5. **X509Anchors is still read** and is the largest source of old algorithms (md2, md5, sha1, RSA-1024, the RSA-1000 oddity). Most of it is expired. Expect many notes and flags from it on every Mac. A report may want to group by `path`.
6. **Duplicates across paths.** 6 certificates appear twice.
7. **The table ignores trust settings.** Certificates added without trust are listed.
8. **No signal for the login keychain or MDM identities** (see "Keychains read").
9. `security add-trusted-cert` can't run through `tart exec`: it hangs waiting for a dialog. `security add-certificates` works for test setup.

## Fleet GitOps

`queries/fleet/certificates.yml` holds one report in the GitOps lib-file form:
a YAML list of report objects, referenced from `default.yml` or
`fleets/<name>.yml` with `reports: - path: ../lib/certificates.yml`.

- Source: https://fleetdm.com/docs/configuration/yaml-files and its repo copy https://github.com/fleetdm/fleet/blob/main/docs/Configuration/yaml-files.md, read 2026-12-05. The page states no Fleet version.
- Target version: Fleet **v4.96.0**, which the endpoint lab pins (`endpoint-drift-agent/lab/compose.yaml`) and whose `fleetctl` is on the host.
- **Confirmed in the docs:**
  - The current key is `reports:` (Fleet now calls saved queries "reports"), and team files live under `fleets/`.
  - Example report keys: `name`, `description`, `query`, `platform` (comma-separated string), `interval` (seconds), `observer_can_run`, `automations_enabled`, `labels_include_any`.
  - Paths are relative to the file that references them.
- Policy shape from the same page, for later (the tool has no policy yet; the rules decide flags):

  ```yaml
  policies:
    - name: ...
      description: ...
      resolution: ...
      query: SELECT 1 FROM ... ;
      platform: darwin
      critical: false
  ```

  Fleet counts a host as meeting a policy when its query returns a row, so a cert-inventory policy would have to return a row when nothing is flagged. That is a design question for a later phase.
- **Not verified:**
  - Whether `queries:` is still accepted as an alias.
  - Which report keys are required, and their defaults (the docs defer to the "Create report" REST API page, which wasn't read).
  - Whether `logging` / `min_osquery_version` are accepted.
  - That this file applies cleanly. It wasn't run through `fleetctl gitops --dry-run`, which needs a Fleet server.
- **SQL in a separate file:** the docs show no way to point `query:` at a `.sql` file. The SQL is inline in the YAML and must stay identical to `queries/certificates.sql`. `tests/test_p2_vm_capture.py` checks the two match.
- The endpoint lab applies its queries in the older `fleetctl apply` form (`apiVersion: v1`, `kind: query`, `spec:` with `logging: snapshot`), which has worked live on v4.96.0. That's a fallback if the GitOps form fails.

## Files collector on the same VM (2026-12-06)

The README's two macOS export commands, run in `cert-inv-p2` through
`tart exec` (no sudo, read-only):

| Command | Exit | Certificates | sha256 of the output |
|---|---|---|---|
| `security find-certificate -a -p /Library/Keychains/System.keychain` | 0, empty stderr | 5 | `0227aba3…0beba` |
| `security find-certificate -a -p /System/Library/Keychains/SystemRootCertificates.keychain` | 0, empty stderr | 151 | `367b835d…14750` |

The outputs are `tests/fixtures/vm/files/system.pem` and `roots.pem`. Read
with the files collector on the host, they give the same 156 certificates
(by SHA-1) as osquery's rows for those two keychains, with the same verdict and
the same matched rules for every one: 4 flag, 42 note, 110 not flagged.
`tests/test_vm_file_exports.py` checks this.

One field differs. `com.apple.kerberos.kdc` and `com.apple.systemdefault`, the
VM's own per-machine certificates, have no basic constraints extension.
osquery reports `ca` as 0 for them; the files collector reports the CA flag
as unknown, with a problem saying why. Their verdict is a note either way
(RSA 2048).

Eight of Apple's roots have a serial of zero (Starfield, Go Daddy, SECOM,
HARICA), and cryptography 50 prints a deprecation warning while reading
`roots.pem`. PR #12 hides it in the files collector, as the root store loader
already did.

## Left as it was

- `cert-inv-p2` is stopped, not deleted (again after the 2026-12-06 export run). The test certs are still in its System keychain. `savory-golden`, `savory-canary` and `savory-pilot` weren't touched.
- The private keys are in the session scratchpad only, which is cleared on reboot.
- gitleaks (`gitleaks dir tests/fixtures/vm`) found nothing in the captures.
