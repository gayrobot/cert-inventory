"""Derive data/chrome_root_store.json from two files of one Chromium commit.

Run by hand in development, never in CI. Download the two files yourself from
the commit you choose, into an empty directory, then:

    uv run scripts/update_root_store.py --commit SHA --fetched YYYY-MM-DD \
        DIR/root_store.textproto DIR/root_store.certs

Files (Chromium source):
    net/data/ssl/chrome_root_store/root_store.textproto  (the trust anchor list)
    net/data/ssl/chrome_root_store/root_store.certs      (the certificates)

The textproto is authoritative: only certificates it lists as trust_anchors are
kept. Per-anchor constraints are copied verbatim and not interpreted.
additional_certs (intermediates, in additional.certs) are not included.
"""

import argparse
import base64
import hashlib
import json
import re
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from cert_inventory import x509util

SOURCE = "https://chromium.googlesource.com/chromium/src/+/{commit}/net/data/ssl/chrome_root_store/"


def blocks(text: str, name: str) -> list[str]:
    """Top-level `name { ... }` blocks, braces balanced."""
    out: list[str] = []
    for m in re.finditer(rf"^{name}\s*{{", text, re.M):
        depth, i = 0, m.end() - 1
        while i < len(text):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    out.append(text[m.end() : i])
                    break
            i += 1
    return out


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("textproto", type=Path)
    p.add_argument("certs", type=Path)
    p.add_argument("--commit", required=True)
    p.add_argument("--fetched", required=True)
    p.add_argument("--out", type=Path, default=Path("data/chrome_root_store.json"))
    a = p.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", a.commit):
        p.error("--commit must be a full 40-character SHA")

    text = a.textproto.read_text(encoding="utf-8")
    wanted: dict[str, str] = {}
    for body in blocks(text, "trust_anchors"):
        m = re.search(r'sha256_hex:\s*"([0-9a-f]{64})"', body)
        if not m:
            print("trust_anchors block without sha256_hex", file=sys.stderr)
            return 1
        constraints = "\n".join(
            line.strip() for line in body.splitlines() if line.strip() and "sha256_hex" not in line
        )
        wanted[m.group(1)] = constraints
    additional = len(blocks(text, "additional_certs"))

    by_hash: dict[str, x509.Certificate] = {}
    for cert in x509.load_pem_x509_certificates(a.certs.read_bytes()):
        der = cert.public_bytes(serialization.Encoding.DER)
        by_hash[hashlib.sha256(der).hexdigest()] = cert

    missing = sorted(set(wanted) - set(by_hash))
    if missing:
        print(f"{len(missing)} anchors have no certificate: {missing[:3]}", file=sys.stderr)
        return 1

    anchors = []
    for sha, constraints in wanted.items():
        cert = by_hash[sha]
        f = x509util.fields(cert)
        anchors.append(
            {
                "sha256": sha,
                "subject": f.subject,
                "key_algorithm": f.key_algorithm,
                "key_parameter": f.key_parameter,
                "spki_sha256": f.spki_sha256,
                "constraints": constraints,
                "der_b64": base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode(),
            }
        )
    out = {
        "source": SOURCE.format(commit=a.commit),
        "commit": a.commit,
        "fetched": a.fetched,
        "inputs_sha256": {
            "root_store.textproto": hashlib.sha256(a.textproto.read_bytes()).hexdigest(),
            "root_store.certs": hashlib.sha256(a.certs.read_bytes()).hexdigest(),
        },
        "note": (
            f"trust_anchors only ({len(anchors)}); {additional} additional_certs "
            "(intermediates) not included. Constraints copied verbatim, not interpreted."
        ),
        "anchors": anchors,
    }
    a.out.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {a.out}: {len(anchors)} anchors")
    return 0


if __name__ == "__main__":
    sys.exit(main())
