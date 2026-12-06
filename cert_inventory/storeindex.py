"""Which certificates are Chrome Root Store anchors, by SHA-1 fingerprint.

Standard library only, so the device path can use it without `cryptography`.
It reads the same snapshot as cert_inventory.rootstore, hashes each anchor's
DER bytes, and checks each against the SHA-256 recorded beside it.

A fingerprint match means the very same certificate. Apple may ship a
re-issued copy of a root with the same key; that copy doesn't match and
counts as "not in the store". Both outcomes carry the same severity in
rules.toml, so a miss changes a tag, never a verdict.
"""

import base64
import binascii
import dataclasses
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

from cert_inventory.record import Record

DEFAULT_SNAPSHOT = Path(__file__).resolve().parent.parent / "data" / "chrome_root_store.json"
_SHA1 = re.compile(r"[0-9a-f]{40}")


class StoreIndexError(ValueError):
    """The snapshot is missing, malformed, or an anchor doesn't match its hash."""


@dataclass(frozen=True)
class StoreIndex:
    label: str
    sha1: frozenset[str]

    def contains(self, fingerprint: str) -> bool | None:
        """True or False for a well-formed SHA-1; None when there isn't one."""
        fp = fingerprint.strip().lower().replace(":", "")
        if not _SHA1.fullmatch(fp):
            return None
        return fp in self.sha1


def load_index(path: Path = DEFAULT_SNAPSHOT) -> StoreIndex:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        sha1: set[str] = set()
        for i, entry in enumerate(data["anchors"]):
            der = base64.b64decode(entry["der_b64"], validate=True)
            if hashlib.sha256(der).hexdigest() != entry["sha256"]:
                raise StoreIndexError(f"anchor {i}: certificate doesn't match its sha256")
            sha1.add(hashlib.sha1(der, usedforsecurity=False).hexdigest())
        label = f"Chrome Root Store snapshot {data['fetched']} (chromium {data['commit'][:12]})"
    except StoreIndexError as exc:
        raise StoreIndexError(f"{path}: {exc}") from exc
    except (OSError, ValueError, KeyError, TypeError, binascii.Error) as exc:
        raise StoreIndexError(f"{path}: {exc.__class__.__name__}: {exc}") from exc
    return StoreIndex(label=str(label), sha1=frozenset(sha1))


def annotate(records: list[Record], index: StoreIndex) -> list[Record]:
    """Set each record's `in_chrome_root_store` from its fingerprint."""
    return [
        dataclasses.replace(r, in_chrome_root_store=index.contains(r.fingerprint)) for r in records
    ]
