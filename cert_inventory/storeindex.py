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
from typing import Any

from cert_inventory.readfile import read_bounded
from cert_inventory.record import Record

DEFAULT_SNAPSHOT = Path(__file__).resolve().parent.parent / "data" / "chrome_root_store.json"
_SHA1 = re.compile(r"[0-9a-f]{40}")

# The snapshot is about 180 KB.
MAX_SNAPSHOT_BYTES = 16 * 1024 * 1024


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


@dataclass(frozen=True)
class SnapshotData:
    """A snapshot read once and checked: each anchor's DER matches its sha256."""

    meta: dict[str, Any]
    anchors: tuple[tuple[dict[str, Any], bytes], ...]  # (entry, DER)
    label: str


def read_snapshot(path: Path = DEFAULT_SNAPSHOT) -> SnapshotData:
    """Read and check the snapshot. Both the index and the server collector use this."""
    try:
        data = json.loads(read_bounded(path, MAX_SNAPSHOT_BYTES).decode("utf-8"))
        anchors: list[tuple[dict[str, Any], bytes]] = []
        for i, entry in enumerate(data["anchors"]):
            der = base64.b64decode(entry["der_b64"], validate=True)
            if hashlib.sha256(der).hexdigest() != entry["sha256"]:
                raise StoreIndexError(f"anchor {i}: certificate doesn't match its sha256")
            anchors.append((entry, der))
        label = f"Chrome Root Store snapshot {data['fetched']} (chromium {data['commit'][:12]})"
        snap = SnapshotData(meta=data, anchors=tuple(anchors), label=label)
    except StoreIndexError as exc:
        raise StoreIndexError(f"{path}: {exc}") from exc
    except (OSError, ValueError, KeyError, TypeError, RecursionError, binascii.Error) as exc:
        raise StoreIndexError(f"{path}: {exc.__class__.__name__}: {exc}") from exc
    return snap


def load_index(path: Path = DEFAULT_SNAPSHOT, snap: SnapshotData | None = None) -> StoreIndex:
    snap = snap or read_snapshot(path)
    sha1 = {hashlib.sha1(der, usedforsecurity=False).hexdigest() for _, der in snap.anchors}
    return StoreIndex(label=snap.label, sha1=frozenset(sha1))


def annotate(records: list[Record], index: StoreIndex) -> list[Record]:
    """Set each record's `in_chrome_root_store` from its fingerprint."""
    return [
        dataclasses.replace(r, in_chrome_root_store=index.contains(r.fingerprint)) for r in records
    ]
