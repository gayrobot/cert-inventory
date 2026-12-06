"""A pinned, dated snapshot of the Chrome Root Store, and lookups against it.

The snapshot (data/chrome_root_store.json) is made by
scripts/update_root_store.py from one Chromium commit, run by hand in
development. Nothing here fetches anything.
"""

import warnings
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.utils import CryptographyDeprecationWarning

from cert_inventory import x509util
from cert_inventory.storeindex import SnapshotData, StoreIndexError, read_snapshot

DEFAULT_SNAPSHOT = Path(__file__).resolve().parent.parent / "data" / "chrome_root_store.json"


class SnapshotError(ValueError):
    """The snapshot file is missing or malformed."""


@dataclass(frozen=True)
class Anchor:
    cert: x509.Certificate
    fields: x509util.CertFields
    constraints: str  # verbatim from the textproto, not interpreted


@dataclass(frozen=True)
class Snapshot:
    source: str
    commit: str
    fetched: str
    anchors: tuple[Anchor, ...]

    @property
    def label(self) -> str:
        return f"Chrome Root Store snapshot {self.fetched} (chromium {self.commit[:12]})"

    def by_key(self, cert_fields: x509util.CertFields) -> Anchor | None:
        """The anchor with the same subject and public key, if any."""
        for a in self.anchors:
            if (
                a.fields.spki_sha256 == cert_fields.spki_sha256
                and a.fields.subject == cert_fields.subject
            ):
                return a
        return None

    def issuers_of(self, cert: x509.Certificate) -> list[Anchor]:
        """Anchors whose name and key signed `cert`."""
        return [a for a in self.anchors if x509util.issued_by(cert, a.cert)]


def load_snapshot(path: Path = DEFAULT_SNAPSHOT, snap: SnapshotData | None = None) -> Snapshot:
    """Parse the anchors. Pass the SnapshotData the index was built from to read the file once."""
    try:
        snap = snap or read_snapshot(path)
    except StoreIndexError as exc:
        raise SnapshotError(str(exc)) from exc
    data = snap.meta
    try:
        anchors = []
        for entry, der in snap.anchors:
            with warnings.catch_warnings():
                # Three anchors (Starfield G2, Go Daddy G2, SECOM RootCA2) have a
                # serial of zero, which cryptography 50 warns about. A future
                # release will refuse them; the load then fails closed.
                warnings.simplefilter("ignore", CryptographyDeprecationWarning)
                cert = x509.load_der_x509_certificate(der)
            anchors.append(Anchor(cert, x509util.fields(cert), str(entry.get("constraints", ""))))
        return Snapshot(
            source=str(data["source"]),
            commit=str(data["commit"]),
            fetched=str(data["fetched"]),
            anchors=tuple(anchors),
        )
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise SnapshotError(f"{path}: {exc.__class__.__name__}: {exc}") from exc
