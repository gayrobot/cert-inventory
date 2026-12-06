"""Records from certificate files: PEM (one or many certificates) or DER.

The input that doesn't depend on any one tool. Every platform can export its
certificate store as PEM with what ships in the OS, and most MDMs and
inventory tools can too. Certificates are parsed by `cryptography`
(through x509util, the same code the server collector uses), so this module
is imported only when files are named. Nothing is run; the input is a file.

Each file's certificates are treated as held on a device, so the device rules
in rules.toml apply to them, as they do to osquery's rows.
"""

import re
import warnings
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.utils import CryptographyDeprecationWarning

from cert_inventory import x509util
from cert_inventory.normalize import normalize_key
from cert_inventory.readfile import ReadError, read_bounded
from cert_inventory.record import Record, derive_role

COLLECTOR = "files"

# A whole exported keychain or CA bundle is well under 1 MB.
MAX_BYTES = 64 * 1024 * 1024
_PEM_MARK = b"-----BEGIN CERTIFICATE-----"
# PEM labels that carry certificates but that load_pem_x509_certificates skips.
_OTHER_CERT_LABELS = frozenset(
    {"TRUSTED CERTIFICATE", "X509 CERTIFICATE", "X.509 CERTIFICATE", "PKCS7", "CERTIFICATE PAIR"}
)
_PEM_LABEL = re.compile(rb"^-----BEGIN ([A-Z0-9. ]+)-----\s*$", re.MULTILINE)


class InputError(ValueError):
    """The file isn't a certificate file this collector can read."""


def _certificates(path: Path, data: bytes) -> list[x509.Certificate]:
    if _PEM_MARK in data:
        # The loader reads only CERTIFICATE blocks. Keys and CRLs next to them
        # are fine to skip, but a certificate under another label would be left
        # out of the inventory without a word, so those labels are an error.
        hidden = sorted({m.decode() for m in _PEM_LABEL.findall(data)} & _OTHER_CERT_LABELS)
        if hidden:
            raise InputError(
                f"{path}: has certificates under PEM labels this tool doesn't read "
                f"({', '.join(hidden)}); export them as plain CERTIFICATE blocks"
            )
        try:
            return x509.load_pem_x509_certificates(data)
        except ValueError as exc:
            raise InputError(f"{path}: a PEM certificate block isn't readable") from exc
    try:
        return [x509.load_der_x509_certificate(data)]
    except ValueError as exc:
        raise InputError(f"{path}: neither PEM certificates nor one DER certificate") from exc


def cert_to_record(cert: x509.Certificate, host: str, location: str) -> Record:
    f = x509util.fields(cert)
    key = normalize_key(f.key_algorithm, f.key_parameter)
    problems: list[str] = []
    if key.problem:
        problems.append(key.problem)
    if f.is_ca is None:
        problems.append("no basic constraints: CA flag unknown")
    return Record(
        collector=COLLECTOR,
        source_kind="device-keychain",
        host=host,
        location=location,
        common_name=f.common_name,
        issuer=f.issuer,
        is_ca=f.is_ca,
        # Subject equals issuer, as the server collector judges it.
        self_signed=f.self_issued,
        key=key,
        key_algorithm_raw=f.key_algorithm,
        key_parameter_raw=f.key_parameter,
        signing_algorithm=f.signing_algorithm,
        key_usage=f.key_usage,
        expires=f.expires,
        fingerprint=f.sha1,
        role=derive_role(f.is_ca, f.self_issued, f.key_usage),
        problems=tuple(problems),
    )


def load(path: Path, host: str = "unknown host") -> list[Record]:
    """Read one certificate file into records, one per certificate."""
    try:
        data = read_bounded(path, MAX_BYTES)
    except ReadError as exc:
        raise InputError(f"{path}: {exc}") from exc
    except OSError as exc:
        raise InputError(f"{path}: not readable ({exc.__class__.__name__})") from exc
    with warnings.catch_warnings():
        # Apple's root store has certificates with a serial of zero, which
        # cryptography 50 warns about on every parse. Same as the root store
        # loader: hide the warning; a future release that refuses them makes
        # the read an input error.
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        return _records(path, data, host)


def _records(path: Path, data: bytes, host: str) -> list[Record]:
    certs = _certificates(path, data)
    if not certs:
        raise InputError(f"{path}: no certificates found")
    records: list[Record] = []
    for i, cert in enumerate(certs):
        location = f"{path.name} #{i + 1}" if len(certs) > 1 else path.name
        try:
            records.append(cert_to_record(cert, host, location))
        except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
            # One certificate cryptography can't take apart: a clean error, not a traceback.
            raise InputError(
                f"{path}: certificate #{i + 1} couldn't be read ({exc.__class__.__name__})"
            ) from exc
    return records
