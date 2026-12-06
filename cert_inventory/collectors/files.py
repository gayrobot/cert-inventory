"""Records from certificate files: PEM (one or many certificates) or DER.

The input that doesn't depend on any one tool. Every platform can export its
certificate store as PEM with what ships in the OS, and most MDMs and
inventory tools can too. Certificates are parsed by `cryptography`
(through x509util, the same code the server collector uses), so this module
is imported only when files are named. Nothing is run; the input is a file.

Each file's certificates are treated as held on a device, so the device rules
in rules.toml apply to them, as they do to osquery's rows.
"""

from pathlib import Path

from cryptography import x509

from cert_inventory import x509util
from cert_inventory.normalize import normalize_key
from cert_inventory.record import Record, derive_role

COLLECTOR = "files"

# A whole exported keychain or CA bundle is well under 1 MB.
MAX_BYTES = 64 * 1024 * 1024
_PEM_MARK = b"-----BEGIN CERTIFICATE-----"


class InputError(ValueError):
    """The file isn't a certificate file this collector can read."""


def _certificates(path: Path, data: bytes) -> list[x509.Certificate]:
    if _PEM_MARK in data:
        try:
            # Other PEM blocks in the file (keys, CRLs) are skipped by the loader.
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
        if path.stat().st_size > MAX_BYTES:
            raise InputError(f"{path}: larger than {MAX_BYTES // (1024 * 1024)} MB")
        data = path.read_bytes()
    except OSError as exc:
        raise InputError(f"{path}: not readable ({exc.__class__.__name__})") from exc
    certs = _certificates(path, data)
    if not certs:
        raise InputError(f"{path}: no certificates found")
    return [
        cert_to_record(c, host, f"{path.name} #{i + 1}" if len(certs) > 1 else path.name)
        for i, c in enumerate(certs)
    ]
