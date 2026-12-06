"""Certificate fields from DER, through the `cryptography` package.

Imported only by the server and files collectors and the root-store script, so
the osquery collector keeps working with no dependency installed. Certificates are never
parsed by hand.
"""

import hashlib
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

_KU_NAMES = (
    ("digital_signature", "Digital Signature"),
    ("content_commitment", "Non Repudiation"),
    ("key_encipherment", "Key Encipherment"),
    ("data_encipherment", "Data Encipherment"),
    ("key_agreement", "Key Agreement"),
    ("key_cert_sign", "Key Cert Sign"),
    ("crl_sign", "CRL Sign"),
)
_EKU_NAMES = {
    ExtendedKeyUsageOID.SERVER_AUTH: "serverAuth",
    ExtendedKeyUsageOID.CLIENT_AUTH: "clientAuth",
    ExtendedKeyUsageOID.CODE_SIGNING: "codeSigning",
    ExtendedKeyUsageOID.EMAIL_PROTECTION: "emailProtection",
    ExtendedKeyUsageOID.TIME_STAMPING: "timeStamping",
    ExtendedKeyUsageOID.OCSP_SIGNING: "OCSPSigning",
}


@dataclass(frozen=True)
class CertFields:
    common_name: str
    subject: str
    issuer: str
    is_ca: bool | None
    self_issued: bool
    key_algorithm: str  # in the spellings normalize.normalize_key accepts
    key_parameter: str
    signing_algorithm: str
    key_usage: str
    expires: str | None
    sha1: str
    sha256: str
    spki_sha256: str
    subject_key_id: str | None
    authority_key_id: str | None


def public_key_strings(cert: x509.Certificate) -> tuple[str, str]:
    """(algorithm, parameter) for normalize_key. Unknown types fall through."""
    try:
        key = cert.public_key()
    except (ValueError, TypeError, UnsupportedAlgorithm):
        oid = cert.public_key_algorithm_oid.dotted_string
        return oid, ""
    if isinstance(key, rsa.RSAPublicKey):
        return "rsaEncryption", str(key.key_size)
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "id-ecPublicKey", key.curve.name
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "ED25519", ""
    if isinstance(key, ed448.Ed448PublicKey):
        return "ED448", ""
    if isinstance(key, dsa.DSAPublicKey):
        return "dsaEncryption", str(key.key_size)
    return cert.public_key_algorithm_oid.dotted_string, ""


def _cn(name: x509.Name) -> str:
    attrs = name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    if not attrs:
        return ""
    value = attrs[0].value
    return value if isinstance(value, str) else value.decode("utf-8", "replace")


def _spki_der(cert: x509.Certificate) -> bytes:
    try:
        return cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    except (ValueError, TypeError, UnsupportedAlgorithm):
        # Key type cryptography can't load: hash the whole certificate instead,
        # which still gives a stable, unique identifier.
        return b"cert:" + cert.public_bytes(serialization.Encoding.DER)


def _ext(cert: x509.Certificate, kind: type[x509.ExtensionType]) -> x509.ExtensionType | None:
    try:
        return cert.extensions.get_extension_for_class(kind).value
    except (x509.ExtensionNotFound, ValueError):
        return None


def fields(cert: x509.Certificate) -> CertFields:
    bc = _ext(cert, x509.BasicConstraints)
    is_ca = bc.ca if isinstance(bc, x509.BasicConstraints) else None

    usage: list[str] = []
    ku = _ext(cert, x509.KeyUsage)
    if isinstance(ku, x509.KeyUsage):
        for attr, label in _KU_NAMES:
            if getattr(ku, attr):
                usage.append(label)
    eku = _ext(cert, x509.ExtendedKeyUsage)
    if isinstance(eku, x509.ExtendedKeyUsage):
        usage.extend(_EKU_NAMES.get(oid, oid.dotted_string) for oid in eku)

    ski = _ext(cert, x509.SubjectKeyIdentifier)
    aki = _ext(cert, x509.AuthorityKeyIdentifier)
    alg, param = public_key_strings(cert)
    der = cert.public_bytes(serialization.Encoding.DER)
    try:
        sig = cert.signature_algorithm_oid._name
    except AttributeError:  # pragma: no cover
        sig = cert.signature_algorithm_oid.dotted_string
    return CertFields(
        common_name=_cn(cert.subject),
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        is_ca=is_ca,
        self_issued=cert.subject == cert.issuer,
        key_algorithm=alg,
        key_parameter=param,
        signing_algorithm=sig,
        key_usage=", ".join(usage),
        expires=cert.not_valid_after_utc.date().isoformat(),
        sha1=hashlib.sha1(der, usedforsecurity=False).hexdigest(),
        sha256=hashlib.sha256(der).hexdigest(),
        spki_sha256=hashlib.sha256(_spki_der(cert)).hexdigest(),
        subject_key_id=ski.digest.hex() if isinstance(ski, x509.SubjectKeyIdentifier) else None,
        authority_key_id=(
            aki.key_identifier.hex()
            if isinstance(aki, x509.AuthorityKeyIdentifier) and aki.key_identifier
            else None
        ),
    )


def issued_by(child: x509.Certificate, parent: x509.Certificate) -> bool:
    """True when `parent`'s name and key issued `child` (signature checked)."""
    if child.issuer != parent.subject:
        return False
    try:
        child.verify_directly_issued_by(parent)
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
        return False
    return True
