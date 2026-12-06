"""Generate test PKI (example.test names) and serve chains on loopback."""

import datetime as dt
import socket
import ssl
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

PrivateKey = ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey
NOW = dt.datetime(2026, 12, 1, tzinfo=dt.UTC)


@dataclass
class Issued:
    cert: x509.Certificate
    key: PrivateKey

    def pem(self) -> bytes:
        return self.cert.public_bytes(serialization.Encoding.PEM)

    def der(self) -> bytes:
        return self.cert.public_bytes(serialization.Encoding.DER)


def new_key(kind: str) -> PrivateKey:
    if kind == "p256":
        return ec.generate_private_key(ec.SECP256R1())
    if kind == "p384":
        return ec.generate_private_key(ec.SECP384R1())
    if kind == "rsa2048":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    raise ValueError(kind)


def _name(cn: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "example.test"),
        ]
    )


def issue(
    cn: str,
    key: PrivateKey,
    issuer: "Issued | None" = None,
    ca: bool = True,
    issuer_name: x509.Name | None = None,
) -> Issued:
    subject = _name(cn)
    signer_key = issuer.key if issuer else key
    signer_name = issuer.cert.subject if issuer else (issuer_name or subject)
    pub = key.public_key()
    b = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(signer_name)
        .public_key(pub)
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW)
        .not_valid_after(NOW + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
    )
    if ca:
        b = b.add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
    else:
        b = (
            b.add_extension(
                x509.KeyUsage(True, False, True, False, False, False, False, False, False),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        )
    if issuer:
        b = b.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.key.public_key()),
            critical=False,
        )
    return Issued(b.sign(signer_key, hashes.SHA256()), key)


def chain(kind: str, label: str) -> tuple[Issued, Issued, Issued]:
    """root -> intermediate -> leaf, all on the same key kind."""
    root = issue(f"Test {label} Root CA", new_key(kind))
    inter = issue(f"Test {label} Intermediate CA", new_key(kind), issuer=root)
    leaf = issue(f"{label.lower()}.example.test", new_key(kind), issuer=inter, ca=False)
    return root, inter, leaf


def write_chain(tmp: Path, name: str, leaf: Issued, served: list[Issued]) -> tuple[Path, Path]:
    cert_path = tmp / f"{name}.pem"
    key_path = tmp / f"{name}.key"
    cert_path.write_bytes(leaf.pem() + b"".join(c.pem() for c in served))
    key_path.write_bytes(
        leaf.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


@contextmanager
def serve(pairs: list[tuple[Path, Path]], tls13_only: bool = False) -> Iterator[int]:
    """Serve TLS on 127.0.0.1 with one or more certificate chains. Yields the port."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.set_ciphers("ALL:@SECLEVEL=0")
    for cert_path, key_path in pairs:
        ctx.load_cert_chain(cert_path, key_path)
    if tls13_only:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(8)
    sock.settimeout(0.2)
    stop = threading.Event()

    def loop() -> None:
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            conn.settimeout(5)
            try:
                with ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.recv(1)
            except (OSError, ssl.SSLError):
                pass
            finally:
                conn.close()

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    try:
        yield sock.getsockname()[1]
    finally:
        stop.set()
        t.join(2)
        sock.close()
