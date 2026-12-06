"""The one record shape every collector produces."""

from dataclasses import dataclass, field
from typing import Literal

from cert_inventory.normalize import KeyInfo

Role = Literal[
    "root CA",
    "intermediate CA",
    "server",
    "client or device identity",
    "code signing",
    "unknown",
]

# Where a certificate was found, as far as rules are concerned.
SourceKind = Literal["device-keychain", "served-chain"]


@dataclass(frozen=True)
class Record:
    collector: str
    source_kind: SourceKind
    host: str
    location: str  # keychain or file path, or host:port for a served chain
    common_name: str
    issuer: str
    is_ca: bool | None
    self_signed: bool | None
    key: KeyInfo
    key_algorithm_raw: str
    key_parameter_raw: str
    signing_algorithm: str
    key_usage: str
    expires: str | None  # ISO 8601 date, UTC
    fingerprint: str
    role: Role
    problems: tuple[str, ...] = field(default=())
    # Same certificate (by SHA-1) as a Chrome Root Store anchor in the snapshot;
    # None when not looked up or there is no fingerprint.
    in_chrome_root_store: bool | None = None


def derive_role(is_ca: bool | None, self_signed: bool | None, key_usage: str) -> Role:
    """Work out a role from basic constraints, self-signature and key usage.

    Plain substring checks on the key usage text. When nothing says what the
    certificate is for, the role is unknown rather than guessed.
    """
    usage = "".join(key_usage.lower().split())
    cert_sign = "certsign" in usage
    if is_ca or (is_ca is None and cert_sign):
        if self_signed:
            return "root CA"
        if self_signed is False:
            return "intermediate CA"
        return "unknown"
    if "codesign" in usage:
        return "code signing"
    if "serverauth" in usage:
        return "server"
    if "clientauth" in usage:
        return "client or device identity"
    return "unknown"
