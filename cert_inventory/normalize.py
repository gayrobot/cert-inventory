"""Turn the strings a collector reports into a known key description.

Only exact names and OIDs are recognised. Anything else comes back with family
"unknown" or with the parameter left unset, so that rules evaluate to unknown
rather than to "not flagged" (fail closed).
"""

from dataclasses import dataclass
from typing import Literal

KeyFamily = Literal["rsa", "ec", "ed25519", "ed448", "dsa", "unknown"]

_FAMILIES: dict[str, KeyFamily] = {
    # RSA
    "rsaencryption": "rsa",
    "rsa": "rsa",
    "1.2.840.113549.1.1.1": "rsa",
    "rsassa-pss": "rsa",
    "1.2.840.113549.1.1.10": "rsa",
    # Elliptic curve public key (curve given separately)
    "id-ecpublickey": "ec",
    "ec": "ec",
    "ecdsa": "ec",
    "1.2.840.10045.2.1": "ec",
    # EdDSA
    "ed25519": "ed25519",
    "1.3.101.112": "ed25519",
    "ed448": "ed448",
    "1.3.101.113": "ed448",
    # DSA
    "dsa": "dsa",
    "dsaencryption": "dsa",
    "1.2.840.10040.4.1": "dsa",
}

# Canonical curve name -> (bits, accepted spellings).
_CURVES: dict[str, tuple[int, tuple[str, ...]]] = {
    "P-192": (192, ("prime192v1", "secp192r1", "p-192", "p192", "1.2.840.10045.3.1.1")),
    "P-224": (224, ("secp224r1", "p-224", "p224", "1.3.132.0.33")),
    "P-256": (256, ("prime256v1", "secp256r1", "p-256", "p256", "1.2.840.10045.3.1.7")),
    "P-384": (384, ("secp384r1", "p-384", "p384", "1.3.132.0.34")),
    "P-521": (521, ("secp521r1", "p-521", "p521", "1.3.132.0.35")),
    "secp256k1": (256, ("secp256k1", "1.3.132.0.10")),
    "brainpoolP256r1": (256, ("brainpoolp256r1", "1.3.36.3.3.2.8.1.1.7")),
    "brainpoolP384r1": (384, ("brainpoolp384r1", "1.3.36.3.3.2.8.1.1.11")),
    "brainpoolP512r1": (512, ("brainpoolp512r1", "1.3.36.3.3.2.8.1.1.13")),
}
_CURVE_BY_SPELLING = {s: (name, bits) for name, (bits, ss) in _CURVES.items() for s in ss}

# Canonical curve name -> field size in bits. Rules may name only these curves.
CURVE_BITS: dict[str, int] = {name: bits for name, (bits, _) in _CURVES.items()}


@dataclass(frozen=True)
class KeyInfo:
    family: KeyFamily
    # Curve canonical name, when the reported parameter names one.
    curve: str | None = None
    # Key size in bits: RSA/DSA modulus, or EC field size when known.
    bits: int | None = None
    # Why something was left unknown, for the review list. Empty when known.
    problem: str = ""

    def describe(self) -> str:
        if self.family == "rsa":
            return f"RSA-{self.bits}" if self.bits else "RSA (size unknown)"
        if self.family == "dsa":
            return f"DSA-{self.bits}" if self.bits else "DSA"
        if self.family == "ec":
            if self.curve:
                return f"EC {self.curve}"
            return f"EC {self.bits}-bit (curve unknown)" if self.bits else "EC (curve unknown)"
        if self.family in ("ed25519", "ed448"):
            return "Ed25519" if self.family == "ed25519" else "Ed448"
        return "unknown"


def _key(value: str | None) -> str:
    return (value or "").strip().lower()


def _positive_int(value: str) -> int | None:
    if value.isascii() and value.isdigit() and 0 < len(value) <= 6 and int(value) > 0:
        return int(value)
    return None


def normalize_key(algorithm: str | None, parameter: str | None) -> KeyInfo:
    """Normalize a key algorithm and its parameter (curve name or size)."""
    alg = _key(algorithm)
    param = _key(parameter)
    family = _FAMILIES.get(alg)
    if family is None:
        return KeyInfo("unknown", problem=f"unrecognised key algorithm {algorithm!r}")

    if family in ("rsa", "dsa"):
        bits = _positive_int(param)
        if bits is None:
            return KeyInfo(family, problem=f"unrecognised key size {parameter!r}")
        return KeyInfo(family, bits=bits)

    if family == "ec":
        if param in _CURVE_BY_SPELLING:
            name, bits = _CURVE_BY_SPELLING[param]
            return KeyInfo("ec", curve=name, bits=bits)
        bits = _positive_int(param)
        if bits is not None:
            # A bare size doesn't say which curve (384 could be brainpool).
            return KeyInfo("ec", bits=bits, problem=f"curve not named, only size {parameter!r}")
        return KeyInfo("ec", problem=f"unrecognised curve {parameter!r}")

    return KeyInfo(family)
