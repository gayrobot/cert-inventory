import pytest
from cert_inventory.normalize import normalize_key


@pytest.mark.parametrize(
    ("alg", "param", "family", "curve", "bits"),
    [
        ("rsaEncryption", "2048", "rsa", None, 2048),
        ("1.2.840.113549.1.1.1", "4096", "rsa", None, 4096),
        ("id-ecPublicKey", "prime256v1", "ec", "P-256", 256),
        ("id-ecPublicKey", "secp256r1", "ec", "P-256", 256),
        ("id-ecPublicKey", "secp384r1", "ec", "P-384", 384),
        ("id-ecPublicKey", "1.3.132.0.35", "ec", "P-521", 521),
        ("id-ecPublicKey", "brainpoolP384r1", "ec", "brainpoolP384r1", 384),
        ("ED25519", "", "ed25519", None, None),
        ("1.3.101.112", "256", "ed25519", None, None),
        ("dsaEncryption", "1024", "dsa", None, 1024),
    ],
)
def test_recognised(alg: str, param: str, family: str, curve: str | None, bits: int | None) -> None:
    key = normalize_key(alg, param)
    assert (key.family, key.curve, key.bits, key.problem) == (family, curve, bits, "")


@pytest.mark.parametrize(
    ("alg", "param"),
    [
        ("1.2.3.4", "2048"),
        ("", ""),
        (None, None),
        ("rsaEncryption2", "2048"),
        ("RSA ", "2048"),  # whitespace is stripped, so this one is recognised
    ],
)
def test_unrecognised_algorithm(alg: str | None, param: str | None) -> None:
    key = normalize_key(alg, param)
    if (alg or "").strip().lower() == "rsa":
        assert key.family == "rsa"
    else:
        assert key.family == "unknown"
        assert key.problem


def test_ec_bare_size_keeps_curve_unknown() -> None:
    key = normalize_key("id-ecPublicKey", "384")
    assert key.family == "ec"
    assert key.curve is None
    assert key.bits == 384
    assert key.problem


@pytest.mark.parametrize("param", ["", "huge", "-2048", "\uff12\uff10\uff14\uff18", "99999999"])
def test_rsa_bad_size_is_unknown(param: str) -> None:
    key = normalize_key("rsaEncryption", param)
    assert key.family == "rsa"
    assert key.bits is None
    assert key.problem


@pytest.mark.parametrize(
    "alg", ["dhpublicnumber", "1.2.840.10046.2.1", "dhKeyAgreement", "ML-DSA-87"]
)
def test_keys_with_no_rule_are_unknown(alg: str) -> None:
    # Advisory p. 1 names DH groups; no rule covers them, so they must fail closed.
    assert normalize_key(alg, "2048").family == "unknown"
