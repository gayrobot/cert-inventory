import pytest
from cert_inventory.record import derive_role


@pytest.mark.parametrize(
    ("is_ca", "self_signed", "usage", "role"),
    [
        (True, True, "Key Cert Sign, CRL Sign", "root CA"),
        (True, False, "Key Cert Sign", "intermediate CA"),
        (None, True, "keyCertSign", "root CA"),
        (True, None, "", "unknown"),
        (False, False, "Digital Signature, Key Encipherment", "unknown"),
        (False, False, "Digital Signature, TLS Web Server Authentication (serverAuth)", "server"),
        (False, False, "clientAuth", "client or device identity"),
        (False, False, "Code Signing", "code signing"),
    ],
)
def test_role(is_ca: bool | None, self_signed: bool | None, usage: str, role: str) -> None:
    assert derive_role(is_ca, self_signed, usage) == role
