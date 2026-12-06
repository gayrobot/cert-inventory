"""The files collector: PEM and DER certificates from any source."""

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from cert_inventory.__main__ import main
from cert_inventory.collectors import files
from cryptography.hazmat.primitives import serialization

from tests import pki

ROOT = Path(__file__).resolve().parent.parent
OSQUERY_FIXTURE = ROOT / "tests" / "fixtures" / "osquery" / "macos_sample.json"


def run_json(args: list[str], capsys: pytest.CaptureFixture[str]) -> dict[str, Any]:
    assert main([*args, "--json"]) == 0
    doc: dict[str, Any] = json.loads(capsys.readouterr().out)
    return doc


def by_cn(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {c["common_name"]: c for c in doc["certificates"]}


def test_pem_bundle_gets_device_rules(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    p256_root = pki.issue("Test P256 Root CA", pki.new_key("p256"))
    p384_root = pki.issue("Test P384 Root CA", pki.new_key("p384"))
    rsa_leaf = pki.issue("rsa.example.test", pki.new_key("rsa2048"), issuer=p384_root, ca=False)
    bundle = tmp_path / "laptop.pem"
    bundle.write_bytes(p256_root.pem() + p384_root.pem() + rsa_leaf.pem())

    certs = by_cn(run_json(["files", str(bundle)], capsys))

    p256 = certs["Test P256 Root CA"]
    assert p256["verdict"] == "flag"
    assert p256["collector"] == "files"
    assert p256["source_kind"] == "device-keychain"
    assert p256["host"] == "laptop"
    assert p256["role"] == "root CA"
    assert p256["in_chrome_root_store"] is False
    ids = {r["id"] for r in p256["rules_matched"]}
    assert ids == {"ec-curve-outside-list", "chrome-p256-ca-device"}

    assert certs["Test P384 Root CA"]["verdict"] == "not flagged"
    assert certs["rsa.example.test"]["verdict"] == "note"
    assert certs["rsa.example.test"]["role"] == "server"
    assert {c["location"] for c in certs.values()} == {
        "laptop.pem #1",
        "laptop.pem #2",
        "laptop.pem #3",
    }


def test_der_file_and_other_pem_blocks(tmp_path: Path) -> None:
    root = pki.issue("Test DER Root CA", pki.new_key("p384"))
    der = tmp_path / "root.cer"
    der.write_bytes(root.der())
    [rec] = files.load(der, host="h")
    assert rec.common_name == "Test DER Root CA"
    assert rec.location == "root.cer"
    assert rec.key.curve == "P-384"

    # A private key next to the certificate is skipped, not read as one.
    key_pem = root.key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    mixed = tmp_path / "mixed.pem"
    mixed.write_bytes(key_pem + root.pem())
    assert [r.common_name for r in files.load(mixed)] == ["Test DER Root CA"]


@pytest.mark.parametrize(
    "content",
    [b"", b"not a certificate", b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"],
)
def test_unreadable_file_is_an_input_error(
    tmp_path: Path, content: bytes, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "bad.pem"
    bad.write_bytes(content)
    assert main(["files", str(bad)]) == 2
    assert "input:" in capsys.readouterr().err


def test_files_and_osquery_in_one_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = pki.issue("Test P256 Root CA", pki.new_key("p256"))
    pem = tmp_path / "extra.pem"
    pem.write_bytes(root.pem())

    a = run_json(["files", str(pem), "--osquery", str(OSQUERY_FIXTURE)], capsys)
    b = run_json(["osquery", str(OSQUERY_FIXTURE), "--files", str(pem)], capsys)
    assert {c["collector"] for c in a["certificates"]} == {"files", "osquery"}
    assert a == b


def test_osquery_path_still_does_not_import_cryptography() -> None:
    code = (
        "import sys, io, contextlib; sys.path.insert(0, sys.argv[1]); "
        "from cert_inventory.__main__ import main; "
        "out = io.StringIO()\n"
        "with contextlib.redirect_stdout(out): rc = main(['osquery', sys.argv[2]])\n"
        "assert rc == 0, rc\n"
        "assert 'cryptography' not in sys.modules, 'cryptography imported'"
    )
    subprocess.run([sys.executable, "-I", "-c", code, str(ROOT), str(OSQUERY_FIXTURE)], check=True)
