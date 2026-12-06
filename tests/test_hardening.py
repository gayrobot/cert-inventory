"""Hardening from the 2026-12-06 audits: bounded reads, strict rules, one snapshot read."""

import base64
import hashlib
import json
import os
import warnings
from pathlib import Path
from typing import Any

import pytest
from cert_inventory import x509util
from cert_inventory.__main__ import main
from cert_inventory.collectors import files, osquery
from cert_inventory.readfile import ReadError, read_bounded
from cert_inventory.rootstore import SnapshotError, load_snapshot
from cert_inventory.rules import RulesError, parse_rules
from cert_inventory.storeindex import DEFAULT_SNAPSHOT, StoreIndexError, load_index, read_snapshot
from cryptography import x509

from tests import pki


# Bounded reads.
def test_fifo_is_refused_without_blocking(tmp_path: Path) -> None:
    fifo = tmp_path / "pipe.json"
    os.mkfifo(fifo)
    with pytest.raises(ReadError, match="not a regular file"):
        read_bounded(fifo, 1024)
    with pytest.raises(osquery.InputError, match="not a regular file"):
        osquery.load(fifo)


def test_directory_is_refused(tmp_path: Path) -> None:
    with pytest.raises(files.InputError, match="not a regular file"):
        files.load(tmp_path)


def test_read_is_capped(tmp_path: Path) -> None:
    f = tmp_path / "big"
    f.write_bytes(b"x" * 11)
    with pytest.raises(ReadError, match="larger than 10 bytes"):
        read_bounded(f, 10)
    assert read_bounded(f, 11) == b"x" * 11


def test_rules_file_must_be_a_regular_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fifo = tmp_path / "rules.toml"
    os.mkfifo(fifo)
    fixture = Path(__file__).parent / "fixtures" / "osquery" / "macos_sample.json"
    assert main(["osquery", "--rules", str(fifo), str(fixture)]) == 2
    assert "not a regular file" in capsys.readouterr().err


# Rules that would quietly do nothing are refused.
def _rule(**match: Any) -> dict[str, Any]:
    return {
        "rule": [
            {
                "id": "r",
                "label": "l",
                "severity": "flag",
                "source": "s",
                "page": "1",
                "match": match,
            }
        ]
    }


@pytest.mark.parametrize("key", ["key_family", "curve_in", "curve_not_in", "source_kind"])
def test_empty_matcher_list_is_refused(key: str) -> None:
    with pytest.raises(RulesError, match="at least one value"):
        parse_rules(_rule(**{key: []}))


@pytest.mark.parametrize("bits", [0, -1])
def test_non_positive_rsa_bits_below_is_refused(bits: int) -> None:
    with pytest.raises(RulesError, match="greater than zero"):
        parse_rules(_rule(key_family=["rsa"], rsa_bits_below=bits))


# The snapshot: read once, checked the same way for both uses.
def _snapshot(tmp: Path, anchors: list[dict[str, str]]) -> Path:
    path = tmp / "store.json"
    path.write_text(
        json.dumps({"source": "t", "commit": "0" * 40, "fetched": "2026-12-06", "anchors": anchors})
    )
    return path


def test_server_store_checks_each_anchor_hash(tmp_path: Path) -> None:
    root = pki.issue("Test Hash Root CA", pki.new_key("p384"))
    bad = _snapshot(
        tmp_path, [{"der_b64": base64.b64encode(root.der()).decode(), "sha256": "0" * 64}]
    )
    with pytest.raises(SnapshotError, match="doesn't match its sha256"):
        load_snapshot(bad)


def test_server_store_refuses_loose_base64(tmp_path: Path) -> None:
    root = pki.issue("Test B64 Root CA", pki.new_key("p384"))
    der = root.der()
    loose = base64.b64encode(der).decode()
    loose = loose[:10] + "\n!" + loose[10:]
    bad = _snapshot(tmp_path, [{"der_b64": loose, "sha256": hashlib.sha256(der).hexdigest()}])
    with pytest.raises(SnapshotError):
        load_snapshot(bad)


def test_deeply_nested_snapshot_is_a_clean_error(tmp_path: Path) -> None:
    path = tmp_path / "store.json"
    path.write_text("[" * 200_000 + "]" * 200_000)
    with pytest.raises(StoreIndexError):
        load_index(path)


def test_index_and_server_store_share_one_read(tmp_path: Path) -> None:
    snap = read_snapshot(DEFAULT_SNAPSHOT)
    index = load_index(snap=snap)
    store = load_snapshot(Path("/nonexistent/never-read.json"), snap=snap)
    assert len(index.sha1) == len(store.anchors) == len(snap.anchors)
    assert index.label.startswith("Chrome Root Store snapshot")


# Certificate files.
@pytest.mark.parametrize("label", ["TRUSTED CERTIFICATE", "X509 CERTIFICATE", "PKCS7"])
def test_certificates_under_other_pem_labels_are_an_error(tmp_path: Path, label: str) -> None:
    root = pki.issue("Test Label Root CA", pki.new_key("p384"))
    other = root.pem().replace(b"CERTIFICATE-----", f"{label}-----".encode())
    f = tmp_path / "mixed.pem"
    f.write_bytes(root.pem() + other)
    with pytest.raises(files.InputError, match=label):
        files.load(f)


def test_unreadable_certificate_is_an_input_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = pki.issue("Test Odd Root CA", pki.new_key("p384"))
    f = tmp_path / "odd.pem"
    f.write_bytes(root.pem())

    def broken(cert: object) -> object:
        raise ValueError("odd extension")

    monkeypatch.setattr(x509util, "fields", broken)
    with pytest.raises(files.InputError, match="certificate #1 couldn't be read"):
        files.load(f)


def test_zero_serial_certificate_loads_without_a_warning(tmp_path: Path) -> None:
    # Three Chrome Root Store anchors (Apple ships them too) have serial 0,
    # which cryptography 50 warns about on every parse.
    snap = read_snapshot(DEFAULT_SNAPSHOT)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        zero = [
            der for _, der in snap.anchors if x509.load_der_x509_certificate(der).serial_number == 0
        ]
    assert zero, "no serial-0 anchor left in the snapshot; this test can go"
    f = tmp_path / "zero-serial.cer"
    f.write_bytes(zero[0])
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        [rec] = files.load(f)
    assert rec.common_name
