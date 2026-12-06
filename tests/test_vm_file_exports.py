"""The files collector on real exports from the same macOS 27.2 VM as the osquery capture.

tests/fixtures/vm/files/ holds the output of the README's two export commands,
run in the cert-inv-p2 VM on 2026-12-06 (see docs/p2-osquery-findings.md). Both
collectors must see the same certificates and reach the same verdicts.
"""

import warnings
from collections import Counter
from pathlib import Path

import pytest
from cert_inventory.collectors import files, osquery
from cert_inventory.record import Record
from cert_inventory.rules import Evaluation, evaluate, load_rules
from cert_inventory.storeindex import annotate, load_index

ROOT = Path(__file__).resolve().parent.parent
VM = ROOT / "tests" / "fixtures" / "vm"
RULES = load_rules(ROOT / "rules.toml")
KEYCHAINS = ("/Library/Keychains/System.keychain", "SystemRootCertificates.keychain")


def run(records: list[Record]) -> dict[str, Evaluation]:
    return {
        e.record.fingerprint.lower(): e for e in evaluate(annotate(records, load_index()), RULES)
    }


@pytest.fixture(scope="module")
def from_files() -> dict[str, Evaluation]:
    with warnings.catch_warnings():
        # Zero-serial roots warn in cryptography 50 until the files collector hides it.
        warnings.simplefilter("ignore")
        records = files.load(VM / "files" / "system.pem") + files.load(VM / "files" / "roots.pem")
    assert len(records) == 156
    return run(records)


@pytest.fixture(scope="module")
def from_osquery() -> dict[str, Evaluation]:
    rows = osquery.load(VM / "certificates_all.json", host="cert-inv-p2")
    return run([r for r in rows if r.location.endswith(KEYCHAINS)])


def test_same_certificates(
    from_files: dict[str, Evaluation], from_osquery: dict[str, Evaluation]
) -> None:
    assert len(from_files) == 156
    assert set(from_files) == set(from_osquery)


def test_same_verdicts_and_rules(
    from_files: dict[str, Evaluation], from_osquery: dict[str, Evaluation]
) -> None:
    for fp, f in from_files.items():
        o = from_osquery[fp]
        assert f.verdict == o.verdict, f.record.common_name
        assert {r.id for r in f.matched} == {r.id for r in o.matched}, f.record.common_name


def test_flags(from_files: dict[str, Evaluation]) -> None:
    counts = Counter(e.verdict for e in from_files.values())
    assert counts == {"not flagged": 110, "note": 42, "flag": 4}
    flagged = sorted(e.record.common_name for e in from_files.values() if e.verdict == "flag")
    assert flagged == [
        "Amazon Root CA 3",
        "GlobalSign",
        "Test P-256 Root CA",
        "Trustwave Global ECC P256 Certification Authority",
    ]


def test_missing_basic_constraints_is_unknown_not_false(
    from_files: dict[str, Evaluation], from_osquery: dict[str, Evaluation]
) -> None:
    # Two per-machine certificates have no basic constraints. osquery reports
    # ca=0 for them; the files collector says the CA flag is unknown.
    differ = sorted(
        f.record.common_name
        for fp, f in from_files.items()
        if f.record.is_ca != from_osquery[fp].record.is_ca
    )
    assert differ == ["com.apple.kerberos.kdc", "com.apple.systemdefault"]
    for fp, f in from_files.items():
        if f.record.common_name in differ:
            assert f.record.is_ca is None
            assert from_osquery[fp].record.is_ca is False
