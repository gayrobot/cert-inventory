"""P2: the real osquery capture from a macOS 27.2 VM gives the expected verdicts."""

import json
import re
from collections import Counter
from pathlib import Path

import pytest
from cert_inventory.collectors import osquery
from cert_inventory.rules import Evaluation, evaluate, load_rules
from cert_inventory.storeindex import annotate, load_index

ROOT = Path(__file__).resolve().parent.parent
VM = ROOT / "tests" / "fixtures" / "vm"


@pytest.fixture(scope="module")
def evals() -> list[Evaluation]:
    records = osquery.load(VM / "certificates_all.json", host="cert-inv-p2")
    return evaluate(annotate(records, load_index()), load_rules(ROOT / "rules.toml"))


def one(evals: list[Evaluation], cn: str) -> Evaluation:
    found = [e for e in evals if e.record.common_name == cn]
    assert len(found) == 1, cn
    return found[0]


def test_every_row_is_read(evals: list[Evaluation]) -> None:
    assert len(evals) == 278


def test_three_test_certificates(evals: list[Evaluation]) -> None:
    p256 = one(evals, "Test P-256 Root CA")
    assert p256.verdict == "flag"
    assert {r.id for r in p256.matched} == {"ec-curve-outside-list", "chrome-p256-ca-device"}
    assert p256.record.location == "/Library/Keychains/System.keychain"
    assert one(evals, "Test P-384 Root CA").verdict == "not flagged"
    device = one(evals, "device01.example.test")
    assert device.verdict == "note"
    assert {r.id for r in device.matched} == {"rsa-below-3072"}


def test_nothing_in_apples_store_is_unknown(evals: list[Evaluation]) -> None:
    # Every key_algorithm/key_strength string osquery printed is recognised.
    assert [e.record.common_name for e in evals if e.verdict == "unknown"] == []


def test_p256_roots_in_apples_store_are_flagged(evals: list[Evaluation]) -> None:
    flagged = sorted(e.record.common_name for e in evals if e.verdict == "flag")
    assert flagged == [
        "Amazon Root CA 3",
        "GlobalSign",
        "Test P-256 Root CA",
        "Trustwave Global ECC P256 Certification Authority",
    ]


def test_p256_roots_split_by_chrome_root_store(evals: list[Evaluation]) -> None:
    def ids(cn: str) -> set[str]:
        [ev] = [e for e in evals if e.record.common_name == cn and e.record.key.curve == "P-256"]
        return {r.id for r in ev.matched}

    public = {"ec-curve-outside-list", "chrome-p256-root-in-store-device"}
    private = {"ec-curve-outside-list", "chrome-p256-ca-device"}
    assert ids("Amazon Root CA 3") == public
    assert ids("GlobalSign") == public
    # In Apple's store, not in Chrome's.
    assert ids("Trustwave Global ECC P256 Certification Authority") == private
    assert ids("Test P-256 Root CA") == private


def test_every_vm_row_is_looked_up(evals: list[Evaluation]) -> None:
    looked_up = Counter(e.record.in_chrome_root_store for e in evals)
    assert looked_up[None] == 0
    assert looked_up[True] == 72


def test_verdict_counts(evals: list[Evaluation]) -> None:
    assert Counter(e.verdict for e in evals) == {"flag": 4, "note": 158, "not flagged": 116}


def test_developer_id_ca_is_an_intermediate(evals: list[Evaluation]) -> None:
    assert one(evals, "Developer ID Certification Authority").record.role == "intermediate CA"


def test_test_only_capture_matches_full_capture() -> None:
    full = {r["sha1"]: r for r in json.loads((VM / "certificates_all.json").read_text())}
    for row in json.loads((VM / "certificates_test_only.json").read_text()):
        assert full[row["sha1"]] == row


def _sql(text: str) -> str:
    lines = [ln for ln in text.splitlines() if not ln.lstrip().startswith("--")]
    return " ".join(" ".join(lines).split())


def test_fleet_query_matches_shipped_sql() -> None:
    yml = (ROOT / "queries" / "fleet" / "certificates.yml").read_text()
    m = re.search(r"^  query: \|\n((?:    .*\n)+)", yml, re.M)
    assert m, "query block not found"
    assert _sql(m.group(1)) == _sql((ROOT / "queries" / "certificates.sql").read_text())
