from typing import Any

import pytest
from cert_inventory.normalize import KeyInfo
from cert_inventory.record import Record
from cert_inventory.rules import RulesError, evaluate_rule, parse_rules

BASE: dict[str, Any] = {
    "id": "r",
    "label": "l",
    "severity": "flag",
    "source": "s",
    "page": "1",
    "match": {"key_family": ["ec"]},
}


def rules_with(**changes: Any) -> dict[str, Any]:
    return {"rule": [{**BASE, **changes}]}


def test_minimal_rule_loads() -> None:
    assert parse_rules(rules_with())[0].id == "r"


@pytest.mark.parametrize(
    "data",
    [
        {},
        {"rule": []},
        {"rule": [BASE], "extra": 1},
        rules_with(severity="warn"),
        rules_with(match={}),
        rules_with(match={"key_famly": ["ec"]}),
        rules_with(match={"key_family": ["elliptic"]}),
        rules_with(match={"rsa_bits_below": "3072"}),
        rules_with(match={"rsa_bits_below": True}),
        rules_with(match={"is_ca": "yes"}),
        rules_with(match={"source_kind": ["laptop"]}),
        rules_with(colour="red"),
        rules_with(label=""),
        rules_with(tags="one"),
        {"rule": [BASE, BASE]},
    ],
)
def test_malformed_rules_are_refused(data: dict[str, Any]) -> None:
    with pytest.raises(RulesError):
        parse_rules(data)


def rec(key: KeyInfo, is_ca: bool | None = True) -> Record:
    return Record(
        collector="t",
        source_kind="device-keychain",
        host="h",
        location="",
        common_name="",
        issuer="",
        is_ca=is_ca,
        self_signed=True,
        key=key,
        key_algorithm_raw="",
        key_parameter_raw="",
        signing_algorithm="",
        key_usage="",
        expires=None,
        fingerprint="",
        role="unknown",
    )


NOT_LISTED = parse_rules(
    rules_with(match={"key_family": ["ec"], "curve_not_in": ["P-384", "P-521"]})
)[0]
P256_CA = parse_rules(
    rules_with(match={"key_family": ["ec"], "curve_in": ["P-256"], "is_ca": True})
)[0]


@pytest.mark.parametrize(
    ("key", "not_listed", "p256"),
    [
        (KeyInfo("ec", "P-256", 256), True, True),
        (KeyInfo("ec", "P-384", 384), False, False),
        (KeyInfo("ec", "brainpoolP384r1", 384), True, False),
        (KeyInfo("ec", None, 256), True, None),
        (KeyInfo("ec", None, 384), None, False),
        (KeyInfo("ec", None, None), None, None),
        (KeyInfo("rsa", None, 2048), False, False),
        (KeyInfo("unknown"), None, None),
    ],
)
def test_three_valued_curve_matching(
    key: KeyInfo, not_listed: bool | None, p256: bool | None
) -> None:
    assert evaluate_rule(NOT_LISTED, rec(key)) is not_listed
    assert evaluate_rule(P256_CA, rec(key)) is p256


def test_unknown_ca_flag_makes_ca_rule_unknown() -> None:
    assert evaluate_rule(P256_CA, rec(KeyInfo("ec", "P-256", 256), is_ca=None)) is None


def test_known_non_ca_overrides_unknown() -> None:
    # A definite "no" on one matcher wins over "unknown" on another.
    assert evaluate_rule(P256_CA, rec(KeyInfo("ec", None, None), is_ca=False)) is False


def test_shipped_advisory_rules_cite_a_pdf_page() -> None:
    import re
    from pathlib import Path

    from cert_inventory.rules import load_rules

    rules = load_rules(Path(__file__).resolve().parent.parent / "rules.toml")
    advisory = [r for r in rules if r.source.startswith("NSA PP-26-4956")]
    assert {r.id for r in advisory} == {"ec-curve-outside-list", "eddsa", "dsa", "rsa-below-3072"}
    for r in advisory:
        # PDF pages 1-7, e.g. "1" or "7; 2".
        assert re.fullmatch(r"[1-7](; [1-7])*", r.page), (r.id, r.page)
    by_id = {r.id: r for r in rules}
    assert by_id["ec-curve-outside-list"].match["curve_not_in"] == ["P-384", "P-521"]
    assert by_id["rsa-below-3072"].severity == "note"
    assert by_id["rsa-below-3072"].match["rsa_bits_below"] == 3072
    # The note says why it is a note.
    assert by_id["rsa-below-3072"].tags == (
        "below CNSA 1.0 minimum (p. 7)",
        "not an advisory example (p. 1)",
        "2K may be required for legacy (p. 2, fn. 3)",
    )
