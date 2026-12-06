"""P1 done-when, end to end: fixture JSON in, verdicts and report out."""

import json
import re
from pathlib import Path

import pytest
from cert_inventory.__main__ import main
from cert_inventory.collectors import osquery
from cert_inventory.report import render_table, to_json
from cert_inventory.rules import Evaluation, evaluate, load_rules
from cert_inventory.storeindex import annotate, load_index

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures" / "osquery"
RULES = ROOT / "rules.toml"


@pytest.fixture
def evals() -> dict[str, Evaluation]:
    records = osquery.load(FIXTURES / "macos_sample.json", host="vm")
    evaluated = evaluate(annotate(records, load_index()), load_rules(RULES))
    return {e.record.common_name: e for e in evaluated}


def ids(ev: Evaluation) -> set[str]:
    return {r.id for r in ev.matched}


def test_p256_ca_is_flagged_twice(evals: dict[str, Evaluation]) -> None:
    ev = evals["Test P-256 Root CA"]
    assert ev.verdict == "flag"
    assert ids(ev) == {"ec-curve-outside-list", "chrome-p256-ca-device"}
    assert ev.record.role == "root CA"


def test_p384_ca_is_not_flagged(evals: dict[str, Evaluation]) -> None:
    ev = evals["Test P-384 Root CA"]
    assert ev.verdict == "not flagged"
    assert not ev.matched
    assert not ev.unknown


def test_rsa_2048_device_gets_a_note(evals: dict[str, Evaluation]) -> None:
    ev = evals["device01.example.test"]
    assert ev.verdict == "note"
    assert ids(ev) == {"rsa-below-3072"}


def test_bare_ec_size_is_unknown(evals: dict[str, Evaluation]) -> None:
    ev = evals["Test Odd Curve CA"]
    assert ev.verdict == "unknown"
    assert "ec-curve-outside-list" in {r.id for r in ev.unknown}
    assert ev.record.problems


def test_unrecognised_algorithm_is_unknown(evals: dict[str, Evaluation]) -> None:
    ev = evals["Test Unknown Algorithm"]
    assert ev.verdict == "unknown"
    assert not ev.matched
    assert any("unrecognised key algorithm" in p for p in ev.record.problems)


def test_ed25519_is_flagged(evals: dict[str, Evaluation]) -> None:
    assert ids(evals["Test Ed25519 Signer"]) == {"eddsa"}


def test_rsa_4096_root_is_not_flagged(evals: dict[str, Evaluation]) -> None:
    assert evals["Apple Platform TLS RSA Root CA - G1"].verdict == "not flagged"


def test_served_chain_rule_is_inert_for_device_records(evals: dict[str, Evaluation]) -> None:
    for ev in evals.values():
        assert "chrome-p256-ca-served" not in ids(ev)
        assert "chrome-p256-ca-served" not in {r.id for r in ev.unknown}


def test_one_command_table(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["osquery", str(FIXTURES / "macos_sample.json")]) == 0
    out = capsys.readouterr().out
    assert "Test P-256 Root CA" in out
    assert "Chrome: post silent on roots not in its store" in out
    assert "Needs review:" in out
    assert "7 certificates: 2 flag, 2 unknown, 1 note, 2 not flagged" in out


def test_one_command_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["osquery", "--json", str(FIXTURES / "macos_sample.json")]) == 0
    data = json.loads(capsys.readouterr().out)
    verdicts = {c["common_name"]: c["verdict"] for c in data["certificates"]}
    assert verdicts["Test P-384 Root CA"] == "not flagged"


def test_hostile_names_are_cleaned_in_table() -> None:
    records = osquery.load(FIXTURES / "hostile_names.json")
    out = render_table(evaluate(records, load_rules(RULES)))
    assert "\x1b" not in out
    assert "\x9b" not in out
    assert "\u202e" not in out
    assert "\u200b" not in out
    assert "\r" not in out
    assert "\x00" not in out
    assert "\x7f" not in out
    # The injected "fake line" must not start a line of its own.
    assert not any(line.startswith("fake line") for line in out.splitlines())


def test_hostile_names_are_escaped_in_json() -> None:
    records = osquery.load(FIXTURES / "hostile_names.json")
    out = to_json(evaluate(records, load_rules(RULES)))
    assert all(0x20 <= ord(c) < 0x7F or c == "\n" for c in out)
    # Raw value survives in the data, escaped.
    assert json.loads(out)["certificates"][0]["common_name"].startswith("evil\x1b]0;")


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("not json", "not readable as JSON"),
        ('{"a": 1}', "expected a JSON list"),
        ("[1, 2]", "row 0 is not an object"),
    ],
)
def test_bad_input_exits_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], content: str, message: str
) -> None:
    f = tmp_path / "bad.json"
    f.write_text(content)
    assert main(["osquery", str(f)]) == 2
    assert message in capsys.readouterr().err


def test_missing_fields_fail_closed() -> None:
    rec = osquery.row_to_record({"common_name": "x"}, "h")
    assert rec.key.family == "unknown"
    assert rec.is_ca is None
    assert rec.expires is None
    ev = evaluate([rec], load_rules(RULES))[0]
    assert ev.verdict == "unknown"


def test_non_string_values_do_not_crash() -> None:
    rec = osquery.row_to_record(
        {"key_algorithm": ["rsa"], "key_strength": {"x": 1}, "ca": 1, "not_valid_after": 1e300},
        "h",
    )
    assert rec.key.family == "unknown"
    assert rec.is_ca is True
    assert rec.expires is None


BANNED = re.compile(r"\b(pass(es|ed|ing)?|ok|okay|safe|compliant|vulnerable|broken|secure)\b", re.I)


URL = re.compile(r"https?://\S+")


def test_vocabulary_in_rules_and_report() -> None:
    rules = load_rules(RULES)
    for r in rules:
        assert not BANNED.search(r.label), r.label
    records = osquery.load(FIXTURES / "macos_sample.json")
    evals = evaluate(records, rules)
    # URLs are excluded: the Chrome post's slug contains a banned word.
    assert not BANNED.search(URL.sub("", render_table(evals)))
    assert not BANNED.search(URL.sub("", to_json(evals)))
