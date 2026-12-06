"""The in_chrome_root_store matcher and the stdlib snapshot index behind it."""

import base64
import dataclasses
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from cert_inventory.__main__ import main
from cert_inventory.normalize import KeyInfo
from cert_inventory.record import Record
from cert_inventory.rules import RulesError, evaluate_rule, parse_rules
from cert_inventory.storeindex import DEFAULT_SNAPSHOT, StoreIndexError, annotate, load_index

ROOT = Path(__file__).resolve().parent.parent
SNAP = json.loads(DEFAULT_SNAPSHOT.read_text(encoding="utf-8"))
AMAZON_3_SHA1 = next(
    hashlib.sha1(base64.b64decode(a["der_b64"]), usedforsecurity=False).hexdigest()
    for a in SNAP["anchors"]
    if a["subject"].startswith("CN=Amazon Root CA 3,")
)


def rec(fingerprint: str, in_store: bool | None = None) -> Record:
    return Record(
        collector="osquery",
        source_kind="device-keychain",
        host="h",
        location="/Library/Keychains/System.keychain",
        common_name="c",
        issuer="i",
        is_ca=True,
        self_signed=True,
        key=KeyInfo("ec", "P-256", 256),
        key_algorithm_raw="",
        key_parameter_raw="",
        signing_algorithm="",
        key_usage="",
        expires=None,
        fingerprint=fingerprint,
        role="root CA",
        in_chrome_root_store=in_store,
    )


def rule(want: Any) -> dict[str, Any]:
    return {
        "rule": [
            {
                "id": "r",
                "label": "l",
                "severity": "flag",
                "source": "s",
                "page": "p",
                "match": {"key_family": ["ec"], "in_chrome_root_store": want},
            }
        ]
    }


def test_index_has_every_anchor() -> None:
    index = load_index()
    assert len(index.sha1) == len(SNAP["anchors"]) == 95
    assert AMAZON_3_SHA1 in index.sha1


@pytest.mark.parametrize(
    ("fingerprint", "expected"),
    [
        (AMAZON_3_SHA1, True),
        (AMAZON_3_SHA1.upper(), True),
        (":".join(AMAZON_3_SHA1[i : i + 2] for i in range(0, 40, 2)), True),
        ("0" * 40, False),
        ("", None),
        ("not-a-fingerprint", None),
        ("0" * 64, None),  # a SHA-256 is not looked up as if it were a SHA-1
    ],
)
def test_contains(fingerprint: str, expected: bool | None) -> None:
    assert load_index().contains(fingerprint) is expected


@pytest.mark.parametrize(
    ("in_store", "want", "expected"),
    [
        (True, True, True),
        (False, True, False),
        (True, False, False),
        (False, False, True),
        (None, True, None),
        (None, False, None),
    ],
)
def test_matcher_is_three_valued(in_store: bool | None, want: bool, expected: bool | None) -> None:
    assert evaluate_rule(parse_rules(rule(want))[0], rec("", in_store)) is expected


@pytest.mark.parametrize("bad", ["yes", 1, ["true"]])
def test_matcher_value_must_be_boolean(bad: Any) -> None:
    with pytest.raises(RulesError):
        parse_rules(rule(bad))


def test_annotate_sets_the_field() -> None:
    out = annotate([rec(AMAZON_3_SHA1), rec("0" * 40), rec("")], load_index())
    assert [r.in_chrome_root_store for r in out] == [True, False, None]


def test_no_fingerprint_makes_both_device_p256_rules_unknown() -> None:
    from cert_inventory.rules import evaluate, load_rules

    rules = load_rules(ROOT / "rules.toml")
    [ev] = evaluate(annotate([rec("")], load_index()), rules)
    unknown = {r.id for r in ev.unknown}
    assert {"chrome-p256-root-in-store-device", "chrome-p256-ca-device"} <= unknown
    # Still flagged by the curve rule; never "not flagged".
    assert ev.verdict == "flag"


def write_snapshot(tmp_path: Path, anchors: list[dict[str, Any]]) -> Path:
    path = tmp_path / "snap.json"
    path.write_text(json.dumps({**SNAP, "anchors": anchors}), encoding="utf-8")
    return path


def test_tampered_anchor_is_refused(tmp_path: Path) -> None:
    anchor = dict(SNAP["anchors"][0])
    anchor["sha256"] = "0" * 64
    with pytest.raises(StoreIndexError, match="doesn't match its sha256"):
        load_index(write_snapshot(tmp_path, [anchor]))


@pytest.mark.parametrize(
    "anchors",
    [[{"der_b64": "%%%", "sha256": "0" * 64}], [{"sha256": "0" * 64}], ["x"]],
)
def test_malformed_snapshot_is_refused(tmp_path: Path, anchors: list[dict[str, Any]]) -> None:
    with pytest.raises(StoreIndexError):
        load_index(write_snapshot(tmp_path, anchors))


def test_cli_refuses_a_bad_snapshot(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    fixture = ROOT / "tests" / "fixtures" / "vm" / "certificates_test_only.json"
    code = main(["osquery", str(fixture), "--root-store", str(tmp_path / "missing.json")])
    assert code == 2
    assert "root store:" in capsys.readouterr().err


def test_device_run_does_not_import_cryptography() -> None:
    fixture = ROOT / "tests" / "fixtures" / "vm" / "certificates_all.json"
    code = (
        "import sys, io, contextlib; sys.path.insert(0, sys.argv[1]); "
        "from cert_inventory.__main__ import main; "
        "out = io.StringIO()\n"
        "with contextlib.redirect_stdout(out): rc = main(['osquery', sys.argv[2], '--json'])\n"
        "assert rc == 0, rc\n"
        "assert 'cryptography' not in sys.modules, 'cryptography imported'\n"
        "assert 'chrome-p256-root-in-store-device' in out.getvalue()"
    )
    subprocess.run([sys.executable, "-I", "-c", code, str(ROOT), str(fixture)], check=True)


def test_record_default_is_not_looked_up() -> None:
    fields = {f.name: f.default for f in dataclasses.fields(Record)}
    assert fields["in_chrome_root_store"] is None
