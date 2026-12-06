"""Regression tests for the input-handling security review before P4."""

import json
import socket
from pathlib import Path
from typing import Any

import pytest
from cert_inventory.__main__ import main
from cert_inventory.collectors import osquery, server
from cert_inventory.normalize import normalize_key
from cert_inventory.report import render_table
from cert_inventory.rootstore import Snapshot
from cert_inventory.rules import RulesError, evaluate, load_rules, parse_rules
from cert_inventory.sanitize import clean, pad, width

from tests.conftest import OutboundNetworkError

ROOT = Path(__file__).resolve().parent.parent
RULES = load_rules(ROOT / "rules.toml")


def _row(cn: str) -> dict[str, str]:
    return {
        "common_name": cn,
        "issuer": "/CN=x",
        "key_algorithm": "id-ecPublicKey",
        "key_strength": "secp384r1",
        "ca": "1",
        "self_signed": "1",
        "not_valid_after": "2111872003",
        "key_usage": "CRL Sign, Key Cert Sign",
    }


# 1. A lone surrogate must not abort the report.
def test_lone_surrogate_is_dropped_and_report_prints(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert clean("x\ud800y") == "xy"
    f = tmp_path / "s.json"
    f.write_text(json.dumps([_row("x\ud800y")]))
    assert main(["osquery", str(f)]) == 0
    assert "xy" in capsys.readouterr().out


# 2. Rule curve names are validated.
@pytest.mark.parametrize("curve", ["p-256", "P256", "secp256r1", "brainpool"])
def test_unknown_curve_names_in_rules_are_refused(curve: str) -> None:
    data: dict[str, Any] = {
        "rule": [
            {
                "id": "r",
                "label": "l",
                "severity": "flag",
                "source": "s",
                "page": "p",
                "match": {"key_family": ["ec"], "curve_in": [curve]},
            }
        ]
    }
    with pytest.raises(RulesError):
        parse_rules(data)


@pytest.mark.parametrize("rule_id", ["Upper", "has space", "esc\x1b[31m", "-lead", ""])
def test_rule_ids_are_restricted(rule_id: str) -> None:
    data: dict[str, Any] = {
        "rule": [
            {
                "id": rule_id,
                "label": "l",
                "severity": "flag",
                "source": "s",
                "page": "p",
                "match": {"key_family": ["ec"]},
            }
        ]
    }
    with pytest.raises(RulesError):
        parse_rules(data)


def test_brainpool_rule_on_unnamed_256_bit_key_is_unknown() -> None:
    from cert_inventory.rules import evaluate_rule

    rule = parse_rules(
        {
            "rule": [
                {
                    "id": "bp",
                    "label": "l",
                    "severity": "flag",
                    "source": "s",
                    "page": "p",
                    "match": {"key_family": ["ec"], "curve_in": ["brainpoolP256r1"]},
                }
            ]
        }
    )[0]
    rec = osquery.row_to_record({**_row("x"), "key_strength": "256"}, "h")
    assert evaluate_rule(rule, rec) is None


# 3 and 7. Target parsing.
@pytest.mark.parametrize(
    "arg", ["a" * 70, "a" * 24 + "-", "127.1", "0x7f.1", "2130706433", "a..b", "a.b.123"]
)
def test_bad_targets_are_refused_quickly(arg: str) -> None:
    with pytest.raises(server.TargetError):
        server.parse_target(arg)


def test_long_valid_hostname_is_accepted() -> None:
    name = ".".join(["a" * 63] * 3) + ".test"
    assert server.parse_target(name).host == name


def test_later_probe_failure_keeps_the_chain(monkeypatch: pytest.MonkeyPatch) -> None:
    from tests import pki

    _r, inter, leaf = pki.chain("p384", "Later")
    calls = {"n": 0}

    def fake_fetch(target: server.Target, ciphers: str | None, timeout: float) -> list[bytes]:
        calls["n"] += 1
        if calls["n"] == 1:
            return [leaf.der(), inter.der()]
        raise ConnectionResetError

    monkeypatch.setattr(server, "fetch_chain", fake_fetch)
    store = Snapshot("t", "0" * 40, "2026-12-05", ())
    result = server.collect(server.Target("example.test", 443), store)
    assert not result.error
    assert len(result.chains) == 1
    assert calls["n"] == 3
    assert any("couldn't connect (ConnectionResetError)" in n for n in result.notes)


def test_name_error_on_first_probe_is_a_host_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_fetch(target: server.Target, ciphers: str | None, timeout: float) -> list[bytes]:
        raise UnicodeError("label too long")

    monkeypatch.setattr(server, "fetch_chain", fake_fetch)
    store = Snapshot("t", "0" * 40, "2026-12-05", ())
    result = server.collect(server.Target("example.test", 443), store)
    assert result.error.startswith("couldn't connect")


# 4. Invisible, blank and wide characters.
@pytest.mark.parametrize(
    "bad",
    [
        "\U000e0041\U000e0042",  # tag characters
        "\u00ad",  # soft hyphen
        "\u206a\u206f",
        "\ufff9\ufffb",
        "\u180e",
        "\u3164\uffa0\u115f\u2800",  # blank-looking letters
        "\ue000",  # private use
        "\U0010fffe",  # noncharacter / unassigned
    ],
)
def test_invisible_and_blank_characters_are_dropped(bad: str) -> None:
    assert clean(f"a{bad}b") == "ab"


def test_combining_mark_floods_are_capped() -> None:
    out = clean("e" + "\u0301" * 50 + "x")
    assert out == "e\u0301\u0301x"


def test_wide_characters_pad_by_display_width() -> None:
    wide = "\uff21" * 36  # fullwidth A
    cut = clean(wide, 36)
    assert width(cut) <= 36
    assert width(pad(cut, 36)) == 36


def test_table_rows_stay_within_budget_with_wide_names() -> None:
    records = [osquery.row_to_record(_row("\uff21" * 60), "h")]
    lines = render_table(evaluate(records, RULES)).splitlines()
    header, row = lines[0], lines[2]
    assert width(row) <= width(header) + 2


# 5. Crafted osquery files.
@pytest.mark.parametrize(
    "content",
    ["[" + "1" * 5000 + "]", "[" * 200_000 + "]" * 200_000],
)
def test_crafted_json_is_an_input_error(tmp_path: Path, content: str) -> None:
    f = tmp_path / "c.json"
    f.write_text(content)
    with pytest.raises(osquery.InputError):
        osquery.load(f)


def test_oversized_file_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(osquery, "MAX_BYTES", 10)
    f = tmp_path / "big.json"
    f.write_text("[" + " " * 20 + "]")
    with pytest.raises(osquery.InputError, match="larger than"):
        osquery.load(f)


# 6. The test network guard covers DNS and sendto.
def test_dns_lookup_is_refused() -> None:
    with pytest.raises(OutboundNetworkError):
        socket.getaddrinfo("example.com", 443)
    with pytest.raises(OutboundNetworkError):
        socket.gethostbyname("example.com")


def test_loopback_lookup_is_allowed() -> None:
    assert socket.getaddrinfo("127.0.0.1", 443)


def test_udp_sendto_is_refused() -> None:
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s,
        pytest.raises(OutboundNetworkError),
    ):
        s.sendto(b"x", ("192.0.2.1", 53))


# 8. Nits.
def test_rsa_size_zero_is_unknown() -> None:
    key = normalize_key("rsaEncryption", "0")
    assert key.bits is None
    assert key.problem


@pytest.mark.parametrize("value", ["inf", "0", "-1", "301", "nan"])
def test_bad_timeout_is_refused(value: str) -> None:
    with pytest.raises(SystemExit):
        main(["server", "example.test", "--timeout", value])


def test_snapshot_records_input_hashes() -> None:
    data = json.loads((ROOT / "data" / "chrome_root_store.json").read_text())
    assert set(data["inputs_sha256"]) == {"root_store.textproto", "root_store.certs"}


def test_no_chain_returned_is_empty_list(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeTLS:
        def __enter__(self) -> "FakeTLS":
            return self

        def __exit__(self, *a: object) -> None:
            return None

        def get_unverified_chain(self) -> None:
            return None

    class FakeCtx:
        def wrap_socket(self, raw: object, server_hostname: str | None) -> FakeTLS:
            return FakeTLS()

    class FakeRaw(FakeTLS):
        pass

    monkeypatch.setattr(server, "_context", lambda ciphers: FakeCtx())
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: FakeRaw())
    assert server.fetch_chain(server.Target("example.test", 443), None, 1) == []


# 9. Audit follow-ups (2026-12-06).
@pytest.mark.parametrize("mark", ["⃝", "҉", "์", "็"])
def test_marks_with_combining_class_zero_are_capped(mark: str) -> None:
    out = clean("e" + mark * 50 + "x")
    assert out == "e" + mark * 2 + "x"
    assert width("e" + mark) == 1


@pytest.mark.parametrize("mark", ["͏", "️", "︀", "᠋", "᠏", "឴", "\U000e0100"])
def test_default_ignorable_marks_are_dropped(mark: str) -> None:
    assert clean(f"a{mark}b") == "ab"


def test_mark_flood_row_stays_within_budget() -> None:
    rec = osquery.row_to_record(_row("A" + "์" * 60), "h")
    lines = render_table(evaluate([rec], RULES)).splitlines()
    header = next(line for line in lines if line.startswith("verdict"))
    row = next(line for line in lines if "A์" in line)
    assert width(row) <= width(header) + 2


@pytest.mark.parametrize(
    ("kind", "suffix", "content"),
    [("osquery", ".json", "{}"), ("files", ".pem", "-----BEGIN CERTIFICATE-----\ngarbage\n")],
)
def test_input_error_file_name_is_cleaned_on_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], kind: str, suffix: str, content: str
) -> None:
    path = tmp_path / f"x\x1b[2J\nforged 0 flag{suffix}"
    path.write_text(content)
    assert main([kind, str(path)]) == 2
    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert err.count("\n") == 1 and err.endswith("\n")
    assert "forged 0 flag" in err


def test_same_leaf_with_different_intermediates_keeps_both_chains(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tests import pki

    _r, inter, leaf = pki.chain("p384", "Same")
    p256_ca = pki.issue("Test Extra P256 CA", pki.new_key("p256"))

    def fake_fetch(target: server.Target, ciphers: str | None, timeout: float) -> list[bytes]:
        if ciphers is None:  # default probe
            return [leaf.der(), inter.der(), p256_ca.der()]
        if "ECDSA" in ciphers:
            return [leaf.der(), inter.der()]
        raise ConnectionResetError

    monkeypatch.setattr(server, "fetch_chain", fake_fetch)
    store = Snapshot("t", "0" * 40, "2026-12-05", ())
    result = server.collect(server.Target("example.test", 443), store)
    assert len(result.chains) == 2
    assert any("same leaf as an earlier probe, different chain" in n for n in result.notes)
    evals = evaluate([r for ch in result.chains for r in ch.records], RULES)
    extra = [e for e in evals if e.record.common_name == "Test Extra P256 CA"]
    assert extra and "chrome-p256-ca-served" in {r.id for r in extra[0].matched}
