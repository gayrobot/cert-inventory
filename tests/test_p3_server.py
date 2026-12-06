"""P3: served chains on loopback, merged into the same report."""

import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest
from cert_inventory.__main__ import main
from cert_inventory.collectors import server
from cert_inventory.rootstore import DEFAULT_SNAPSHOT, Snapshot, load_snapshot
from cert_inventory.rules import Evaluation, evaluate, load_rules

from tests import pki

ROOT = Path(__file__).resolve().parent.parent
RULES = load_rules(ROOT / "rules.toml")


def store_file(tmp: Path, roots: list[pki.Issued]) -> Path:
    path = tmp / "store.json"
    path.write_text(
        json.dumps(
            {
                "source": "test",
                "commit": "0" * 40,
                "fetched": "2026-12-05",
                "anchors": [
                    {
                        "der_b64": base64.b64encode(r.der()).decode(),
                        "sha256": hashlib.sha256(r.der()).hexdigest(),
                    }
                    for r in roots
                ],
            }
        )
    )
    return path


def run(port: int, store: Snapshot) -> tuple[server.HostResult, list[Evaluation]]:
    result = server.collect(server.Target("127.0.0.1", port), store, timeout=5)
    records = [r for ch in result.chains for r in ch.records]
    return result, evaluate(records, RULES)


def by_cn(evals: list[Evaluation]) -> dict[str, Evaluation]:
    return {e.record.common_name: e for e in evals}


def test_p256_chain_with_root_in_store(tmp_path: Path) -> None:
    root, inter, leaf = pki.chain("p256", "P256")
    pair = pki.write_chain(tmp_path, "p256", leaf, [inter])
    store = load_snapshot(store_file(tmp_path, [root]))
    with pki.serve([pair]) as port:
        result, evals = run(port, store)
    assert not result.error
    assert len(result.chains) == 1
    assert result.chains[0].root_status.startswith("root in Chrome Root Store snapshot")
    ev = by_cn(evals)
    root_ev = ev["Test P256 Root CA"]
    assert "root not served" in root_ev.record.location
    assert {r.id for r in root_ev.matched} == {"ec-curve-outside-list", "chrome-p256-ca-served"}
    assert any(t == "Chrome 2027-03-15" for r in root_ev.matched for t in r.tags)
    assert "chrome-p256-ca-served" in {r.id for r in ev["Test P256 Intermediate CA"].matched}
    # The leaf isn't a CA: EC rule only.
    assert {r.id for r in ev["p256.example.test"].matched} == {"ec-curve-outside-list"}
    assert "one chain seen" in " ".join(result.notes)


def test_private_root_is_labelled_and_not_clean(tmp_path: Path) -> None:
    _root, inter, leaf = pki.chain("p384", "P384")
    pair = pki.write_chain(tmp_path, "p384", leaf, [inter])
    store = load_snapshot(store_file(tmp_path, []))
    with pki.serve([pair]) as port:
        result, evals = run(port, store)
    assert result.chains[0].root_status == server.PRIVATE_ROOT
    ev = by_cn(evals)
    assert ev["p384.example.test"].verdict == "not flagged"
    assert ev["Test P384 Intermediate CA"].verdict == "not flagged"
    placeholder = ev["(root not served)"]
    assert placeholder.verdict == "unknown"
    assert server.PRIVATE_ROOT in placeholder.record.problems[0]


def test_dual_certificate_server_shows_both_chains(tmp_path: Path) -> None:
    _er, ei, el = pki.chain("p384", "EC")
    _rr, ri, rl = pki.chain("rsa2048", "RSA")
    pairs = [pki.write_chain(tmp_path, "ec", el, [ei]), pki.write_chain(tmp_path, "rsa", rl, [ri])]
    store = load_snapshot(store_file(tmp_path, []))
    with pki.serve(pairs) as port:
        result, evals = run(port, store)
    probes = {ch.probe for ch in result.chains}
    assert probes == {"TLS 1.2, ECDSA suites", "TLS 1.2, RSA suites"}
    ev = by_cn(evals)
    assert ev["rsa.example.test"].verdict == "note"
    assert ev["ec.example.test"].verdict == "not flagged"


def test_tls13_only_server_reports_one_chain_seen(tmp_path: Path) -> None:
    _r, inter, leaf = pki.chain("p384", "T13")
    pair = pki.write_chain(tmp_path, "t13", leaf, [inter])
    store = load_snapshot(store_file(tmp_path, []))
    with pki.serve([pair], tls13_only=True) as port:
        result, _ = run(port, store)
    assert len(result.chains) == 1
    assert result.chains[0].probe == "default"
    assert any("TLS 1.2 refused" in n for n in result.notes)


def test_out_of_order_and_extra_certificates(tmp_path: Path) -> None:
    root, inter, leaf = pki.chain("p384", "Order")
    stray = pki.issue("Test Stray CA", pki.new_key("p384"))
    pair = pki.write_chain(tmp_path, "order", leaf, [stray, root, inter])
    store = load_snapshot(store_file(tmp_path, []))
    with pki.serve([pair]) as port:
        result, _evals = run(port, store)
    ch = result.chains[0]
    locs = {r.common_name: r.location for r in ch.records}
    assert "path depth 1" in locs["Test Order Intermediate CA"]
    assert "path depth 2" in locs["Test Order Root CA"]
    assert "not in path" in locs["Test Stray CA"]
    # Served self-issued root that isn't an anchor: private, and no placeholder.
    assert ch.root_status == server.PRIVATE_ROOT
    assert "(root not served)" not in locs


def test_cross_signed_intermediate_whose_key_is_an_anchor(tmp_path: Path) -> None:
    anchor_key = pki.new_key("p384")
    anchor = pki.issue("Test New Root CA", anchor_key)  # what the store holds
    old_root = pki.issue("Test Old Root CA", pki.new_key("p384"))
    cross = pki.issue("Test New Root CA", anchor_key, issuer=old_root)  # same name and key
    inter = pki.issue("Test Cross Intermediate CA", pki.new_key("p384"), issuer=anchor)
    leaf = pki.issue("cross.example.test", pki.new_key("p384"), issuer=inter, ca=False)
    pair = pki.write_chain(tmp_path, "cross", leaf, [inter, cross, old_root])
    store = load_snapshot(store_file(tmp_path, [anchor]))
    with pki.serve([pair]) as port:
        result, _ = run(port, store)
    ch = result.chains[0]
    assert ch.root_status.startswith("root in")
    assert any("Chrome may end the path" in n for n in ch.notes)
    cross_rec = next(r for r in ch.records if "path depth 2" in r.location)
    assert "Chrome Root Store anchor" in cross_rec.location


def test_unparseable_certificate_becomes_a_row(tmp_path: Path) -> None:
    store = load_snapshot(store_file(tmp_path, []))
    ch = server.build_chain(server.Target("example.test", 443), "default", [b"\x30\x03junk"], store)
    assert ch.records[0].key.family == "unknown"
    assert evaluate(ch.records, RULES)[0].verdict == "unknown"


def test_unreachable_host_is_an_error_and_exit_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with pki.serve([]) as port:
        pass  # closed again: nothing listens on this port now
    code = main(["server", f"127.0.0.1:{port}", "--root-store", str(store_file(tmp_path, []))])
    assert code == 1
    assert "couldn't connect" in capsys.readouterr().out


def test_merged_report_device_and_server(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root, inter, leaf = pki.chain("p256", "Merge")
    pair = pki.write_chain(tmp_path, "merge", leaf, [inter])
    store = store_file(tmp_path, [root])
    fixture = ROOT / "tests" / "fixtures" / "osquery" / "macos_sample.json"
    with pki.serve([pair]) as port:
        code = main(
            ["osquery", str(fixture), "--server", f"127.0.0.1:{port}", "--root-store", str(store)]
        )
    out = capsys.readouterr().out
    assert code == 0
    assert "Test P-256 Root CA" in out  # device
    assert "Test Merge Root CA" in out  # served chain's root, from the store
    assert "Served chains" in out
    assert "Chrome 2027-03-15" in out


@pytest.mark.parametrize(
    ("arg", "host", "port"),
    [
        ("example.test", "example.test", 443),
        ("example.test:8443", "example.test", 8443),
        ("127.0.0.1:4433", "127.0.0.1", 4433),
        ("[::1]:4433", "::1", 4433),
        ("[::1]", "::1", 443),
        ("::1", "::1", 443),
    ],
)
def test_parse_target(arg: str, host: str, port: int) -> None:
    assert server.parse_target(arg) == server.Target(host, port)


@pytest.mark.parametrize(
    "arg", ["", "exa mple.test", "example.test:0", "example.test:99999", "a;b", "-x.test", "::1:x"]
)
def test_parse_target_refuses(arg: str) -> None:
    with pytest.raises(server.TargetError):
        server.parse_target(arg)


def test_shipped_snapshot_loads() -> None:
    snap = load_snapshot(DEFAULT_SNAPSHOT)
    assert len(snap.anchors) == 95
    assert len(snap.commit) == 40
    assert snap.fetched == "2026-12-05"


def test_device_path_does_not_import_cryptography() -> None:
    code = (
        "import sys; sys.path.insert(0, sys.argv[1]); import cert_inventory.__main__; "
        "assert 'cryptography' not in sys.modules, 'cryptography imported'"
    )
    subprocess.run([sys.executable, "-I", "-c", code, str(ROOT)], check=True)
