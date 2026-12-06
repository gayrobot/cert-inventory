"""Command line.

    python3 -m cert_inventory osquery FILE... [--server HOST]...
    python3 -m cert_inventory server HOST... [--osquery FILE]...

Both produce one report. The device collector needs only the standard library
(Python 3.11+). The server collector needs Python 3.13 and `cryptography`,
and is imported only when a host is named.
"""

import argparse
import sys
from pathlib import Path
from typing import Any

from cert_inventory.collectors import osquery
from cert_inventory.record import Record
from cert_inventory.report import render_table, to_json
from cert_inventory.rules import RulesError, evaluate, load_rules
from cert_inventory.storeindex import DEFAULT_SNAPSHOT, StoreIndexError, annotate, load_index

DEFAULT_RULES = Path(__file__).resolve().parent.parent / "rules.toml"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python3 -m cert_inventory",
        description="Read-only certificate inventory. Changes nothing; contacts only "
        "hosts named on the command line.",
    )
    sub = p.add_subparsers(dest="collector", required=True)

    oq = sub.add_parser(
        "osquery", help="saved `osqueryi --json` output of queries/certificates.sql"
    )
    oq.add_argument("files", nargs="+", type=Path, help="one JSON file per host")
    oq.add_argument(
        "--server",
        action="append",
        default=[],
        metavar="HOST[:PORT]",
        help="also inspect this server's TLS chains (repeatable)",
    )

    sv = sub.add_parser("server", help="TLS chains served by the hosts you name")
    sv.add_argument("targets", nargs="+", metavar="HOST[:PORT]", help="port defaults to 443")
    sv.add_argument(
        "--osquery",
        action="append",
        default=[],
        type=Path,
        metavar="FILE",
        help="also read this saved osquery output (repeatable)",
    )

    for sp in (oq, sv):
        sp.add_argument(
            "--host", default=None, help="host label for osquery files without a hostname column"
        )
        sp.add_argument("--rules", type=Path, default=DEFAULT_RULES, help="rules file")
        sp.add_argument(
            "--root-store",
            type=Path,
            default=None,
            help="Chrome Root Store snapshot (default: data/chrome_root_store.json)",
        )
        sp.add_argument("--timeout", type=_timeout, default=10.0, help="seconds per handshake")
        sp.add_argument("--json", action="store_true", help="JSON instead of a table")
    return p


def _servers(
    targets: list[str], root_store: Path | None, timeout: float
) -> tuple[list[Record], list[dict[str, Any]], bool]:
    if sys.version_info < (3, 13):
        raise RuntimeError("the server collector needs Python 3.13 or later")
    try:
        from cert_inventory.collectors import server
        from cert_inventory.rootstore import load_snapshot
    except ImportError as exc:
        raise RuntimeError(f"the server collector needs `cryptography` ({exc})") from exc

    parsed = [server.parse_target(t) for t in targets]
    store = load_snapshot(root_store or DEFAULT_SNAPSHOT)
    records: list[Record] = []
    summaries: list[dict[str, Any]] = []
    failed = False
    for target in parsed:
        result = server.collect(target, store, timeout=timeout)
        failed = failed or bool(result.error)
        for ch in result.chains:
            records.extend(ch.records)
        summaries.append(
            {
                "host": target.label,
                "error": result.error,
                "notes": result.notes,
                "chains": [
                    {
                        "probe": ch.probe,
                        "certificates": len(ch.records),
                        "root_status": ch.root_status,
                        "notes": ch.notes,
                    }
                    for ch in result.chains
                ],
            }
        )
    return records, summaries, failed


def _timeout(value: str) -> float:
    t = float(value)
    if not 0 < t <= 300:
        raise argparse.ArgumentTypeError("timeout must be between 0 and 300 seconds")
    return t


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        # A name the terminal can't encode must not abort the whole report.
        sys.stdout.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    try:
        rules = load_rules(args.rules)
    except RulesError as exc:
        print(f"rules: {exc}", file=sys.stderr)
        return 2

    try:
        index = load_index(args.root_store or DEFAULT_SNAPSHOT)
    except StoreIndexError as exc:
        print(f"root store: {exc}", file=sys.stderr)
        return 2

    files: list[Path] = args.files if args.collector == "osquery" else args.osquery
    targets: list[str] = args.targets if args.collector == "server" else args.server

    records: list[Record] = []
    for path in files:
        try:
            records.extend(osquery.load(path, host=args.host or path.stem))
        except osquery.InputError as exc:
            print(f"input: {exc}", file=sys.stderr)
            return 2

    summaries: list[dict[str, Any]] | None = None
    failed = False
    if targets:
        try:
            served, summaries, failed = _servers(targets, args.root_store, args.timeout)
        except (RuntimeError, ValueError) as exc:
            print(f"server: {exc}", file=sys.stderr)
            return 2
        records.extend(served)

    evals = evaluate(annotate(records, index), rules)
    sys.stdout.write(to_json(evals, summaries) if args.json else render_table(evals, summaries))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
