"""Command line.

    python3 -m cert_inventory files FILE... [--osquery FILE]... [--server HOST]...
    python3 -m cert_inventory osquery FILE... [--files FILE]... [--server HOST]...
    python3 -m cert_inventory server HOST... [--files FILE]... [--osquery FILE]...

Every form produces one report. The osquery collector needs only the standard
library (Python 3.11+). The files collector needs `cryptography`; the server
collector needs it and Python 3.13. Each is imported only when used.
"""

import argparse
import sys
from pathlib import Path
from typing import Any

from cert_inventory.collectors import osquery
from cert_inventory.record import Record
from cert_inventory.report import render_table, to_json
from cert_inventory.rules import RulesError, evaluate, load_rules
from cert_inventory.sanitize import clean
from cert_inventory.storeindex import (
    DEFAULT_SNAPSHOT,
    SnapshotData,
    StoreIndexError,
    annotate,
    load_index,
    read_snapshot,
)

DEFAULT_RULES = Path(__file__).resolve().parent.parent / "rules.toml"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python3 -m cert_inventory",
        description="Read-only certificate inventory. Changes nothing; contacts only "
        "hosts named on the command line.",
    )
    sub = p.add_subparsers(dest="collector", required=True)

    fl = sub.add_parser("files", help="certificate files: PEM (one or many) or DER")
    fl.add_argument(
        "files", nargs="+", type=Path, metavar="FILE", help="one file per host, or per store"
    )

    oq = sub.add_parser(
        "osquery", help="saved `osqueryi --json` output of queries/certificates.sql"
    )
    oq.add_argument("osquery", nargs="+", type=Path, metavar="FILE", help="one JSON file per host")

    sv = sub.add_parser("server", help="TLS chains served by the hosts you name")
    sv.add_argument("server", nargs="+", metavar="HOST[:PORT]", help="port defaults to 443")

    # Each form takes the other two inputs as repeatable options.
    extra = {
        "files": (Path, "FILE", "also read this certificate file (repeatable)"),
        "osquery": (Path, "FILE", "also read this saved osquery output (repeatable)"),
        "server": (str, "HOST[:PORT]", "also inspect this server's TLS chains (repeatable)"),
    }
    for name, sp in (("files", fl), ("osquery", oq), ("server", sv)):
        for other, (kind, metavar, help_text) in extra.items():
            if other != name:
                sp.add_argument(
                    f"--{other}",
                    dest=other,
                    action="append",
                    default=[],
                    type=kind,
                    metavar=metavar,
                    help=help_text,
                )

    for sp in (fl, oq, sv):
        sp.add_argument(
            "--host",
            default=None,
            help="host label for input files (default: the file name; an osquery "
            "hostname column wins)",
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
    targets: list[str], snap: SnapshotData, timeout: float
) -> tuple[list[Record], list[dict[str, Any]], bool]:
    if sys.version_info < (3, 13):
        raise RuntimeError("the server collector needs Python 3.13 or later")
    try:
        from cert_inventory.collectors import server
        from cert_inventory.rootstore import load_snapshot
    except ImportError as exc:
        raise RuntimeError(f"the server collector needs `cryptography` ({exc})") from exc

    parsed = [server.parse_target(t) for t in targets]
    # The same bytes the index was built from: the file is read once.
    store = load_snapshot(snap=snap)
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


def _err(exc: BaseException) -> str:
    # Error text can carry a file name chosen by whoever wrote the input
    # (a glob over a directory of exports), so it is cleaned like any name.
    return clean(str(exc), 400)


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        # A name the terminal can't encode must not abort the whole report.
        sys.stdout.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    try:
        rules = load_rules(args.rules)
    except RulesError as exc:
        print(f"rules: {_err(exc)}", file=sys.stderr)
        return 2

    try:
        snap = read_snapshot(args.root_store or DEFAULT_SNAPSHOT)
        index = load_index(snap=snap)
    except StoreIndexError as exc:
        print(f"root store: {_err(exc)}", file=sys.stderr)
        return 2

    cert_files: list[Path] = args.files
    osquery_files: list[Path] = args.osquery
    targets: list[str] = args.server

    records: list[Record] = []
    if cert_files:
        try:
            from cert_inventory.collectors import files
        except ImportError as exc:
            print(f"input: the files collector needs `cryptography` ({exc})", file=sys.stderr)
            return 2
        for path in cert_files:
            try:
                records.extend(files.load(path, host=args.host or path.stem))
            except files.InputError as exc:
                print(f"input: {_err(exc)}", file=sys.stderr)
                return 2
    for path in osquery_files:
        try:
            records.extend(osquery.load(path, host=args.host or path.stem))
        except osquery.InputError as exc:
            print(f"input: {_err(exc)}", file=sys.stderr)
            return 2

    summaries: list[dict[str, Any]] | None = None
    failed = False
    if targets:
        try:
            served, summaries, failed = _servers(targets, snap, args.timeout)
        except (RuntimeError, ValueError) as exc:
            print(f"server: {_err(exc)}", file=sys.stderr)
            return 2
        records.extend(served)

    evals = evaluate(annotate(records, index), rules)
    sys.stdout.write(to_json(evals, summaries) if args.json else render_table(evals, summaries))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
