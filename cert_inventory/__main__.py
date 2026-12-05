"""Command line: python3 -m cert_inventory osquery FILE [--json] [--rules PATH]."""

import argparse
import sys
from pathlib import Path

from cert_inventory.collectors import osquery
from cert_inventory.report import render_table, to_json
from cert_inventory.rules import RulesError, evaluate, load_rules

DEFAULT_RULES = Path(__file__).resolve().parent.parent / "rules.toml"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python3 -m cert_inventory",
        description="Read-only certificate inventory. Reads saved collector output; "
        "changes nothing.",
    )
    sub = p.add_subparsers(dest="collector", required=True)
    oq = sub.add_parser(
        "osquery", help="saved `osqueryi --json` output of queries/certificates.sql"
    )
    oq.add_argument("files", nargs="+", type=Path, help="one JSON file per host")
    oq.add_argument("--host", default=None, help="host label when the file has no hostname column")
    for sp in (oq,):
        sp.add_argument("--rules", type=Path, default=DEFAULT_RULES, help="rules file")
        sp.add_argument("--json", action="store_true", help="JSON instead of a table")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        rules = load_rules(args.rules)
    except RulesError as exc:
        print(f"rules: {exc}", file=sys.stderr)
        return 2

    records = []
    for path in args.files:
        try:
            records.extend(osquery.load(path, host=args.host or path.stem))
        except osquery.InputError as exc:
            print(f"input: {exc}", file=sys.stderr)
            return 2

    evals = evaluate(records, rules)
    sys.stdout.write(to_json(evals) if args.json else render_table(evals))
    return 0


if __name__ == "__main__":
    sys.exit(main())
