"""Render evaluations as a table for a terminal, or as JSON.

Every certificate-derived string in the table goes through sanitize.clean.
JSON is written with ensure_ascii, so control and non-ASCII characters come
out escaped, never raw.
"""

import json
from collections import Counter
from typing import Any

from cert_inventory.rules import Evaluation, Rule
from cert_inventory.sanitize import clean, pad

VERDICT_ORDER = {"flag": 0, "unknown": 1, "note": 2, "not flagged": 3}

LEGEND = (
    "flag: an algorithm the advisory names as an example to check for (p. 1), "
    "or a tagged Chrome rule. It is not a finding of weakness.\n"
    "note: outside the advisory's CNSA 1.0 table (p. 7), not among its examples (p. 1).\n"
    "unknown: the tool couldn't tell. Listed for review, never counted as not flagged.\n"
    "not flagged: no rule matched. It is not a clearance."
)

COLUMNS = ("verdict", "role", "common name", "issuer", "key", "expires", "where", "rules")
WIDTHS = (11, 25, 36, 30, 26, 10, 36, 40)


def _rule_text(rule: Rule) -> str:
    tags = "; ".join(clean(t, 60) for t in rule.tags)
    return clean(rule.id, 60) + (f" [{tags}]" if tags else "")


def _row(ev: Evaluation) -> tuple[str, ...]:
    rec = ev.record
    rules = [_rule_text(r) for r in ev.matched] + [f"{clean(r.id, 60)}?" for r in ev.unknown]
    return (
        ev.verdict,
        rec.role,
        clean(rec.common_name, 36) or "(no name)",
        clean(rec.issuer, 30),
        rec.key.describe(),
        rec.expires or "?",
        clean(f"{rec.host}:{rec.location}" if rec.location else rec.host, 36),
        ", ".join(rules) or "-",
    )


def _sorted(evals: list[Evaluation]) -> list[Evaluation]:
    return sorted(evals, key=lambda e: (VERDICT_ORDER[e.verdict], e.record.common_name.lower()))


def render_table(evals: list[Evaluation], servers: list[dict[str, Any]] | None = None) -> str:
    lines: list[str] = []
    header = "  ".join(pad(c, w) for c, w in zip(COLUMNS, WIDTHS, strict=True)).rstrip()
    lines.append(header)
    lines.append("-" * len(header))
    for ev in _sorted(evals):
        cells = _row(ev)
        line = "  ".join(pad(c, w) for c, w in zip(cells[:-1], WIDTHS, strict=False))
        lines.append(f"{line}  {cells[-1]}".rstrip())

    counts: Counter[str] = Counter(e.verdict for e in evals)
    lines.append("")
    lines.append(
        f"{len(evals)} certificates: " + ", ".join(f"{counts.get(v, 0)} {v}" for v in VERDICT_ORDER)
    )

    if servers:
        lines.append("")
        lines.append("Served chains (the connection does not verify them):")
        for host in servers:
            lines.append(f"  {clean(host['host'], 80)}")
            if host["error"]:
                lines.append(f"    error: {clean(host['error'], 120)}")
            for ch in host["chains"]:
                lines.append(
                    f"    {clean(ch['probe'], 40)}: {ch['certificates']} certificates, "
                    f"{clean(ch['root_status'], 100)}"
                )
                for note in ch["notes"]:
                    lines.append(f"      - {clean(note, 140)}")
            for note in host["notes"]:
                lines.append(f"    - {clean(note, 140)}")

    review = [e for e in _sorted(evals) if e.verdict == "unknown" or e.record.problems]
    if review:
        lines.append("")
        lines.append("Needs review:")
        for ev in review:
            rec = ev.record
            why = list(rec.problems) + [
                f"rule {clean(r.id, 60)} could not be decided" for r in ev.unknown
            ]
            name = clean(rec.common_name, 60) or "(no name)"
            lines.append(f"  {name} [{clean(rec.fingerprint, 40) or 'no fingerprint'}]")
            for reason in why:
                lines.append(f"    - {clean(reason, 120)}")

    lines.append("")
    lines.append(LEGEND)
    return "\n".join(lines) + "\n"


def to_json(evals: list[Evaluation], servers: list[dict[str, Any]] | None = None) -> str:
    def rule_obj(r: Rule) -> dict[str, Any]:
        return {
            "id": r.id,
            "label": r.label,
            "severity": r.severity,
            "source": r.source,
            "page": r.page,
            "tags": list(r.tags),
        }

    items: list[dict[str, Any]] = []
    for ev in _sorted(evals):
        rec = ev.record
        items.append(
            {
                "verdict": ev.verdict,
                "collector": rec.collector,
                "source_kind": rec.source_kind,
                "host": rec.host,
                "location": rec.location,
                "common_name": rec.common_name,
                "issuer": rec.issuer,
                "is_ca": rec.is_ca,
                "self_signed": rec.self_signed,
                "role": rec.role,
                "key_family": rec.key.family,
                "key_curve": rec.key.curve,
                "key_bits": rec.key.bits,
                "key_algorithm_raw": rec.key_algorithm_raw,
                "key_parameter_raw": rec.key_parameter_raw,
                "signing_algorithm": rec.signing_algorithm,
                "key_usage": rec.key_usage,
                "expires": rec.expires,
                "fingerprint_sha1": rec.fingerprint,
                "in_chrome_root_store": rec.in_chrome_root_store,
                "rules_matched": [rule_obj(r) for r in ev.matched],
                "rules_unknown": [rule_obj(r) for r in ev.unknown],
                "problems": list(rec.problems),
            }
        )
    doc: dict[str, Any] = {"certificates": items}
    if servers is not None:
        doc["servers"] = servers
    return json.dumps(doc, ensure_ascii=True, indent=2) + "\n"
