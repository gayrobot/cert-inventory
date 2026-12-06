"""Load rules.toml and evaluate records against it.

Rules are data. Each rule has a declarative `match` table; every matcher gives
yes, no or unknown, and they combine with three-valued AND: any "no" means the
rule doesn't apply, otherwise any "unknown" means the rule is unknown for that
record, otherwise it matches. An unknown rule is never treated as not matching.
"""

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from cert_inventory.normalize import CURVE_BITS
from cert_inventory.readfile import read_bounded
from cert_inventory.record import Record

Severity = Literal["flag", "note"]
Verdict = Literal["flag", "unknown", "note", "not flagged"]

SEVERITIES: tuple[Severity, ...] = ("flag", "note")
KEY_FAMILIES = ("rsa", "ec", "ed25519", "ed448", "dsa")
SOURCE_KINDS = ("device-keychain", "served-chain")
RULE_KEYS = {"id", "label", "severity", "source", "page", "tags", "match"}
MATCH_KEYS = {
    "key_family",
    "curve_in",
    "curve_not_in",
    "rsa_bits_below",
    "is_ca",
    "source_kind",
    "in_chrome_root_store",
}


# A rules file is a few kilobytes.
MAX_RULES_BYTES = 1024 * 1024


class RulesError(ValueError):
    """rules.toml is malformed. Rules fail closed: nothing runs."""


@dataclass(frozen=True)
class Rule:
    id: str
    label: str
    severity: Severity
    source: str
    page: str
    tags: tuple[str, ...]
    match: dict[str, Any]


@dataclass(frozen=True)
class Evaluation:
    record: Record
    matched: tuple[Rule, ...]
    unknown: tuple[Rule, ...]

    @property
    def verdict(self) -> Verdict:
        if any(r.severity == "flag" for r in self.matched):
            return "flag"
        if self.unknown or self.record.key.family == "unknown":
            return "unknown"
        if self.matched:
            return "note"
        return "not flagged"


def _str_list(value: Any, where: str) -> list[str]:
    if not (isinstance(value, list) and all(isinstance(v, str) for v in value)):
        raise RulesError(f"{where}: expected a list of strings")
    return list(value)


def _check_match(match: Any, where: str) -> dict[str, Any]:
    if not isinstance(match, dict) or not match:
        raise RulesError(f"{where}: `match` must be a non-empty table")
    extra = set(match) - MATCH_KEYS
    if extra:
        raise RulesError(f"{where}: unknown matcher(s) {sorted(extra)}")
    for key in ("key_family", "curve_in", "curve_not_in", "source_kind"):
        if key in match:
            values = _str_list(match[key], f"{where}.{key}")
            if not values:
                # An empty list makes the matcher always false (or, for
                # curve_not_in, always true), which quietly disables a rule.
                raise RulesError(f"{where}.{key}: must list at least one value")
            allowed = {
                "key_family": KEY_FAMILIES,
                "source_kind": SOURCE_KINDS,
                "curve_in": tuple(CURVE_BITS),
                "curve_not_in": tuple(CURVE_BITS),
            }.get(key)
            if allowed and set(values) - set(allowed):
                raise RulesError(
                    f"{where}.{key}: unknown value(s) {sorted(set(values) - set(allowed))}"
                )
    if "rsa_bits_below" in match and not (
        isinstance(match["rsa_bits_below"], int) and not isinstance(match["rsa_bits_below"], bool)
    ):
        raise RulesError(f"{where}.rsa_bits_below: expected an integer")
    if "rsa_bits_below" in match and match["rsa_bits_below"] <= 0:
        raise RulesError(f"{where}.rsa_bits_below: must be greater than zero")
    for key in ("is_ca", "in_chrome_root_store"):
        if key in match and not isinstance(match[key], bool):
            raise RulesError(f"{where}.{key}: expected true or false")
    return dict(match)


def parse_rules(data: dict[str, Any]) -> list[Rule]:
    extra = set(data) - {"rule"}
    if extra:
        raise RulesError(f"unknown top-level key(s) {sorted(extra)}")
    raw = data.get("rule")
    if not isinstance(raw, list) or not raw:
        raise RulesError("no [[rule]] entries")
    rules: list[Rule] = []
    seen: set[str] = set()
    for i, entry in enumerate(raw):
        where = f"rule[{i}]"
        if not isinstance(entry, dict):
            raise RulesError(f"{where}: not a table")
        missing = RULE_KEYS - set(entry) - {"tags"}
        if missing:
            raise RulesError(f"{where}: missing {sorted(missing)}")
        extra = set(entry) - RULE_KEYS
        if extra:
            raise RulesError(f"{where}: unknown key(s) {sorted(extra)}")
        for key in ("id", "label", "source", "page"):
            if not isinstance(entry[key], str) or not entry[key].strip():
                raise RulesError(f"{where}.{key}: expected a non-empty string")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", entry["id"]):
            raise RulesError(f"{where}.id: use lowercase letters, digits and hyphens")
        if entry["severity"] not in SEVERITIES:
            raise RulesError(f"{where}.severity: must be one of {SEVERITIES}")
        if entry["id"] in seen:
            raise RulesError(f"{where}: duplicate id {entry['id']!r}")
        seen.add(entry["id"])
        rules.append(
            Rule(
                id=entry["id"],
                label=entry["label"],
                severity=entry["severity"],
                source=entry["source"],
                page=entry["page"],
                tags=tuple(_str_list(entry.get("tags", []), f"{where}.tags")),
                match=_check_match(entry["match"], where),
            )
        )
    return rules


def load_rules(path: Path) -> list[Rule]:
    try:
        data = tomllib.loads(read_bounded(path, MAX_RULES_BYTES).decode("utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise RulesError(f"{path}: {exc}") from exc
    return parse_rules(data)


def _matcher(name: str, want: Any, rec: Record) -> bool | None:
    key = rec.key
    if name == "key_family":
        return None if key.family == "unknown" else key.family in want
    if name == "source_kind":
        return rec.source_kind in want
    if name == "is_ca":
        return None if rec.is_ca is None else rec.is_ca == want
    if name == "in_chrome_root_store":
        known = rec.in_chrome_root_store
        return None if known is None else known == want
    if name == "rsa_bits_below":
        if key.family == "unknown":
            return None
        if key.family != "rsa":
            return False
        return None if key.bits is None else key.bits < want
    if name in ("curve_in", "curve_not_in"):
        if key.family == "unknown":
            return None
        if key.family != "ec":
            return False
        if key.curve is not None:
            inside = key.curve in want
        else:
            # Curve unnamed: only the size can rule a listed curve out.
            sizes = {CURVE_BITS[c] for c in want}
            if key.bits is None or key.bits in sizes:
                return None
            inside = False
        return inside if name == "curve_in" else not inside
    raise RulesError(f"unknown matcher {name!r}")  # unreachable after load


def evaluate_rule(rule: Rule, rec: Record) -> bool | None:
    results = [_matcher(name, want, rec) for name, want in rule.match.items()]
    if any(r is False for r in results):
        return False
    if any(r is None for r in results):
        return None
    return True


def evaluate(records: list[Record], rules: list[Rule]) -> list[Evaluation]:
    out: list[Evaluation] = []
    for rec in records:
        matched: list[Rule] = []
        unknown: list[Rule] = []
        for rule in rules:
            result = evaluate_rule(rule, rec)
            if result is True:
                matched.append(rule)
            elif result is None:
                unknown.append(rule)
        out.append(Evaluation(rec, tuple(matched), tuple(unknown)))
    return out
