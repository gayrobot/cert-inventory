"""Records from saved osquery output.

Reads the JSON that `osqueryi --json` prints for queries/certificates.sql: a
list of objects, one per certificate. osquery prints every column as a string,
so every field is parsed defensively and a missing or odd value becomes unknown.
Nothing is installed or run; the input is a file.
"""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cert_inventory.normalize import normalize_key
from cert_inventory.readfile import ReadError, read_bounded
from cert_inventory.record import Record, derive_role

COLLECTOR = "osquery"

# A Mac's certificates table is well under 1 MB; refuse anything absurd.
MAX_BYTES = 64 * 1024 * 1024


class InputError(ValueError):
    """The file isn't osquery JSON output this collector can read."""


def _text(row: dict[str, Any], key: str) -> str:
    value = row.get(key)
    if value is None:
        return ""
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (str, int, float)):
        return str(value)
    return ""


def _flag(value: str) -> bool | None:
    v = value.strip().lower()
    if v in ("1", "true", "yes"):
        return True
    if v in ("0", "false", "no"):
        return False
    return None


def _expiry(value: str) -> str | None:
    v = value.strip()
    if not (v.isascii() and v.lstrip("-").isdigit()) or len(v) > 12:
        return None
    try:
        return datetime.fromtimestamp(int(v), tz=UTC).date().isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def row_to_record(row: dict[str, Any], host: str) -> Record:
    alg = _text(row, "key_algorithm")
    param = _text(row, "key_strength")
    key = normalize_key(alg, param)
    is_ca = _flag(_text(row, "ca"))
    self_signed = _flag(_text(row, "self_signed"))
    key_usage = _text(row, "key_usage")
    expires = _expiry(_text(row, "not_valid_after"))

    problems: list[str] = []
    if key.problem:
        problems.append(key.problem)
    if is_ca is None:
        problems.append("CA flag missing or unreadable")
    if expires is None:
        problems.append("expiry missing or unreadable")

    row_host = _text(row, "hostname") or _text(row, "host_hostname") or host
    return Record(
        collector=COLLECTOR,
        source_kind="device-keychain",
        host=row_host,
        location=_text(row, "path"),
        common_name=_text(row, "common_name"),
        issuer=_text(row, "issuer"),
        is_ca=is_ca,
        self_signed=self_signed,
        key=key,
        key_algorithm_raw=alg,
        key_parameter_raw=param,
        signing_algorithm=_text(row, "signing_algorithm"),
        key_usage=key_usage,
        expires=expires,
        fingerprint=_text(row, "sha1"),
        role=derive_role(is_ca, self_signed, key_usage),
        problems=tuple(problems),
    )


def load(path: Path, host: str = "unknown host") -> list[Record]:
    """Read one saved osquery JSON file into records."""
    try:
        raw = read_bounded(path, MAX_BYTES)
    except ReadError as exc:
        raise InputError(f"{path}: {exc}") from exc
    except OSError as exc:
        raise InputError(f"{path}: not readable ({exc.__class__.__name__})") from exc
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise InputError(f"{path}: not readable as JSON ({exc.__class__.__name__})") from exc
    if not isinstance(data, list):
        raise InputError(f"{path}: expected a JSON list of rows, as osqueryi --json prints")
    records: list[Record] = []
    for i, row in enumerate(data):
        if not isinstance(row, dict):
            raise InputError(f"{path}: row {i} is not an object")
        records.append(row_to_record(row, host))
    return records
