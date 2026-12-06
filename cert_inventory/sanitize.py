"""Make untrusted certificate text safe to print in a terminal.

Names and issuers come from whoever made the certificate. Before any of it is
printed, escape sequences and control characters are removed, along with
characters that reorder or hide text (bidi controls, zero-width characters).
This is for display only; records keep the raw value, and JSON output escapes
everything outside printable ASCII.
"""

import re

# ESC-introduced sequences: CSI (ESC [ ... final byte), OSC (ESC ] ... BEL or
# ESC \), and any other two-byte ESC sequence.
_ESC_SEQUENCE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"  # CSI
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"  # OSC
    r"|\x1b[@-_]"  # other Fe sequences
)

# Whitespace controls become a space, so words on separate lines stay apart.
_LINE_BREAKS = re.compile(r"[\t\n\v\f\r\x85]")

# C0 controls, DEL, C1 controls (including the single-byte CSI 0x9B).
_CONTROLS = re.compile(r"[\x00-\x1f\x7f\x80-\x9f]")

# Characters that reorder, hide or break text without being controls above:
# bidi embeddings, overrides and isolates; marks; zero-width characters; line
# and paragraph separators; byte-order mark.
_INVISIBLE = re.compile("[\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")

MAX_DISPLAY = 80


def clean(value: str | None, max_len: int = MAX_DISPLAY) -> str:
    """Return a single-line, printable version of `value`, cut to `max_len`."""
    if value is None:
        return ""
    text = _ESC_SEQUENCE.sub("", value)
    text = _LINE_BREAKS.sub(" ", text)
    text = _CONTROLS.sub("", text)
    text = _INVISIBLE.sub("", text)
    text = " ".join(text.split())
    if len(text) > max_len:
        text = text[: max_len - 1] + "…"
    return text
