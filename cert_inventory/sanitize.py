"""Make untrusted certificate text safe to print in a terminal.

Names and issuers come from whoever made the certificate. Before any of it is
printed, escape sequences, control and format characters, surrogates,
private-use and unassigned code points, and line separators are removed, as
are letters that render blank. Runs of combining marks are capped. This is for
display only; records keep the raw value, and JSON output escapes everything
outside printable ASCII.
"""

import re
import unicodedata

# ESC-introduced sequences: CSI (ESC [ ... final byte), OSC (ESC ] ... BEL or
# ESC \), and any other two-byte ESC sequence. Any ESC left over is removed
# with the other controls below.
_ESC_SEQUENCE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"  # CSI
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"  # OSC
    r"|\x1b[@-_]"  # other Fe sequences
)

# Whitespace controls become a space, so words on separate lines stay apart.
_LINE_BREAKS = re.compile("[\t\n\v\f\r\x85\u2028\u2029]")

# Removed by category: controls (Cc, including C1 and 0x9B), format characters
# (Cf: bidi controls, zero-width, soft hyphen, tag characters), surrogates (Cs),
# private use (Co), unassigned (Cn), line and paragraph separators (Zl, Zp).
_DROP_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})

# Letters that render as blank space but aren't in the categories above.
_BLANK_LETTERS = frozenset("\u115f\u1160\u3164\uffa0\u2800\u180e")

# Default-ignorable marks: invisible, but category Mn, so not dropped above.
# Combining grapheme joiner, Khmer inherent vowels, Mongolian free variation
# selectors, and the variation selectors.
_IGNORABLE_MARKS = re.compile("[\u034f\u17b4\u17b5\u180b-\u180f\ufe00-\ufe0f\U000e0100-\U000e01ef]")

# Nonspacing and enclosing marks. Decided by category, not by
# unicodedata.combining(): many marks (U+20DD, U+0489, Thai tone marks) have
# combining class 0 and would otherwise be neither capped nor zero-width.
_MARK_CATEGORIES = frozenset({"Mn", "Me"})

# Combining marks allowed on one base character before the rest are dropped.
MAX_COMBINING = 2

MAX_DISPLAY = 80


def _keep(ch: str) -> bool:
    return unicodedata.category(ch) not in _DROP_CATEGORIES and ch not in _BLANK_LETTERS


def _is_mark(ch: str) -> bool:
    return unicodedata.category(ch) in _MARK_CATEGORIES


def char_width(ch: str) -> int:
    """Terminal columns a character takes: 0 for combining, 2 for wide."""
    if _is_mark(ch):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def width(text: str) -> int:
    return sum(char_width(c) for c in text)


def clean(value: str | None, max_len: int = MAX_DISPLAY) -> str:
    """Return a single-line, printable version of `value`, at most `max_len` columns."""
    if value is None:
        return ""
    text = _ESC_SEQUENCE.sub("", value)
    text = _LINE_BREAKS.sub(" ", text)
    text = _IGNORABLE_MARKS.sub("", text)
    out: list[str] = []
    marks = 0
    for ch in text:
        if not _keep(ch):
            continue
        if _is_mark(ch):
            marks += 1
            if marks > MAX_COMBINING:
                continue
        else:
            marks = 0
        out.append(ch)
    text = " ".join("".join(out).split())
    if width(text) > max_len:
        cut: list[str] = []
        used = 0
        for ch in text:
            w = char_width(ch)
            if used + w > max_len - 1:
                break
            cut.append(ch)
            used += w
        text = "".join(cut) + "…"
    return text


def pad(text: str, columns: int) -> str:
    """Left-justify by display width rather than code points."""
    return text + " " * max(0, columns - width(text))
