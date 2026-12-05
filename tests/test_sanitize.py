import pytest
from cert_inventory.sanitize import clean


@pytest.mark.parametrize(
    "raw",
    [
        "a\x1b[31mb",
        "a\x1b]0;title\x07b",
        "a\x1b]8;;http://x\x1b\\b",
        "a\x9b2Jb",
        "a\x00\x07\x08\x7fb",
        "a\u202eb",
        "a\u2066b\u2069",
        "a\u200bb",
        "a\ufeffb",
    ],
)
def test_strips_dangerous_characters(raw: str) -> None:
    out = clean(raw)
    assert out.startswith("a")
    assert "b" in out
    assert not any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in out)
    assert "\x1b" not in out
    for c in "\u202e\u2066\u2069\u200b\ufeff":
        assert c not in out


def test_newlines_collapse_to_one_line() -> None:
    assert clean("one\r\ntwo\nthree") == "one two three"


def test_truncates() -> None:
    assert clean("x" * 200, 10) == "x" * 9 + "…"


def test_none_is_empty() -> None:
    assert clean(None) == ""


def test_plain_text_unchanged() -> None:
    assert clean("Test P-384 Root CA, O=example.test") == "Test P-384 Root CA, O=example.test"
