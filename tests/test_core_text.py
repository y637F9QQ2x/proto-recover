from __future__ import annotations

import math
import struct

import pytest

from proto_recover.core.text import c_unescape, comment_safe, format_double, format_float32, quote, sanitize_identifier


def test_quote_escapes_everything_that_could_break_a_literal():
    assert quote('a"b\\c\n\r\t') == '"a\\"b\\\\c\\n\\r\\t"'
    assert quote("é") == '"\\303\\251"'
    assert quote(b"\x00\x7f\xff") == '"\\000\\177\\377"'
    assert quote("it's") == '"it\'s"'
    text = quote("x\n} message Evil {")
    assert "\n" not in text and text.startswith('"') and text.endswith('"')


@pytest.mark.parametrize("escaped, raw", [
    ("abc", b"abc"), ("\\n\\r\\t\\a\\b\\f\\v", b"\n\r\t\x07\x08\x0c\x0b"), ("\\\\\\'\\\"\\?", b"\\'\"?"),
    ("\\000\\001\\377", b"\x00\x01\xff"), ("\\7x", b"\x07x"), ("\\12a", b"\x0aa"), ("\\x41\\xfg", b"A\x0fg"),
    ("é", "é".encode()),
])
def test_c_unescape(escaped, raw):
    assert c_unescape(escaped) == raw


@pytest.mark.parametrize("bad", ["\\", "\\q", "\\x", "\\xz", "\\400"])
def test_c_unescape_rejects_malformed_escapes(bad):
    assert c_unescape(bad) is None


def test_float_formatting():
    assert format_double(float("nan")) == "nan"
    assert format_double(float("inf")) == "inf" and format_double(float("-inf")) == "-inf"
    assert format_double(0.5) == "0.5" and format_double(1e-30) == "1e-30" and format_double(3.0) == "3.0"
    for value in (0.1, 1.5, -2.25, 3.4028234663852886e38, 1e-45, 123456.789):
        f32 = struct.unpack("<f", struct.pack("<f", value))[0]
        text = format_float32(f32)
        assert struct.pack("<f", float(text)) == struct.pack("<f", f32)
    assert format_float32(struct.unpack("<f", struct.pack("<f", 0.1))[0]) == "0.1"
    assert format_float32(2.0) == "2.0" and format_float32(float("inf")) == "inf"
    assert math.isnan(float(format_float32(float("nan"))))


def test_comment_safe_and_identifiers():
    assert comment_safe("a\nb\x7fc") == "a\\x0ab\\x7fc"
    assert sanitize_identifier("ok_1") == "ok_1"
    assert sanitize_identifier("bad name") == "bad_name"
    assert sanitize_identifier("1st") == "_1st" and sanitize_identifier("") == "_"
