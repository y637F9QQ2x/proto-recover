"""Escaping and number formatting for ``.proto`` source, comments and reports."""

from __future__ import annotations

import math
import re
import struct
from types import MappingProxyType
from typing import Optional, Union

__all__ = ["c_unescape", "comment_safe", "format_double", "format_float32", "quote", "sanitize_identifier"]

_SIMPLE_ESCAPES = MappingProxyType({"n": 10, "r": 13, "t": 9, "a": 7, "b": 8, "f": 12, "v": 11, "\\": 92, "'": 39,
                                    '"': 34, "?": 63})
_NOT_IDENT = re.compile(r"[^A-Za-z0-9_]")


def quote(value: Union[str, bytes]) -> str:
    """A double-quoted ``.proto`` string literal of ``value`` (non-printable and non-ASCII bytes as octal escapes).

    A string decoded with ``surrogateescape`` (text that was not valid UTF-8)
    is written as its original bytes.
    """
    data = value.encode("utf-8", "surrogateescape") if isinstance(value, str) else bytes(value)
    out = ['"']
    for byte in data:
        if byte == 0x22:
            out.append('\\"')
        elif byte == 0x5C:
            out.append("\\\\")
        elif byte == 0x0A:
            out.append("\\n")
        elif byte == 0x0D:
            out.append("\\r")
        elif byte == 0x09:
            out.append("\\t")
        elif 0x20 <= byte < 0x7F:
            out.append(chr(byte))
        else:
            out.append(f"\\{byte:03o}")
    out.append('"')
    return "".join(out)


def c_unescape(text: str) -> Optional[bytes]:
    """The bytes of a C-escaped string (protoc stores ``bytes`` defaults that way); ``None`` if malformed."""
    out = bytearray()
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char != "\\":
            out += char.encode("utf-8", "surrogateescape")  # text that was not UTF-8 gives its bytes back
            index += 1
            continue
        index += 1
        if index >= length:
            return None
        char = text[index]
        if char in _SIMPLE_ESCAPES:
            out.append(_SIMPLE_ESCAPES[char])
            index += 1
        elif char in "01234567":
            digits = 1
            while digits < 3 and index + digits < length and text[index + digits] in "01234567":
                digits += 1
            value = int(text[index:index + digits], 8)
            if value > 0xFF:
                return None
            out.append(value)
            index += digits
        elif char in "xX":
            digits = 0
            while digits < 2 and index + 1 + digits < length and text[index + 1 + digits] in "0123456789abcdefABCDEF":
                digits += 1
            if not digits:
                return None
            out.append(int(text[index + 1:index + 1 + digits], 16))
            index += 1 + digits
        else:
            return None
    return bytes(out)


def format_double(value: float) -> str:
    """A ``.proto`` literal for a double: ``inf``, ``-inf``, ``nan`` or the shortest exact decimal form."""
    if math.isnan(value):
        return "nan"
    if math.isinf(value):
        return "inf" if value > 0 else "-inf"
    return repr(value)


def format_float32(value: float) -> str:
    """The shortest decimal form that reads back as the same 32-bit float."""
    if math.isnan(value) or math.isinf(value):
        return format_double(value)
    bits = struct.pack("<f", value)
    for digits in range(1, 10):
        text = f"{value:.{digits}g}"
        try:
            same = struct.pack("<f", float(text)) == bits
        except OverflowError:  # rounded up past the largest float
            continue
        if same:
            if "." not in text and "e" not in text:
                text += ".0"
            return text
    return repr(value)


def comment_safe(text: str) -> str:
    """``text`` on one line, safe inside a ``//`` comment (control characters and lone surrogates escaped)."""
    return "".join(c if 0x20 <= ord(c) != 0x7F and not 0xD800 <= ord(c) <= 0xDFFF else f"\\x{ord(c):02x}"
                   for c in text)


def sanitize_identifier(name: str) -> str:
    """A valid identifier made from ``name`` (invalid characters become ``_``; a leading digit gets ``_``)."""
    clean = _NOT_IDENT.sub("_", name)
    if not clean or clean[0].isdigit():
        clean = "_" + clean
    return clean
