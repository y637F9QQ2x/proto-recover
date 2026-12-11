"""The Protocol Buffers wire format: varints, tags, fields and a small encoder.

Every reader takes a buffer (``bytes``, ``bytearray`` or ``memoryview``), a
position and an exclusive end, checks every access against that end and raises
:class:`ParseError` (or :class:`LimitError`) for malformed input.
"""

from __future__ import annotations

import struct
from typing import Iterator, NamedTuple, Optional, Tuple

from .errors import LimitError, ParseError

__all__ = [
    "EGROUP", "I32", "I64", "LEN", "MAX_FIELD_NUMBER", "MAX_GROUP_DEPTH", "SGROUP", "VARINT", "WIRE_TYPE_NAMES",
    "Field", "double_from_bits", "encode_double", "encode_fixed32", "encode_fixed64", "encode_float", "encode_tag",
    "encode_varint", "fixed32_field", "fixed64_field", "float_from_bits", "iter_fields", "len_field", "read_field",
    "read_tag", "read_varint", "signed32", "signed64", "varint_field", "zigzag_decode", "zigzag_encode",
]

VARINT = 0
I64 = 1
LEN = 2
SGROUP = 3
EGROUP = 4
I32 = 5
WIRE_TYPE_NAMES = ("VARINT", "I64", "LEN", "SGROUP", "EGROUP", "I32")
MAX_FIELD_NUMBER = (1 << 29) - 1
MAX_GROUP_DEPTH = 64
_U64 = (1 << 64) - 1


class Field(NamedTuple):
    """One field read from a buffer.

    ``offset`` is where the tag starts and ``next`` where the following field
    starts.  The value is ``value`` for VARINT, I32 and I64 fields (the raw
    unsigned integer) and the payload ``[start, end)`` for LEN fields and
    groups (for a group ``end`` is where its end-group tag starts).
    """

    number: int
    wire_type: int
    offset: int
    start: int
    end: int
    next: int
    value: Optional[int]


def read_varint(data, pos: int, end: int) -> Tuple[int, int]:
    """Decode the base-128 varint at ``pos``: ``(value, position after it)``."""
    start = pos
    result = 0
    shift = 0
    while True:
        if pos >= end:
            raise ParseError("truncated varint", start)
        byte = data[pos]
        pos += 1
        if shift == 63:
            if byte > 1:
                raise ParseError("varint does not fit in 64 bits", start)
            return result | (byte << 63), pos
        result |= (byte & 0x7F) << shift
        if byte < 0x80:
            return result, pos
        shift += 7


def read_tag(data, pos: int, end: int) -> Tuple[int, int, int]:
    """Decode the field tag at ``pos``: ``(field number, wire type, position after it)``."""
    start = pos
    key, pos = read_varint(data, pos, end)
    if key > 0xFFFFFFFF:
        raise ParseError("field tag does not fit in 32 bits", start)
    number, wire_type = key >> 3, key & 7
    if number == 0:
        raise ParseError("field number 0 is invalid", start)
    if wire_type > I32:
        raise ParseError(f"invalid wire type {wire_type}", start)
    return number, wire_type, pos


def _group_end(data, pos: int, end: int, number: int, depth: int) -> Tuple[int, int]:
    """``(start of the end-group tag, position after it)`` of the group whose body starts at ``pos``."""
    if depth > MAX_GROUP_DEPTH:
        raise LimitError("groups nest too deeply", pos)
    while True:
        if pos >= end:
            raise ParseError("unterminated group", pos)
        inner, wire_type, after = read_tag(data, pos, end)
        if wire_type == EGROUP:
            if inner != number:
                raise ParseError(f"end-group tag {inner} closes group {number}", pos)
            return pos, after
        pos = read_field(data, pos, end, depth).next


def read_field(data, pos: int, end: int, depth: int = 0) -> Field:
    """Read the whole field (tag and value) at ``pos``."""
    number, wire_type, start = read_tag(data, pos, end)
    if wire_type == VARINT:
        value, after = read_varint(data, start, end)
        return Field(number, wire_type, pos, start, after, after, value)
    if wire_type == I64 or wire_type == I32:
        size = 8 if wire_type == I64 else 4
        if size > end - start:
            raise ParseError(f"truncated {WIRE_TYPE_NAMES[wire_type]} value", start)
        value = int.from_bytes(bytes(data[start:start + size]), "little")
        return Field(number, wire_type, pos, start, start + size, start + size, value)
    if wire_type == LEN:
        length, body = read_varint(data, start, end)
        if length > end - body:
            raise ParseError("length-delimited field runs past the end", start)
        return Field(number, wire_type, pos, body, body + length, body + length, None)
    if wire_type == SGROUP:
        body_end, after = _group_end(data, start, end, number, depth + 1)
        return Field(number, wire_type, pos, start, body_end, after, None)
    raise ParseError("unexpected end-group tag", pos)


def iter_fields(data, start: int, end: int) -> Iterator[Field]:
    """Every field in ``[start, end)``, in order."""
    pos = start
    while pos < end:
        field = read_field(data, pos, end)
        yield field
        pos = field.next


# --------------------------------------------------------------------------- value conversions


def signed64(value: int) -> int:
    """The two's complement reading of a 64-bit varint (int64, sfixed64, enum and int32 overflow)."""
    value &= _U64
    return value - (1 << 64) if value >> 63 else value


def signed32(value: int) -> int:
    """The int32 reading of a varint: the low 32 bits as two's complement (as every parser truncates)."""
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value >> 31 else value


def zigzag_decode(value: int) -> int:
    """The sint32/sint64 reading of a varint."""
    return (value >> 1) ^ -(value & 1)


def zigzag_encode(value: int) -> int:
    return (value << 1) ^ (value >> 63) if value < 0 else value << 1


def double_from_bits(value: int) -> float:
    return struct.unpack("<d", (value & _U64).to_bytes(8, "little"))[0]


def float_from_bits(value: int) -> float:
    return struct.unpack("<f", (value & 0xFFFFFFFF).to_bytes(4, "little"))[0]


# --------------------------------------------------------------------------- encoder


def encode_varint(value: int) -> bytes:
    """Encode ``value`` as a varint; negative values are written as 64-bit two's complement."""
    if value < 0:
        if value < -(1 << 63):
            raise ValueError("varint value out of range")
        value &= _U64
    elif value > _U64:
        raise ValueError("varint value out of range")
    out = bytearray()
    while value > 0x7F:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def encode_tag(number: int, wire_type: int) -> bytes:
    if not 1 <= number <= MAX_FIELD_NUMBER or not 0 <= wire_type <= I32:
        raise ValueError(f"invalid field number {number} or wire type {wire_type}")
    return encode_varint((number << 3) | wire_type)


def varint_field(number: int, value: int) -> bytes:
    return encode_tag(number, VARINT) + encode_varint(value)


def len_field(number: int, payload) -> bytes:
    payload = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    return encode_tag(number, LEN) + encode_varint(len(payload)) + payload


def encode_fixed32(value: int) -> bytes:
    return (value & 0xFFFFFFFF).to_bytes(4, "little")


def encode_fixed64(value: int) -> bytes:
    return (value & _U64).to_bytes(8, "little")


def encode_float(value: float) -> bytes:
    return struct.pack("<f", value)


def encode_double(value: float) -> bytes:
    return struct.pack("<d", value)


def fixed32_field(number: int, value: int) -> bytes:
    return encode_tag(number, I32) + encode_fixed32(value)


def fixed64_field(number: int, value: int) -> bytes:
    return encode_tag(number, I64) + encode_fixed64(value)
