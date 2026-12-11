from __future__ import annotations

import math

import pytest

from proto_recover.core import wire
from proto_recover.core.errors import LimitError, ParseError


@pytest.mark.parametrize("value", [0, 1, 127, 128, 300, 16383, 16384, 2**31 - 1, 2**32, 2**56, 2**63, 2**64 - 1])
def test_varint_round_trip(value):
    encoded = wire.encode_varint(value)
    assert wire.read_varint(encoded, 0, len(encoded)) == (value, len(encoded))


def test_negative_values_are_ten_byte_twos_complement():
    encoded = wire.encode_varint(-1)
    assert len(encoded) == 10 and encoded[-1] == 0x01
    value, _ = wire.read_varint(encoded, 0, len(encoded))
    assert wire.signed64(value) == -1 and wire.signed32(value) == -1


def test_encode_varint_rejects_out_of_range_values():
    with pytest.raises(ValueError):
        wire.encode_varint(2**64)
    with pytest.raises(ValueError):
        wire.encode_varint(-(2**63) - 1)


def test_overlong_varints_are_accepted():
    assert wire.read_varint(b"\x80\x80\x00", 0, 3) == (0, 3)


def test_truncated_varint():
    with pytest.raises(ParseError, match="truncated varint"):
        wire.read_varint(b"\x80\x80", 0, 2)
    with pytest.raises(ParseError):
        wire.read_varint(b"\x01", 1, 1)


def test_varint_longer_than_64_bits():
    with pytest.raises(ParseError, match="64 bits"):
        wire.read_varint(b"\xff" * 9 + b"\x02", 0, 10)
    with pytest.raises(ParseError, match="64 bits"):
        wire.read_varint(b"\xff" * 10 + b"\x01", 0, 11)


def test_read_varint_respects_the_end():
    with pytest.raises(ParseError):
        wire.read_varint(b"\x81\x01", 0, 1)


def test_read_tag_and_its_errors():
    assert wire.read_tag(b"\x0a", 0, 1) == (1, wire.LEN, 1)
    assert wire.read_tag(wire.encode_tag(wire.MAX_FIELD_NUMBER, wire.I32), 0, 5)[:2] == (wire.MAX_FIELD_NUMBER, 5)
    with pytest.raises(ParseError, match="field number 0"):
        wire.read_tag(b"\x02", 0, 1)
    with pytest.raises(ParseError, match="invalid wire type 6"):
        wire.read_tag(b"\x0e", 0, 1)
    with pytest.raises(ParseError, match="invalid wire type 7"):
        wire.read_tag(b"\x0f", 0, 1)
    big = wire.encode_varint(1 << 32)
    with pytest.raises(ParseError, match="32 bits"):
        wire.read_tag(big, 0, len(big))


def test_encode_tag_validates():
    with pytest.raises(ValueError):
        wire.encode_tag(0, wire.VARINT)
    with pytest.raises(ValueError):
        wire.encode_tag(wire.MAX_FIELD_NUMBER + 1, wire.VARINT)
    with pytest.raises(ValueError):
        wire.encode_tag(1, 6)


def test_read_field_of_every_wire_type():
    data = (wire.varint_field(1, 150) + wire.fixed64_field(2, 0x1122334455667788) + wire.len_field(3, b"abc")
            + wire.fixed32_field(4, 0xDEADBEEF))
    fields = list(wire.iter_fields(data, 0, len(data)))
    assert [(f.number, f.wire_type) for f in fields] == [(1, 0), (2, 1), (3, 2), (4, 5)]
    assert fields[0].value == 150 and fields[1].value == 0x1122334455667788 and fields[3].value == 0xDEADBEEF
    assert data[fields[2].start:fields[2].end] == b"abc" and fields[2].value is None
    assert fields[-1].next == len(data)


def test_truncated_fixed_and_length_delimited_values():
    with pytest.raises(ParseError, match="truncated I64"):
        wire.read_field(b"\x11\x00\x00", 0, 3)
    with pytest.raises(ParseError, match="truncated I32"):
        wire.read_field(b"\x15\x00", 0, 2)
    with pytest.raises(ParseError, match="runs past the end"):
        wire.read_field(b"\x0a\x05ab", 0, 4)


def test_groups_nest_and_must_close():
    body = wire.encode_tag(2, wire.SGROUP) + wire.varint_field(3, 1) + wire.encode_tag(2, wire.EGROUP)
    data = wire.encode_tag(1, wire.SGROUP) + body + wire.encode_tag(1, wire.EGROUP) + wire.varint_field(9, 9)
    first = wire.read_field(data, 0, len(data))
    assert first.wire_type == wire.SGROUP and data[first.start:first.end] == body
    assert wire.read_field(data, first.next, len(data)).number == 9


def test_group_errors():
    unterminated = wire.encode_tag(1, wire.SGROUP) + wire.varint_field(2, 1)
    with pytest.raises(ParseError, match="unterminated group"):
        wire.read_field(unterminated, 0, len(unterminated))
    mismatched = wire.encode_tag(1, wire.SGROUP) + wire.encode_tag(2, wire.EGROUP)
    with pytest.raises(ParseError, match="closes group"):
        wire.read_field(mismatched, 0, len(mismatched))
    with pytest.raises(ParseError, match="unexpected end-group"):
        wire.read_field(wire.encode_tag(1, wire.EGROUP), 0, 1)


def test_group_nesting_limit():
    depth = wire.MAX_GROUP_DEPTH + 2
    data = wire.encode_tag(1, wire.SGROUP) * depth + wire.encode_tag(1, wire.EGROUP) * depth
    with pytest.raises(LimitError):
        wire.read_field(data, 0, len(data))


def test_value_conversions():
    assert wire.signed32(0xFFFFFFFF) == -1 and wire.signed32(0x7FFFFFFF) == 2**31 - 1
    assert wire.signed32((1 << 64) - 2) == -2
    assert wire.signed64(1 << 63) == -(1 << 63) and wire.signed64(5) == 5
    for value in (0, 1, -1, 2, -2, 2**31 - 1, -(2**31), 2**62, -(2**63)):
        assert wire.zigzag_decode(wire.zigzag_encode(value)) == value
    assert wire.zigzag_encode(-1) == 1 and wire.zigzag_encode(1) == 2
    assert wire.double_from_bits(int.from_bytes(wire.encode_double(2.5), "little")) == 2.5
    assert wire.float_from_bits(int.from_bytes(wire.encode_float(-0.5), "little")) == -0.5
    assert math.isinf(wire.double_from_bits(0x7FF0000000000000))


def test_encoders():
    assert wire.len_field(1, "hé") == b"\x0a\x03h\xc3\xa9"
    assert wire.fixed32_field(1, -1) == b"\x0d\xff\xff\xff\xff"
    assert wire.fixed64_field(1, 1) == b"\x09" + b"\x01" + b"\x00" * 7
    assert wire.encode_fixed32(0x01020304) == b"\x04\x03\x02\x01"
    assert wire.encode_fixed64(-1) == b"\xff" * 8


def test_buffers_of_any_kind():
    data = wire.varint_field(1, 5)
    for buffer in (data, bytearray(data), memoryview(data)):
        assert [f.value for f in wire.iter_fields(buffer, 0, len(data))] == [5]
