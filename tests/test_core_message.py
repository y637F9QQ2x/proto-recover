from __future__ import annotations

import pytest

from proto_recover.core import schema
from proto_recover.core.errors import LimitError, ParseError
from proto_recover.core.message import (MAX_DEPTH, Budget, Message, UnknownField, decode_message, store,
                                        unknown_field, wire_type_ok)
from proto_recover.core.wire import (EGROUP, I32, I64, LEN, SGROUP, VARINT, encode_double, encode_tag, encode_varint,
                                     fixed32_field, fixed64_field, len_field, read_field, varint_field)

from protofixtures import enum, field, file, message


def test_decode_a_file_descriptor():
    data = file("a.proto", package="pkg", syntax="proto3", deps=["b.proto", "c.proto"], public=[1],
                messages=[message("M", [field("x", 1, 5)])], enums=[enum("E", [("E0", 0), ("E1", -1)])])
    decoded = decode_message(data, "FileDescriptorProto")
    assert decoded.get("name") == "a.proto" and decoded.get("package") == "pkg"
    assert decoded.list("dependency") == ["b.proto", "c.proto"] and decoded.list("public_dependency") == [1]
    [msg] = list(decoded.messages("message_type"))
    assert msg.type == "DescriptorProto" and msg.get("name") == "M"
    [fld] = list(msg.messages("field"))
    assert (fld.get("number"), fld.get("type"), fld.get("label")) == (1, 5, 1)
    [en] = list(decoded.messages("enum_type"))
    assert [v.get("number") for v in en.messages("value")] == [0, -1]
    assert decoded.start == 0 and decoded.end == len(data)
    assert repr(decoded) == "<FileDescriptorProto 'a.proto'>" and repr(Message("X")) == "<X>"


def test_unknown_fields_of_every_wire_type_are_kept():
    group = encode_tag(77, SGROUP) + varint_field(1, 2) + encode_tag(77, EGROUP)
    data = (len_field(1, "M") + varint_field(70, 9) + fixed64_field(71, 8) + len_field(72, b"\x01\x02")
            + fixed32_field(73, 7) + group)
    decoded = decode_message(data, "DescriptorProto")
    assert decoded.get("name") == "M"
    assert [(u.number, u.wire_type) for u in decoded.unknown] == [(70, VARINT), (71, I64), (72, LEN), (73, I32),
                                                                  (77, SGROUP)]
    assert decoded.unknown[0].value == 9 and decoded.unknown[2].value == b"\x01\x02"
    assert decoded.unknown[4].value == varint_field(1, 2)


def test_wrong_wire_types_are_rejected():
    with pytest.raises(ParseError, match="expected LEN"):
        decode_message(varint_field(1, 5), "DescriptorProto")
    with pytest.raises(ParseError, match="expected VARINT"):
        decode_message(fixed32_field(3, 5), "FieldDescriptorProto")
    with pytest.raises(ParseError, match="expected I64"):
        decode_message(varint_field(6, 5), "UninterpretedOption")


def test_packed_and_unpacked_repeated_scalars():
    unpacked = varint_field(10, 0) + varint_field(10, 2)
    packed = len_field(10, encode_varint(3) + encode_varint(4))
    decoded = decode_message(unpacked + packed, "FileDescriptorProto")
    assert decoded.list("public_dependency") == [0, 2, 3, 4]
    location = len_field(1, encode_varint(4) + encode_varint(0)) + len_field(2, b"\x01\x02\x03")
    assert decode_message(location, "SourceCodeInfo.Location").list("path") == [4, 0]


def test_packed_doubles_and_doubles():
    spec = schema.FieldSpec(1, "values", "double", True)
    data = len_field(1, encode_double(1.5) + encode_double(-2.0))
    budget = Budget()
    from proto_recover.core.message import decode_value
    assert decode_value(data, spec, read_field(data, 0, len(data)), "T", 0, budget) == [1.5, -2.0]
    truncated = len_field(1, encode_double(1.5)[:5])
    with pytest.raises(ParseError, match="truncated packed double"):
        decode_value(truncated, spec, read_field(truncated, 0, len(truncated)), "T", 0, budget)
    option = decode_message(fixed64_field(6, int.from_bytes(encode_double(0.25), "little")), "UninterpretedOption")
    assert option.get("double_value") == 0.25


def test_scalar_conversions():
    data = (varint_field(4, 7) + varint_field(5, (1 << 64) - 5) + len_field(7, b"\xff\x00"))
    decoded = decode_message(data, "UninterpretedOption")
    assert decoded.get("positive_int_value") == 7 and decoded.get("negative_int_value") == -5
    assert decoded.get("string_value") == b"\xff\x00"
    flags = decode_message(varint_field(5, 2) + varint_field(6, 0), "MethodDescriptorProto")
    assert flags.get("client_streaming") is True and flags.get("server_streaming") is False


def test_strings_must_be_utf8():
    with pytest.raises(ParseError, match="not valid UTF-8"):
        decode_message(len_field(1, b"\xff\xfe"), "DescriptorProto")


def test_singular_messages_merge_and_scalars_take_the_last_value():
    first = len_field(8, varint_field(1, 1) + len_field(999, len_field(3, "a")))
    second = len_field(8, varint_field(1, 0) + varint_field(2, 1) + len_field(999, len_field(3, "b")) +
                       varint_field(5000, 1))
    decoded = decode_message(len_field(1, "M") + varint_field(3, 1) + varint_field(3, 2) + first + second,
                             "FieldDescriptorProto")
    options = decoded.get("options")
    assert decoded.get("number") == 2
    assert options.get("ctype") == 0 and options.get("packed") is True
    assert [u.get("identifier_value") for u in options.messages("uninterpreted_option")] == ["a", "b"]
    assert [u.number for u in options.unknown] == [5000]
    nested = len_field(8, len_field(21, varint_field(1, 1))) + len_field(8, len_field(21, varint_field(2, 2)))
    features = decode_message(nested, "FieldDescriptorProto").get("options").get("features")
    assert features.get("field_presence") == 1 and features.get("enum_type") == 2


def test_store_replaces_a_scalar_and_appends_repeated():
    msg = Message("DescriptorProto")
    store(msg, schema.fields_of("DescriptorProto")[1], ["a", "b"])
    store(msg, schema.fields_of("DescriptorProto")[10], ["x"])
    store(msg, schema.fields_of("DescriptorProto")[10], ["y"])
    assert msg.get("name") == "b" and msg.list("reserved_name") == ["x", "y"]
    assert msg.set("name", "c") is msg and msg.get("name") == "c" and msg.has("name") and not msg.has("field")
    assert msg.list("name") == [] and list(msg.messages("reserved_name")) == []


def test_depth_and_field_limits():
    assert MAX_DEPTH <= 64  # the suite's recursion cap
    nested = len_field(1, "x")
    for _ in range(105):
        nested = len_field(3, len_field(1, "n") + nested)
    with pytest.raises(LimitError, match="nest too deeply"):
        decode_message(len_field(1, "top") + nested, "DescriptorProto")
    many = varint_field(10, 1) * 50
    with pytest.raises(LimitError, match="too many fields"):
        decode_message(many, "FileDescriptorProto", budget=Budget(10))
    with pytest.raises(LimitError):
        decode_message(len_field(10, encode_varint(1) * 50), "FileDescriptorProto", budget=Budget(10))


def test_span_checks():
    with pytest.raises(ParseError, match="outside the buffer"):
        decode_message(b"\x0a\x00", "DescriptorProto", 1, 5)
    with pytest.raises(ParseError):
        decode_message(b"\x0a\x00", "DescriptorProto", 2, 1)
    with pytest.raises(KeyError):
        decode_message(b"", "NoSuchMessage")


def test_to_dict_is_json_ready():
    options = varint_field(9, 3) + len_field(50, varint_field(1, 2)) + varint_field(60000, 4)
    data = file("a.proto", options=options) + len_field(9, b"")
    result = decode_message(data, "FileDescriptorProto").to_dict()
    assert result["options"]["optimize_for"] == "LITE_RUNTIME"
    assert result["options"]["features"] == {"field_presence": "IMPLICIT"}
    assert result["options"]["_unknown"] == [{"number": 60000, "wire_type": "VARINT", "value": 4}]
    odd = Message("FieldOptions")
    odd.values["ctype"] = 7
    odd.values["targets"] = [1, 99]
    assert odd.to_dict() == {"ctype": 7, "targets": ["TARGET_TYPE_FILE", 99]}
    unknown = Message("X")
    unknown.unknown.append(UnknownField(5, LEN, b"\x00\xff"))
    unknown.values["d"] = float("nan")
    unknown.values["e"] = float("-inf")
    unknown.values["f"] = float("inf")
    unknown.values["b"] = b"\x01"
    assert unknown.to_dict() == {"d": "nan", "e": "-inf", "f": "inf", "b": "AQ==",
                                 "_unknown": [{"number": 5, "wire_type": "LEN", "value": "AP8="}]}


def test_wire_type_ok_table():
    specs = schema.fields_of("FileDescriptorProto")
    assert wire_type_ok(specs[1], LEN) and not wire_type_ok(specs[1], VARINT)
    assert wire_type_ok(specs[10], VARINT) and wire_type_ok(specs[10], LEN) and not wire_type_ok(specs[10], I32)
    assert wire_type_ok(specs[14], VARINT) and not wire_type_ok(specs[14], LEN)
    double = schema.fields_of("UninterpretedOption")[6]
    assert wire_type_ok(double, I64) and not wire_type_ok(double, VARINT)


def test_unknown_field_helper():
    data = len_field(5, b"xy") + varint_field(6, 3)
    first = read_field(data, 0, len(data))
    second = read_field(data, first.next, len(data))
    assert unknown_field(data, first) == UnknownField(5, LEN, b"xy")
    assert unknown_field(data, second) == UnknownField(6, VARINT, 3)
