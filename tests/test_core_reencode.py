"""Decoding is lossless: re-encoding every decoded descriptor reproduces the blob byte for byte.

protoc and protoc-gen-go serialize canonically (known fields in field-number
order, packed only where descriptor.proto says so), so an encoder written
straight from the schema must give back the exact bytes the toolchains
produced (recorded in tests/data/*.binpb).  The two differ in one place:
protoc (C++) writes extension fields in number order among the others,
protobuf-go writes them before all other fields.  The decoder keeps extensions
as unknown fields, so the encoder places those of an options or feature
message (numbers from 1000) in the Go order for Go builds.  A decoder that
dropped, mistyped or misread any value would fail here, independently of the
.proto printer.
"""

from __future__ import annotations

import struct

import pytest

from proto_recover.core import schema
from proto_recover.core.message import Message, UnknownField
from proto_recover.core.recover import analyze_image
from proto_recover.core.wire import I32, I64, LEN, SGROUP, VARINT, encode_tag, encode_varint

from protofixtures import BINARIES, descriptor_blobs, descriptor_set_bytes, loaded

#: Repeated scalars that descriptor.proto declares [packed = true].
PACKED = {("SourceCodeInfo.Location", "path"), ("SourceCodeInfo.Location", "span")}


def scalar(kind: str, value) -> bytes:
    if kind == "bool":
        return encode_varint(1 if value else 0)
    if kind == "double":
        return struct.pack("<d", value)
    return encode_varint(value)  # int32/int64/enum (negative: ten bytes, as protoc writes), uint64


#: Messages with extension ranges (from 1000) that descriptors carry.
EXTENDABLE = {"FileOptions", "MessageOptions", "FieldOptions", "OneofOptions", "EnumOptions", "EnumValueOptions",
              "ServiceOptions", "MethodOptions", "ExtensionRangeOptions", "FeatureSet"}


def encode(message: Message, *, go: bool = False) -> bytes:
    """``message`` serialized canonically, in protoc's field order or (``go``) protobuf-go's."""
    out = bytearray()
    extensions = [u for u in message.unknown if message.type in EXTENDABLE and u.number >= 1000]
    others = [u for u in message.unknown if not (message.type in EXTENDABLE and u.number >= 1000)]
    if go:
        for item in sorted(extensions, key=lambda u: u.number):
            out += unknown(item)
    specs = schema.fields_by_name(message.type)
    for name in sorted(message.values, key=lambda n: specs[n].number):
        spec = specs[name]
        values = message.values[name] if spec.repeated else [message.values[name]]
        if (message.type, name) in PACKED:
            payload = b"".join(scalar(spec.kind, v) for v in values)
            out += encode_tag(spec.number, LEN) + encode_varint(len(payload)) + payload
            continue
        for value in values:
            if spec.kind in ("string", "bytes", "message"):
                payload = encode(value, go=go) if spec.kind == "message" else (
                    value.encode("utf-8") if isinstance(value, str) else value)
                out += encode_tag(spec.number, LEN) + encode_varint(len(payload)) + payload
            else:
                out += encode_tag(spec.number, I64 if spec.kind == "double" else VARINT) + scalar(spec.kind, value)
    for item in (others if go else extensions + others):
        out += unknown(item)
    return bytes(out)


def unknown(item: UnknownField) -> bytes:
    if item.wire_type == VARINT:
        return encode_tag(item.number, VARINT) + encode_varint(item.value)
    if item.wire_type == I64:
        return encode_tag(item.number, I64) + item.value.to_bytes(8, "little")
    if item.wire_type == I32:
        return encode_tag(item.number, I32) + item.value.to_bytes(4, "little")
    if item.wire_type == SGROUP:
        return encode_tag(item.number, SGROUP) + item.value + encode_tag(item.number, 4)
    return encode_tag(item.number, LEN) + encode_varint(len(item.value)) + item.value


def test_every_fixture_descriptor_reencodes_exactly():
    data = descriptor_set_bytes()
    blobs = descriptor_blobs()
    assert len(blobs) == 9
    for blob in blobs:
        assert encode(blob.file) == bytes(data[blob.start:blob.end]), blob.name


@pytest.mark.parametrize("key", sorted(BINARIES))
def test_descriptors_found_in_the_fixture_binaries_reencode_exactly(key):
    binary = loaded(key)
    recovery = analyze_image(binary.image, binary.sections, binary.symbols)
    assert recovery.files
    for item in recovery.files:
        go = item.flavor in ("go", "go-legacy")
        for copy in item.copies:
            assert encode(copy.file, go=go) == copy.data, (key, copy.name, copy.method)


def test_the_go_order_is_what_tells_the_builds_apart():
    """The Go and C++ builds of ed2023.proto decode to the same descriptor (protoc hands plugins json_name
    entries that the C++ generator does not embed) yet serialize the [pb.cpp] feature in different places."""
    go_build = analyze_image(*_parts("go")).file("fixtures/ed2023.proto")
    cpp_build = analyze_image(*_parts("cpp36")).file("fixtures/ed2023.proto")
    assert _without_json_names(go_build.file.to_dict()) == _without_json_names(cpp_build.file.to_dict())
    assert go_build.found.data != cpp_build.found.data
    assert encode(go_build.file, go=True) == go_build.found.data != encode(go_build.file)
    assert encode(cpp_build.file) == cpp_build.found.data


def _without_json_names(value):
    if isinstance(value, dict):
        return {k: _without_json_names(v) for k, v in value.items() if k != "json_name"}
    if isinstance(value, list):
        return [_without_json_names(v) for v in value]
    return value


def _parts(key: str):
    binary = loaded(key)
    return binary.image, binary.sections, binary.symbols


def test_the_encoder_covers_every_wire_type():
    message = Message("FileDescriptorProto")
    message.set("name", "x.proto").set("public_dependency", [0, -1])
    message.unknown += [UnknownField(90, VARINT, 5), UnknownField(91, I64, 7), UnknownField(92, I32, 9),
                        UnknownField(93, SGROUP, b"\x08\x01"), UnknownField(94, LEN, b"ab")]
    options = Message("UninterpretedOption").set("double_value", 1.5).set("positive_int_value", 1 << 63)
    message.set("options", Message("FileOptions").set("uninterpreted_option", [options]))
    from proto_recover.core.message import decode_message

    again = decode_message(encode(message), "FileDescriptorProto")
    assert again.to_dict() == message.to_dict()
