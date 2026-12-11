from __future__ import annotations

import pytest

from proto_recover.core import schema


def test_every_reference_names_a_known_type():
    for message, fields in schema.MESSAGES.items():
        for number, spec in fields.items():
            assert number == spec.number and 1 <= number <= (1 << 29) - 1
            if spec.kind == "message":
                assert spec.ref in schema.MESSAGES, (message, spec)
            elif spec.kind == "enum":
                assert spec.ref in schema.ENUMS, (message, spec)
            else:
                assert spec.kind in {"string", "bytes", "bool", "int32", "int64", "uint64", "double"}
                assert not spec.ref


def test_field_names_are_unique_per_message():
    for message in schema.MESSAGES:
        names = [s.name for s in schema.fields_of(message).values()]
        assert len(names) == len(set(names)) == len(schema.fields_by_name(message))


def test_the_descriptor_fields_protoc_writes():
    file = schema.fields_of("FileDescriptorProto")
    assert {n: (s.name, s.repeated) for n, s in file.items()} == {
        1: ("name", False), 2: ("package", False), 3: ("dependency", True), 4: ("message_type", True),
        5: ("enum_type", True), 6: ("service", True), 7: ("extension", True), 8: ("options", False),
        9: ("source_code_info", False), 10: ("public_dependency", True), 11: ("weak_dependency", True),
        12: ("syntax", False), 14: ("edition", False), 15: ("option_dependency", True)}
    assert schema.field_by_name("FieldDescriptorProto", "proto3_optional").number == 17
    assert schema.field_by_name("FeatureSet", "enforce_proto_limits").number == 9
    assert schema.field_by_name("Nope", "name") is None
    assert schema.fields_by_name("Nope") == {}


def test_enums():
    assert schema.enum_name("Edition", 1000) == "EDITION_2023"
    assert schema.enum_name("Edition", 1002) == "EDITION_2026"
    assert schema.enum_name("FieldDescriptorProto.Type", 10) == "TYPE_GROUP"
    assert schema.enum_name("FieldDescriptorProto.Type", 99) is None
    assert schema.enum_name("Nope", 1) is None
    assert schema.enum_number("FileOptions.OptimizeMode", "LITE_RUNTIME") == 3
    assert schema.enum_number("FeatureSet.Utf8Validation", "VERIFY") == 2
    assert schema.enum_number("Nope", "X") is None
    with pytest.raises(KeyError):
        schema.fields_of("Nope")


def test_known_extensions_point_at_known_messages():
    for (extendee, number), ext in schema.KNOWN_EXTENSIONS.items():
        assert ext.extendee == extendee and ext.number == number
        assert extendee in schema.MESSAGES and ext.message in schema.MESSAGES
        assert ext.files and all(f.startswith("google/protobuf/") for f in ext.files)
    assert schema.KNOWN_EXTENSIONS[("FeatureSet", 1000)].full_name == "pb.cpp"


def test_tables_are_read_only():
    with pytest.raises(TypeError):
        schema.MESSAGES["X"] = {}  # type: ignore[index]
    with pytest.raises(TypeError):
        schema.ENUMS["Edition"][5] = "X"  # type: ignore[index]
