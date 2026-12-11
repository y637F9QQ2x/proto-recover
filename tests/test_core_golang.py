from __future__ import annotations

import struct

import pytest

from proto_recover.core import golang
from proto_recover.core.image import MemoryImage, Region
from proto_recover.core.locate import locate
from proto_recover.core.message import decode_message

from protofixtures import expected, field, file, loaded, message, method, service


def test_names():
    assert golang.go_sanitized("foo/bar.proto") == "foo_bar_proto"
    assert golang.go_sanitized("1.proto") == "_1_proto" and golang.go_sanitized("func") == "_func"
    assert golang.go_sanitized("é/ü.proto") == "é_ü_proto" and golang.go_sanitized("") == "_"
    assert golang.raw_desc_var("fixtures/p3.proto") == "file_fixtures_p3_proto_rawDesc"
    assert golang.go_types_var("fixtures/p3.proto") == "file_fixtures_p3_proto_goTypes"
    assert golang.legacy_var("fixtures/legacy.proto") == "fileDescriptor_e536998f61b2aaca"


def test_import_path():
    with_option = decode_message(file("a.proto", options=b"\x5a\x0bexample.com"), "FileDescriptorProto")
    with_name = decode_message(file("a.proto", options=b"\x5a\x0eexample.com;ex"), "FileDescriptorProto")
    without = decode_message(file("a.proto"), "FileDescriptorProto")
    assert golang.go_import_path(with_option) == "example.com" and golang.go_import_path(with_name) == "example.com"
    assert golang.go_import_path(without) == ""


def test_layout_matches_protoc_gen_go_for_the_p3_fixture():
    binary = loaded("go")
    found = next(f for f in locate(binary.image).found if f.name == "fixtures/p3.proto")
    layout = golang.go_types_layout(found.file)
    assert [(e.kind, e.name) for e in layout] == [
        ("enum", "fixtures.p3.Color"), ("enum", "fixtures.p3.Outer.Inner"), ("message", "fixtures.p3.Status"),
        ("message", "fixtures.p3.Option"), ("message", "fixtures.p3.Outer"), ("message", "fixtures.p3.Outer.Status"),
        ("map entry", "fixtures.p3.Outer.ByNameEntry"), ("map entry", "fixtures.p3.Outer.ColorsEntry"),
        ("map entry", "fixtures.p3.Outer.FlagsEntry"), ("dependency message", "google.protobuf.Any"),
        ("dependency message", "google.protobuf.Timestamp"), ("dependency message", "google.protobuf.Empty")]


def test_flattened_order_and_dependency_sources():
    data = file("o.proto", package="ord", messages=[
        message("A", [field("w", 1, 11, 3, ".x.W", options=b"\x50\x01"), field("e", 2, 14, type_name=".x.E"),
                      field("t", 3, None, type_name=".x.T")],
                nested=[message("A1", nested=[message("A11")]), message("A2")],
                extensions=[field("ae", 100, 11, type_name=".x.V", extendee=".x.Ext")]),
        message("B", nested=[message("B1")])],
        extensions=[field("fe", 101, 14, type_name=".x.FE", extendee=".x.Ext2")],
        services=[service("S", [method("M", ".x.In", ".x.Out"), method("N", ".ord.A", ".x.In")])])
    layout = golang.go_types_layout(decode_message(data, "FileDescriptorProto"))
    assert [(e.kind, e.name) for e in layout] == [
        ("message", "ord.A"), ("message", "ord.B"), ("message", "ord.A.A1"), ("message", "ord.A.A2"),
        ("message", "ord.A.A1.A11"), ("message", "ord.B.B1"),
        ("dependency enum", "x.E"), ("dependency message", "x.T"), ("dependency message", "x.Ext2"),
        ("dependency message", "x.Ext"), ("dependency enum", "x.FE"), ("dependency message", "x.V"),
        ("dependency message", "x.In"), ("dependency message", "x.Out")]


def test_go_types_tables_of_the_go_fixture():
    binary = loaded("go")
    labels = expected("go")["labels"]
    for found in locate(binary.image).found:
        match = golang.match_go_types(binary.image, golang.go_types_layout(found.file))
        wanted = labels[found.name].get("go_types")
        if wanted is None:
            assert match is None, found.name
            continue
        assert match.header == wanted and match.kinds_checked
        assert labels[found.name]["go_types_symbol"].endswith(golang.go_types_var(found.name))


def synthetic(entries, *, kinds=(22,), extra_header=False):
    """``entries``: (type pointer or None, data pointer) pairs written as a goTypes backing array."""
    rodata = bytearray(0x400)
    for index, kind in enumerate(kinds):
        rodata[index * 0x40 + 23] = kind
    array = bytearray()
    for rtype, value in entries:
        array += struct.pack("<QQ", rtype or 0, value)
    data = bytearray(0x200)
    data[0x100:0x100 + len(array)] = array
    struct.pack_into("<QQQ", data, 0x10, 0x2100, len(entries), len(entries))
    if extra_header:
        struct.pack_into("<QQQ", data, 0x40, 0x2100, len(entries), len(entries))
    return MemoryImage([Region(0x1000, bytes(rodata)), Region(0x2000, bytes(data), writable=True),
                        Region(0x3000, bytes(16), writable=True)])


ENUM = golang.GoTypeEntry("enum", "p.E")
MSG = golang.GoTypeEntry("message", "p.M")
MAP = golang.GoTypeEntry("map entry", "p.M.XEntry")
DEP = golang.GoTypeEntry("dependency message", "q.D")


def test_synthetic_match_and_kind_check():
    img = synthetic([(0x1040, 0x3000), (0x1000, 0), (None, 0), (0x1000, 0)], kinds=(22, 5))
    match = golang.match_go_types(img, [ENUM, MSG, MAP, DEP])
    assert match.header == 0x2010 and match.array == 0x2100 and match.kinds_checked
    assert [e.kind for e, _t, _d in match.entries] == ["enum", "message", "map entry", "dependency message"]
    unchecked = golang.match_go_types(synthetic([(0x1000, 0x3000), (0x1000, 0)], kinds=(22,)), [ENUM, MSG])
    assert unchecked is not None and not unchecked.kinds_checked


@pytest.mark.parametrize("entries, layout", [
    ([(0x1000, 0x3000)], [MSG]),            # message with data
    ([(0x1000, 0)], [ENUM]),                # enum without data
    ([(0x1000, 0x9000)], [ENUM]),           # enum data unmapped
    ([(0x2100, 0)], [MSG]),                 # type pointer into writable data
    ([(None, 0)], [MSG]),                   # message without type
    ([(0x1000, 0)], [MAP]),                 # map entry with a type
])
def test_synthetic_mismatches(entries, layout):
    assert golang.match_go_types(synthetic(entries), layout) is None


def test_ambiguity_and_degenerate_layouts():
    assert golang.match_go_types(synthetic([(0x1000, 0)], extra_header=True), [MSG]) is None
    assert golang.match_go_types(synthetic([]), []) is None
    assert golang.match_go_types(synthetic([(None, 0)]), [MAP]) is None
    img = MemoryImage([Region(0x2000, struct.pack("<QQQ", 0x9000, 1, 1), writable=True)])
    assert golang.match_go_types(img, [MSG]) is None
    img = MemoryImage([Region(0x2000, struct.pack("<QQQ", 0x2000, 9, 9), writable=True)])
    assert golang.match_go_types(img, [MSG] * 9) is None
