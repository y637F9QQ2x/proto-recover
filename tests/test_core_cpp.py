from __future__ import annotations

import struct

import pytest

from proto_recover.core import cpp
from proto_recover.core.image import MemoryImage, Region
from proto_recover.core.locate import locate
from proto_recover.core.message import decode_message

from protofixtures import expected, field, file, loaded, message


def test_names():
    assert cpp.filename_identifier("foo/bar-baz_q.proto") == "foo_2fbar_2dbaz_5fq_2eproto"
    # protoc's FilenameIdentifier hex-encodes each byte of the UTF-8 name (é is c3 a9), not the code point
    assert cpp.filename_identifier("é.proto") == "_c3_a9_2eproto"
    assert cpp.protodef_symbol("café/m.proto") == "descriptor_table_protodef_caf_c3_a9_2fm_2eproto"
    assert cpp.table_symbol("€.proto") == "descriptor_table__e2_82_ac_2eproto"  # a three-byte character
    assert cpp.protodef_symbol("a.proto") == "descriptor_table_protodef_a_2eproto"
    assert cpp.table_symbol("a.proto") == "descriptor_table_a_2eproto"
    assert cpp.namespace("fixtures.long") == "fixtures::long_" and cpp.namespace("") == ""
    assert cpp.itanium_name("a.b", "C") == "N1a1b1CE" and cpp.itanium_name("", "Top") == "3Top"
    assert cpp.itanium_name("x.int", "C") == "N1x4int_1CE"


def test_class_names_follow_the_generator_order():
    entry = message("MEntry", [field("key", 1, 9), field("value", 2, 9)], options=b"\x38\x01")
    data = file("a.proto", package="p", messages=[message("A", nested=[message("A1", nested=[message("A11")]),
                                                                     entry]), message("class")])
    names = cpp.class_names(decode_message(data, "FileDescriptorProto"))
    assert names == [("p.A.A1.A11", "A_A1_A11"), ("p.A.A1", "A_A1"), ("p.A.MEntry", "A_MEntry_DoNotUse"),
                     ("p.A", "A"), ("p.class", "class_")]


def test_class_names_under_a_keyword_parent_follow_protoc():
    # protoc's ClassName is ClassName(parent) + "_" + name, and the parent's is already "delete_"
    entry = message("XEntry", [field("key", 1, 9), field("value", 2, 9)], options=b"\x38\x01")
    data = file("k.proto", package="pkg", messages=[message("delete", nested=[message("Foo"), entry,
                                                                            message("int", nested=[message("If")])])])
    names = cpp.class_names(decode_message(data, "FileDescriptorProto"))
    assert names == [("pkg.delete.Foo", "delete__Foo"), ("pkg.delete.XEntry", "delete__XEntry_DoNotUse"),
                     ("pkg.delete.int.If", "delete__int_If"), ("pkg.delete.int", "delete__int"),
                     ("pkg.delete", "delete_")]
    rtti = cpp.itanium_name("pkg", "delete__Foo")
    assert rtti == "N3pkg11delete__FooE" and cpp.demangle(rtti) == "pkg::delete__Foo"


@pytest.mark.parametrize("name, result", [
    ("N8fixtures2p36StatusE", "fixtures::p3::Status"), ("3ten", "ten"), ("*N1a1bE", "a::b"),
    ("N1aE", "a"), ("X", None), ("N", None), ("N0E", None), ("N9aE", None), ("1a1b", None), ("", None),
])
def test_demangle(name, result):
    assert cpp.demangle(name) == result


@pytest.mark.parametrize("key", ["cpp36", "cpp321", "mingw"])
def test_tables_and_default_instances_of_the_fixture_builds(key):
    binary = loaded(key)
    labels = expected(key)["labels"]
    for found in locate(binary.image, binary.sections).found:
        [table] = cpp.find_tables(binary.image, found.address, found.size, found.name)
        assert table.address == labels[found.name]["table"]
        assert labels[found.name]["table_symbol"] == cpp.table_symbol(found.name)
        instances = cpp.instance_labels(binary.image, found.file, table)
        recorded = labels[found.name]["instances"]
        assert [(i.address, i.cpp_class, i.rtti) for i in instances] == [(a, c, r) for a, c, r, _s in recorded]
        assert all(i.rtti for i in instances) and len(instances) == table.num_messages
        for instance, (_a, cls, _r, symbol) in zip(instances, recorded):
            simple = cls.rsplit("::", 1)[-1]
            assert symbol is None or symbol.startswith(".") or simple in symbol, (symbol, cls)


def build_table_image(*, size=10, name=b"a.proto", count=1, rtti=b"N1p1ME", vtable_slot=True, code=True,
                      instance_vptr=True, num_deps=0):
    """A synthetic 64-bit image with a blob, a DescriptorTable, a default instance, its vtable and typeinfo."""
    rodata = bytearray(0x200)
    blob = 0x1000
    rodata[0:10] = b"\x0a\x07a.proto\x12"
    rodata[0x40:0x40 + len(name) + 1] = name + b"\x00"
    rodata[0x60:0x60 + len(rtti) + 1] = rtti + b"\x00"
    data = bytearray(0x200)  # mapped at 0x2000: the table, the instance array, the object, vtable and typeinfo
    struct.pack_into("<BBxxi", data, 0, 0, 0, size)
    struct.pack_into("<QQQQiiQQ", data, 8, blob, 0x1040, 0, 0, num_deps, count, 0, 0x2100)
    struct.pack_into("<Q", data, 0x100, 0x2180)
    struct.pack_into("<Q", data, 0x180, 0x2150 if instance_vptr else 0)
    struct.pack_into("<QQ", data, 0x140, 0, 0x2160)      # offset-to-top, typeinfo
    struct.pack_into("<Q", data, 0x150, 0x3000 if vtable_slot else 0x1000)
    struct.pack_into("<QQ", data, 0x160, 0, 0x1060)      # typeinfo: vtable of type_info, name
    regions = [Region(0x1000, bytes(rodata)), Region(0x2000, bytes(data), writable=True)]
    if code:
        regions.append(Region(0x3000, b"\xc3" * 16, executable=True))
    return MemoryImage(regions), decode_message(file("a.proto", package="p", messages=[message("M")]),
                                                 "FileDescriptorProto")


def test_synthetic_table_and_instance():
    img, f = build_table_image()
    [table] = cpp.find_tables(img, 0x1000, 10, "a.proto", refs=[0x2008])
    assert (table.address, table.num_messages, table.instances, table.num_deps) == (0x2000, 1, 0x2100, 0)
    [label] = cpp.instance_labels(img, f, table)
    assert (label.address, label.message, label.cpp_class, label.vtable, label.rtti) == (0x2180, "p.M", "p::M",
                                                                                         0x2150, True)


@pytest.mark.parametrize("kwargs", [dict(size=11), dict(name=b"b.proto"), dict(count=-1), dict(num_deps=-5)])
def test_tables_that_do_not_fit(kwargs):
    img, _f = build_table_image(**kwargs)
    assert cpp.find_tables(img, 0x1000, 10, "a.proto") == []


def test_instances_need_matching_counts_and_rtti():
    img, f = build_table_image(count=2)
    [table] = cpp.find_tables(img, 0x1000, 10, "a.proto")
    assert cpp.instance_labels(img, f, table) == []
    img, f = build_table_image(rtti=b"N5other1ME")
    assert cpp.instance_labels(img, f, cpp.find_tables(img, 0x1000, 10, "a.proto")[0]) == []
    img, f = build_table_image(rtti=b"N1p5OtherE")
    assert cpp.instance_labels(img, f, cpp.find_tables(img, 0x1000, 10, "a.proto")[0]) == []
    img, f = build_table_image(rtti=b"\xff\xfe")
    [label] = cpp.instance_labels(img, f, cpp.find_tables(img, 0x1000, 10, "a.proto")[0])
    assert not label.rtti and label.cpp_class == "p::M"


def test_vtables_without_code_or_rtti():
    img, f = build_table_image(vtable_slot=False)
    [label] = cpp.instance_labels(img, f, cpp.find_tables(img, 0x1000, 10, "a.proto")[0])
    assert label.vtable is None and not label.rtti
    img, f = build_table_image(code=False)
    [label] = cpp.instance_labels(img, f, cpp.find_tables(img, 0x1000, 10, "a.proto")[0])
    assert label.vtable == 0x2150 and label.rtti
    img, f = build_table_image(instance_vptr=False)
    [label] = cpp.instance_labels(img, f, cpp.find_tables(img, 0x1000, 10, "a.proto")[0])
    assert label.vtable is None


def test_vtable_and_typeinfo_edge_cases():
    img = MemoryImage([Region(0x1000, struct.pack("<QQQQ", 0x3000, 0, 0, 0x1018) + b"\x00" * 8),
                       Region(0x3000, b"\x00" * 16, executable=True)])
    assert cpp.vtable_of(img, 0x1000) is None  # points into code
    assert cpp.vtable_of(img, 0x1008) is None  # null
    assert cpp.vtable_of(img, 0x9000) is None  # unmapped
    assert cpp.typeinfo_name(img, 0x1008) is None  # no typeinfo pointer
    assert cpp.typeinfo_name(img, 0x1020) is None  # typeinfo without a name pointer
    named = MemoryImage([Region(0x1000, struct.pack("<QQ", 0, 0x1100) + bytes(0xF0) + struct.pack("<QQ", 0, 0x1200)
                                + bytes(0xF0) + b"\x00")])
    assert cpp.typeinfo_name(named, 0x1010) is None  # empty name


def test_null_instance_pointers_are_skipped():
    img, f = build_table_image()
    data = bytearray(img.regions[1].data)
    struct.pack_into("<Q", data, 0x100, 0)
    img = MemoryImage([img.regions[0], Region(0x2000, bytes(data), writable=True), img.regions[2]])
    assert cpp.instance_labels(img, f, cpp.find_tables(img, 0x1000, 10, "a.proto")[0]) == []


def test_a_table_whose_fields_are_unmapped():
    img = MemoryImage([Region(0x1000, b"\x0a\x07a.proto\x12" + bytes(0x36) + b"a.proto\x00"),
                       Region(0x2000, struct.pack("<BBxxiQQ", 0, 0, 10, 0x1000, 0x1040))])
    assert cpp.find_tables(img, 0x1000, 10, "a.proto") == []
