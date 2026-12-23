"""Windows (MSVC-style) PE32 and PE32+ images and the protobuf 3.12 to 3.14 DescriptorTable layout.

The images are synthetic (see tests/data/PROVENANCE.md): descriptors in
``.rdata``, the ``DescriptorTable`` in ``.data`` and the default instances in
``.bss``, whose vtable pointers are zero in the file because MSVC builds the
objects at run time.  One variant also gives an instance in ``.data`` a vtable
with a CompleteObjectLocator in front of it, as MSVC RTTI does; the analysis
reads only Itanium RTTI and must leave such an object count-named.
"""

from __future__ import annotations

import random
import struct
from typing import Dict, List, Tuple

import pytest

from proto_recover import bn_adapter as adapter
from proto_recover.core import cpp
from proto_recover.core.binfmt import load_binary
from proto_recover.core.image import MemoryImage, Region
from proto_recover.core.message import decode_message
from proto_recover.core.recover import analyze_file, analyze_image
from proto_recover.core.report import export_json, markdown_report

from bnviews import view_from_image
from protofixtures import file, message

NAME = "msvc/m.proto"
BLOB = file(NAME, package="fixtures.msvc", syntax="proto3",
            messages=[message("Outer", nested=[message("Inner")]), message("Plain")])
#: Default instances in the order protoc's C++ generator lists them (nested messages before their parent).
CLASSES = ("fixtures::msvc::Outer_Inner", "fixtures::msvc::Outer", "fixtures::msvc::Plain")
MESSAGES = ("fixtures.msvc.Outer.Inner", "fixtures.msvc.Outer", "fixtures.msvc.Plain")
RVA = {".text": 0x1000, ".rdata": 0x2000, ".data": 0x3000, ".bss": 0x4000}
FLAGS = {".text": 0x60000020, ".rdata": 0x40000040, ".data": 0xC0000040, ".bss": 0xC0000080}


def _table(layout: str, p: int, refs: Dict[str, int]) -> bytes:
    """A DescriptorTable of ``layout`` with the members the analysis reads (the others zero)."""
    pack = "<Q" if p == 8 else "<I"
    size = 16 + 11 * p
    out = bytearray(size)

    def ptr(at: int, value: int) -> None:
        struct.pack_into(pack, out, at, value)

    if layout == cpp.LAYOUT_3_15:
        struct.pack_into("<i", out, 4, len(BLOB))
        ptr(8, refs["blob"])
        ptr(8 + p, refs["name"])
        struct.pack_into("<ii", out, 8 + 4 * p, 0, len(CLASSES))
        ptr(16 + 5 * p, refs["instances"])
    else:  # two bools padded to a pointer, then pointers and ints at their natural (ILP32 or LP64) offsets
        ptr(p, refs["blob"])
        ptr(2 * p, refs["name"])
        struct.pack_into("<i", out, 3 * p, len(BLOB))
        struct.pack_into("<ii", out, 7 * p, 1, 0)  # num_sccs, num_deps
        ptr(8 * p + 8, refs["instances"])
        struct.pack_into("<i", out, 11 * p + 8, len(CLASSES))
    return bytes(out)


def msvc_pe(p: int, layout: str, rtti_object: bool = False) -> Tuple[bytes, Dict[str, int], List[int]]:
    """A PE image (PE32 for ``p`` 4, PE32+ for 8); returns it, addresses of interest and the instance addresses."""
    base = 0x140000000 if p == 8 else 0x400000
    pack = "<Q" if p == 8 else "<I"
    at = {name: base + rva for name, rva in RVA.items()}
    rdata = bytearray(BLOB + b"\x00" * 8)
    refs = {"blob": at[".rdata"], "name": at[".rdata"] + len(rdata)}
    rdata += NAME.encode() + b"\x00"
    rdata += bytes(-len(rdata) % 16)
    col = at[".rdata"] + len(rdata)
    if p == 8:  # signature 1, offset, cdOffset, then RVAs of the TypeDescriptor, the class hierarchy and itself
        rdata += struct.pack("<IIIiii", 1, 0, 0, 0x2F00, 0x2F80, col - base)
    else:  # signature 0, offset, cdOffset, then absolute pointers
        rdata += struct.pack("<IIIII", 0, 0, 0, at[".rdata"] + 0xF00, at[".rdata"] + 0xF80)
    rdata += bytes(-len(rdata) % 16)
    rdata += struct.pack(pack, col)  # vtable[-1]: the CompleteObjectLocator
    vtable = at[".rdata"] + len(rdata)
    rdata += struct.pack(pack, at[".text"] + 0x10) * 2  # virtual functions
    bss_objects = [at[".bss"] + 0x40 * index for index in range(len(CLASSES))]
    data = bytearray()
    table_at = at[".data"]
    instances = at[".data"] + 0x80
    refs["instances"] = instances
    refs["table"] = table_at
    refs["vtable"] = vtable
    data += _table(layout, p, refs).ljust(0x80, b"\x00")
    objects = list(bss_objects)
    if rtti_object:
        objects[-1] = at[".data"] + 0x100  # Plain lives in .data with its vtable in place
    data += b"".join(struct.pack(pack, obj) for obj in objects)
    data = data.ljust(0x100, b"\x00")
    if rtti_object:
        data += struct.pack(pack, vtable) + bytes(0x18)
    bodies = {".text": bytes(0x40), ".rdata": bytes(rdata), ".data": bytes(data), ".bss": b""}
    sizes = {".text": 0x40, ".rdata": len(rdata), ".data": len(data), ".bss": 0x100}
    optional_size = 0xF0 if p == 8 else 0xE0
    out = bytearray(0x400)
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, 0x80)
    sections = list(RVA)
    struct.pack_into("<4sHHIIIHH", out, 0x80, b"PE\x00\x00", 0x8664 if p == 8 else 0x14C, len(sections), 0, 0, 0,
                     optional_size, 0x22)
    optional = 0x98
    struct.pack_into("<H", out, optional, 0x20B if p == 8 else 0x10B)
    if p == 8:
        struct.pack_into("<Q", out, optional + 24, base)
    else:
        struct.pack_into("<I", out, optional + 28, base)
    struct.pack_into("<I", out, optional + 60, 0x400)
    raw = 0x400
    table = optional + optional_size
    for index, name in enumerate(sections):
        body = bodies[name]
        raw_size = (len(body) + 0x1FF) & ~0x1FF
        struct.pack_into("<8sIIIIIIHHI", out, table + 40 * index, name.encode(), sizes[name], RVA[name], raw_size,
                         raw if body else 0, 0, 0, 0, 0, FLAGS[name])
        if body:
            out += bytes(raw - len(out)) + body + bytes(raw_size - len(body))
            raw += raw_size
    return bytes(out), refs, objects


@pytest.mark.parametrize("p", [4, 8])
@pytest.mark.parametrize("layout", [cpp.LAYOUT_3_15, cpp.LAYOUT_3_12])
@pytest.mark.parametrize("rtti_object", [False, True])
def test_msvc_style_tables_are_found_and_count_named(p, layout, rtti_object):
    data, refs, objects = msvc_pe(p, layout, rtti_object)
    binary = load_binary(data)
    assert (binary.format, binary.image.ptrsize) == ("pe", p)
    recovery = analyze_file(data)
    [item] = recovery.files
    assert item.name == NAME and item.flavor == "cpp"
    [table] = item.cpp_tables
    assert table.table.address == refs["table"] and table.table.layout == layout
    assert table.table.num_messages == len(CLASSES) and table.table.instances == refs["instances"]
    labels = [(i.address, i.message, i.cpp_class, i.rtti) for i in table.instances]
    assert labels == [(obj, msg, cls, False) for obj, msg, cls in zip(objects, MESSAGES, CLASSES)]
    vtables = [i.vtable for i in table.instances]
    assert vtables[:2] == [None, None]  # zero in the file: built at run time
    assert vtables[2] == (refs["vtable"] if rtti_object else None)  # a vtable, but no Itanium RTTI to read
    exported = export_json(recovery)["files"][0]["cpp_tables"][0]
    assert exported["layout"] == layout
    note = "(protobuf 3.12 to 3.14 layout)"
    assert (note in markdown_report(recovery, "t", "app")) == (layout == cpp.LAYOUT_3_12)


def test_msvc_style_vtables_are_not_read_as_itanium_rtti():
    data, refs, _objects = msvc_pe(8, cpp.LAYOUT_3_15, True)
    image = load_binary(data).image
    plain = image.read_pointer(refs["instances"] + 2 * 8)
    assert cpp.vtable_of(image, plain) == refs["vtable"]
    assert cpp.typeinfo_name(image, refs["vtable"]) is None
    data, refs, _objects = msvc_pe(4, cpp.LAYOUT_3_15, True)
    image = load_binary(data).image
    assert cpp.typeinfo_name(image, refs["vtable"]) is None


def test_a_table_matching_neither_layout_is_not_taken():
    data, refs, _objects = msvc_pe(8, cpp.LAYOUT_3_12)
    image = load_binary(data).image
    assert len(cpp.find_tables(image, refs["blob"], len(BLOB), NAME)) == 1
    assert cpp.find_tables(image, refs["blob"], len(BLOB) + 1, NAME) == []  # the size fits no layout


@pytest.mark.parametrize("p", [4, 8])
def test_legacy_tables_are_named_but_not_typed(p):
    data, refs, _objects = msvc_pe(p, cpp.LAYOUT_3_12)
    binary = load_binary(data)
    view = view_from_image(binary.image)
    recovery = analyze_image(adapter.image_from_view(view), adapter.section_hints(view), adapter.symbol_hints(view))
    summary = adapter.apply_recovery(view, recovery)
    assert summary.errors == 0 and summary.tables == 0 and summary.instances == len(CLASSES)
    assert view.get_symbol_at(refs["table"]).name == cpp.table_symbol(NAME)
    assert view.get_data_var_at(refs["table"]) is None
    assert "protobuf 3.12 to 3.14 layout" in view.get_comment_at(refs["table"])
    current = msvc_pe(p, cpp.LAYOUT_3_15)
    view = view_from_image(load_binary(current[0]).image)
    recovery = analyze_image(adapter.image_from_view(view))
    assert adapter.apply_recovery(view, recovery).tables == 1
    assert "layout" not in view.get_comment_at(current[1]["table"])


def test_mutated_legacy_tables_never_raise():
    """The legacy layout reads the image like the current one: mutated tables give bounded matches, no exception."""
    rng = random.Random(3012)
    decoded = decode_message(BLOB, "FileDescriptorProto")
    for p in (4, 8):
        data, refs, _objects = msvc_pe(p, cpp.LAYOUT_3_12)
        image = load_binary(data).image
        region = image.region_at(refs["table"])
        for _ in range(1000):  # 2000 mutations in all
            body = bytearray(region.data)
            for _edit in range(rng.randint(1, 6)):
                body[rng.randrange(0x80 + p * len(CLASSES))] = rng.randrange(256)
            mutated = MemoryImage([r if r is not region else Region(r.start, bytes(body), r.name, r.readable,
                                                                     r.writable, r.executable)
                                   for r in image.regions], ptrsize=p)
            for table in cpp.find_tables(mutated, refs["blob"], len(BLOB), NAME):
                assert table.layout in (cpp.LAYOUT_3_15, cpp.LAYOUT_3_12)
                assert 0 <= table.num_messages <= cpp.MAX_MESSAGES and 0 <= table.num_deps <= cpp.MAX_DEPS
                assert len(cpp.instance_labels(mutated, decoded, table)) <= len(CLASSES)
