"""Mutation fuzzing: malformed input only ever raises ParseError, and nothing printed can break out of syntax."""

from __future__ import annotations

import gzip
import os
import random
import struct
import time
import zlib

import pytest

from proto_recover.core import schema
from proto_recover.core.binfmt import load_binary
from proto_recover.core.cpp import MAX_MESSAGES
from proto_recover.core.descriptor import parse_descriptor_set, read_file_descriptor
from proto_recover.core.emit import EmitOptions, render_file
from proto_recover.core.errors import ParseError
from proto_recover.core.golang import GoTypeEntry, GoTypesBudget, go_types_layout, match_go_types
from proto_recover.core.image import MemoryImage, Region, SymbolHint
from proto_recover.core.locate import LocateOptions, locate
from proto_recover.core.message import decode_message
from proto_recover.core.recover import RecoverOptions, analyze_image, export_plan
from proto_recover.core.registry import Registry
from proto_recover.core.wire import encode_varint

from protofixtures import (FIXTURE_FILES, GO_TRAP_DATA, TABLE_BLOB, TABLE_DATA, binary_bytes, blob_bytes,
                           cpp_table_image, descriptor_set_bytes, enum, field, file, go_types_candidates,
                           go_types_trap, go_types_trap_blob, group_tower, marshal_bytes, message)

ITERATIONS = 2500
#: Opt-in clock bounds (``PROTO_RECOVER_PERF=1``, as in test_core_hostile): the work and every functional
#: assertion run either way.
PERF = os.environ.get("PROTO_RECOVER_PERF") == "1"
#: Mutations of each crafted shape of test_core_hostile (on top of the per-parser runs).
HOSTILE_ROUNDS = ITERATIONS // 10


def mutate(rng: random.Random, data: bytes) -> bytes:
    buf = bytearray(data)
    for _ in range(rng.randint(1, 6)):
        choice = rng.random()
        if not buf:
            buf += bytes([rng.randrange(256)])
        position = rng.randrange(len(buf))
        if choice < 0.35:
            buf[position] ^= 1 << rng.randrange(8)
        elif choice < 0.55:
            buf[position] = rng.choice((0x00, 0x0A, 0x12, 0x22, 0x80, 0xFF, rng.randrange(256)))
        elif choice < 0.7:
            del buf[position:position + rng.randint(1, 8)]
        elif choice < 0.85:
            buf[position:position] = encode_varint(rng.choice((0, 1, 127, 128, 2**31, 2**64 - 1, rng.randrange(1 << 20))))
        else:
            del buf[rng.randrange(len(buf)):]
    return bytes(buf)


def outside_literals(line: str) -> str:
    """``line`` without the contents of its ``"`` and ``'`` literals (backslash escapes included)."""
    out = []
    quote = ""
    escaped = False
    for char in line:
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
            continue
        if char in "'\"":
            quote = char
        out.append(char)
    return "".join(out)


def check_rendering(text: str) -> None:
    for line in text.split("\n"):
        assert all(ord(c) >= 0x20 or c == "\t" for c in line), repr(line)
        if line.lstrip().startswith("//"):
            continue
        assert line.replace("\\\\", "").replace('\\"', "").count('"') % 2 == 0, line
        code = outside_literals(line)
        assert "/*" not in code and "//" not in code, line  # a comment would hide the rest of the line


@pytest.mark.parametrize("seed", range(5))
def test_mutated_descriptors_raise_only_parse_errors_and_render_safely(seed):
    rng = random.Random(seed)
    sources = [blob_bytes(name) for name in FIXTURE_FILES]
    decoded = 0
    for _ in range(ITERATIONS // 5):
        data = mutate(rng, rng.choice(sources))
        for length in (None, len(data)):
            try:
                blob = read_file_descriptor(data, 0, length=length) if data else None
            except ParseError:
                continue
            if blob is None:
                continue
            decoded += 1
            rendered = render_file(blob.file, Registry([blob.file]), EmitOptions(short_names=rng.random() < 0.7))
            check_rendering(rendered.text)
    assert decoded > 0


def test_random_messages_of_every_type():
    rng = random.Random(99)
    types = sorted(schema.MESSAGES)
    for _ in range(ITERATIONS):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 48)))
        try:
            decode_message(data, rng.choice(types))
        except ParseError:
            pass


def test_locate_on_noisy_images_with_mutated_and_compressed_blobs():
    rng = random.Random(7)
    sources = [blob_bytes(name) for name in FIXTURE_FILES]
    for _ in range(ITERATIONS):
        parts = []
        for _part in range(rng.randint(1, 2)):
            blob = rng.choice(sources)
            if rng.random() < 0.5:
                blob = mutate(rng, blob)
            if rng.random() < 0.2:
                blob = zlib.compress(blob)
            parts.append(bytes(rng.randrange(256) for _ in range(rng.randint(0, 16))) + blob)
        image = MemoryImage([Region(0x10000, b"".join(parts))])
        result = locate(image, options=LocateOptions(max_streams=64))
        for found in result.found:
            again = read_file_descriptor(found.data, 0, length=len(found.data))
            assert again.name == found.name
        recovery = analyze_image(image)
        for item in export_plan(recovery, include_well_known=True):
            check_rendering(item.text)


def test_mutated_descriptor_sets_raise_only_parse_errors():
    rng = random.Random(11)
    original = descriptor_set_bytes()
    parsed = 0
    for _ in range(ITERATIONS):
        try:
            blobs = parse_descriptor_set(mutate(rng, original))
        except ParseError:
            continue
        parsed += 1
        assert all(blob.exact for blob in blobs)
    assert parsed > 0


@pytest.mark.parametrize("key", ["macho", "mingw", "cpp36"])
def test_mutated_binary_headers_never_escape_as_other_errors(key):
    rng = random.Random(len(key))
    original = binary_bytes(key)
    head = original[:4096]
    for _ in range(ITERATIONS):
        data = mutate(rng, head) + original[4096:] if rng.random() < 0.8 else mutate(rng, original[:rng.randint(4, 600)])
        binary = load_binary(data)
        assert binary.format in ("elf", "pe", "macho", "raw")


def mutated_image(rng: random.Random, image: MemoryImage) -> MemoryImage:
    return MemoryImage([Region(r.start, mutate(rng, r.data), r.name, writable=r.writable) for r in image.regions])


def test_mutated_hostile_shapes_stay_bounded():
    """The crafted shapes of test_core_hostile (shared group bodies, long import paths, tables sharing one
    instance array, goTypes headers sharing one array), mutated: only ParseError escapes and output is safe."""
    rng = random.Random(2027)
    blobs = [group_tower(6), file("d.proto", package="p", syntax="proto3", deps=["a/" * 500 + "x.proto"],
                                  messages=[message("M")])]
    for _ in range(HOSTILE_ROUNDS):
        data = mutate(rng, rng.choice(blobs))
        for length in (None, len(data)):
            try:
                blob = read_file_descriptor(data, 0, length=length) if data else None
            except ParseError:
                continue
            if blob is None:
                continue
            registry = Registry([blob.file])
            registry.missing_dependencies(blob.name, blob.file)
            check_rendering(render_file(blob.file, registry).text)
    shared = cpp_table_image(file("t.proto", package="p", syntax="proto3", messages=[message(f"M{i}")
                                                                                  for i in range(20)]),
                             "t.proto", 20, tables=8)
    headers = go_types_candidates([(22, 20), (5, 20)])
    layout = [GoTypeEntry("message", "p.M")]
    for _ in range(HOSTILE_ROUNDS):
        for item in export_plan(analyze_image(mutated_image(rng, shared)), include_well_known=True):
            check_rendering(item.text)
        match_go_types(mutated_image(rng, headers), layout)


#: Scalar types whose defaults are checked against a pattern, and the string types (escaped instead).
DEFAULT_TYPES = (1, 2, 3, 4, 5, 6, 7, 8, 13, 14, 15, 16, 17, 18, 9, 12)


def default_value(rng: random.Random) -> str:
    """A default value near (or far from) what protoc writes: digit runs of every length and junk around them."""
    run = "".join(rng.choice("0123456789") for _ in range(rng.choice((0, 1, 3, 24))))
    run += "1" * rng.choice((0, 0, 0, 500, 4090, 4096, 4097, 20000))
    text = rng.choice(("", "", "-", ".", "+")) + run
    text += rng.choice(("", "", ".", ".5", "e", "e+", "e-7", "x", "E10", "..", "inf", "\\377", "\\q"))
    if rng.random() < 0.2:
        text = rng.choice(("inf", "-inf", "nan", "true", "false", "E1", "1x", "0x10", "")) + text[:rng.randint(0, 8)]
    return text


def test_mutated_default_values_render_in_bounded_time():
    """Defaults come from the binary: whatever they hold, rendering stays linear and prints valid syntax."""
    rng = random.Random(56)
    longest = 0.0
    written = 0
    for round_ in range(ITERATIONS):
        fields = [field(f"f{i}", i + 1, rng.choice(DEFAULT_TYPES), type_name=".p.E", default=default_value(rng))
                  for i in range(rng.randint(1, 3))]
        raw = file("d.proto", package="p", syntax=rng.choice(("proto2", "proto2", "proto3")),
                   messages=[message("M", fields)], enums=[enum("E", [("E0", 0), ("E1", 1)])])
        mutated = rng.random() < 0.3
        if mutated:
            raw = mutate(rng, raw)
        try:
            blob = read_file_descriptor(raw, 0, length=len(raw))
        except ParseError:
            continue
        started = time.process_time()
        rendered = render_file(blob.file, Registry([blob.file]))
        if round_ % 50 == 0:
            for item in export_plan(analyze_image(MemoryImage([Region(0x1000, bytes(8) + raw + bytes(8))])),
                                    include_well_known=True):
                check_rendering(item.text)
        longest = max(longest, time.process_time() - started)
        check_rendering(rendered.text)
        if not mutated:  # the value is quoted cut short, however long it is
            assert all(len(w) < 300 for w in rendered.warnings if "cannot be written" in w)
        written += "[default = " in rendered.text
    assert written > 100
    if PERF:
        assert longest < 5  # one render of a 20000-digit default took seconds to minutes with the old pattern


def test_mutated_go_types_traps_stay_within_the_element_budget():
    """Crafted goTypes headers and arrays, mutated and with inflated header fields: the search ends normally
    (or with ParseError-free None) and never checks more elements than its budget allows."""
    rng = random.Random(58)
    base = go_types_trap(20, 20)
    layout = go_types_layout(decode_message(go_types_trap_blob(20), "FileDescriptorProto"))
    data_index = next(i for i, r in enumerate(base.regions) if r.writable)
    for _ in range(ITERATIONS):
        regions = list(base.regions)
        data = bytearray(regions[data_index].data)
        for _edit in range(rng.randint(0, 3)):  # inflate or redirect header fields
            header = 24 * rng.randrange(20) + 8 * rng.randrange(3)
            value = rng.choice((0, 1, 21, 22, 1 << 20, 2**63 - 1, 2**64 - 1, GO_TRAP_DATA + rng.randrange(1, 1200)))
            data[header:header + 8] = value.to_bytes(8, "little")
        regions[data_index] = Region(GO_TRAP_DATA, bytes(data), ".data", writable=True)
        image = MemoryImage(regions)
        if rng.random() < 0.5:
            image = mutated_image(rng, image)
        budget = GoTypesBudget(rng.choice((0, 7, 100, 500, None)))
        match_go_types(image, layout, budget=budget)
        assert 0 <= budget.used <= budget.total and budget.left >= 0
        recovery = analyze_image(image)
        assert len(recovery.files) <= 1


def compressed_streams() -> list:
    """``(gzip, stream)``: one descriptor gzipped (golang/protobuf v1), several zlib'd or gzipped, a marshal prefix."""
    one = blob_bytes("ten1.proto")
    several = b"\x00".join(blob_bytes(name) for name in FIXTURE_FILES[:3]) + b"\x00"
    marshaled = marshal_bytes(blob_bytes("fixtures/p3.proto")) + bytes(4)
    return [(True, gzip.compress(one, mtime=0)), (True, gzip.compress(several, mtime=0)),
            (False, zlib.compress(several, 9)), (False, zlib.compress(marshaled, 6))]


def mutate_stream(rng: random.Random, gzipped: bool, stream: bytes) -> bytes:
    """Bit flips, truncation and inserted varints, or an inflated length field or a header edit."""
    buf = bytearray(stream)
    choice = rng.random()
    if choice < 0.5:
        return mutate(rng, stream)
    if choice < 0.65 and gzipped:  # ISIZE, the uncompressed length the trailer claims
        buf[-4:] = rng.choice((0, 1, 2**31, 2**32 - 1, rng.randrange(1 << 32))).to_bytes(4, "little")
    elif choice < 0.8:  # the flags (FEXTRA, FNAME, ...) and method of a gzip header, or the zlib FLG byte
        position = rng.choice((2, 3, 9)) if gzipped else 1
        buf[position] = rng.randrange(256)
    elif choice < 0.9:
        del buf[rng.randrange(1, len(buf)):]
    else:  # a stored-block length or other bytes inside the stream
        position = rng.randrange(2, len(buf))
        buf[position:position + 2] = rng.choice((b"\xff\xff", b"\x00\x00", b"\x00\x80"))
    return bytes(buf)


def test_mutated_compressed_streams_end_normally_and_render_safely():
    """gzip and zlib streams (one descriptor, several, a marshal prefix), mutated: the search ends normally,
    what it keeps decodes exactly, and what is printed is valid syntax."""
    rng = random.Random(63)
    streams = compressed_streams()
    kept = 0
    for round_ in range(ITERATIONS):
        gzipped, stream = rng.choice(streams)
        data = mutate_stream(rng, gzipped, stream)
        junk = bytes(rng.randrange(256) for _ in range(rng.randint(0, 12)))
        image = MemoryImage([Region(0x10000, junk + data + bytes(rng.randint(0, 8)))])
        symbols = [SymbolHint("pkg.fileDescriptor_0011223344556677", 0x10000 + len(junk))] if gzipped else []
        result = locate(image, symbols=symbols, options=LocateOptions(filenames=False, max_streams=16))
        for found in result.found:
            assert found.compressed and read_file_descriptor(found.data, 0, length=len(found.data)).name == found.name
        kept += len(result.found)
        if round_ % 5 == 0:
            recovery = analyze_image(image, symbols=symbols, options=RecoverOptions(filenames=False))
            for item in export_plan(recovery, include_well_known=True):
                check_rendering(item.text)
    assert kept > 50  # mutations that leave a stream readable (a header byte, the gzip OS byte) still recover it


#: Where cpp_rtti_image puts the vtables, the RTTI names and the code the vtables point at.
VTABLES, NAMES, CODE = 0x30000, 0x38000, 0x40000


def cpp_rtti_image(count: int, tables: int = 2) -> MemoryImage:
    """``cpp_table_image`` whose default instances have a vtable each, with typeinfo, an RTTI name and code."""
    blob = file("t.proto", package="p", syntax="proto3", messages=[message(f"M{i}") for i in range(count)])
    base = cpp_table_image(blob, "t.proto", count, tables=tables)
    data = bytearray(base.regions[1].data)
    objects = 72 * tables + 8 * count  # offset of the default instances in the data region
    vtables = bytearray()
    names = bytearray()
    for index in range(count):
        vtable = VTABLES + 48 * index
        name = NAMES + len(names)
        names += f"N1p{len(str(index)) + 1}M{index}E".encode() + b"\x00"
        # offset to top, typeinfo, the first virtual function (the address point), then the typeinfo itself
        vtables += struct.pack("<QQQQQQ", 0, vtable + 24, CODE, 0, name, 0)
        struct.pack_into("<Q", data, objects + 8 * index, vtable + 16)
    return MemoryImage([base.regions[0], Region(TABLE_DATA, bytes(data), ".data", writable=True),
                        Region(VTABLES, bytes(vtables), ".data.rel.ro"), Region(NAMES, bytes(names), ".rodata.names"),
                        Region(CODE, b"\xc3" * 64, ".text", executable=True)])


def test_mutated_cpp_tables_instances_and_rtti_end_normally():
    """DescriptorTable members, the instance array, vptrs, typeinfo and RTTI name pointers and the names
    themselves, mutated: the analysis ends normally and never names more instances than a table lists."""
    count = 6
    base = cpp_rtti_image(count)
    [item] = analyze_image(base, options=RecoverOptions(compressed=False)).files
    assert [len(t.instances) for t in item.cpp_tables] == [count, count]
    assert all(i.rtti for i in item.cpp_tables[0].instances)
    rng = random.Random(64)
    pointers = (0, 1, 2**64 - 1, CODE, TABLE_BLOB, TABLE_DATA, VTABLES + 16, NAMES)
    counts = (0, 1, count - 1, count, count + 1, -1, 2**31 - 1, MAX_MESSAGES + 1)
    for round_ in range(ITERATIONS):
        regions = list(base.regions)
        for _edit in range(rng.randint(1, 4)):
            index = rng.choice((1, 1, 1, 2, 3))  # the tables, array and objects; the vtables; the RTTI names
            region = regions[index]
            body = bytearray(region.data)
            if index == 3 or rng.random() < 0.15:  # the names themselves, or any bytes of the region
                body = bytearray(mutate(rng, bytes(body)))
            elif index == 1 and rng.random() < 0.3:  # a 32-bit member: size, num_deps or num_messages
                offset = 72 * rng.randrange(2) + rng.choice((4, 40, 44))
                body[offset:offset + 4] = (rng.choice(counts) & 0xFFFFFFFF).to_bytes(4, "little")
            else:  # a pointer: a table member, an instance pointer, a vptr, a typeinfo or an RTTI name pointer
                offset = 8 * rng.randrange(max(1, len(body) // 8))
                value = rng.choice(pointers + (VTABLES + rng.randrange(48 * count), NAMES + rng.randrange(64),
                                               TABLE_DATA + rng.randrange(len(body) + 1), rng.randrange(1 << 64)))
                body[offset:offset + 8] = value.to_bytes(8, "little")
            regions[index] = Region(region.start, bytes(body), region.name, region.readable, region.writable,
                                    region.executable)
        recovery = analyze_image(MemoryImage(regions), options=RecoverOptions(compressed=False))
        assert len(recovery.files) <= 1
        for found in recovery.files:
            for table in found.cpp_tables:
                assert len(table.instances) <= table.table.num_messages <= MAX_MESSAGES
        if round_ % 10 == 0:
            for planned in export_plan(recovery, include_well_known=True):
                check_rendering(planned.text)
