"""Test helpers: descriptor builders, the fixture binaries and fake views made from them."""

from __future__ import annotations

import functools
import gzip
import json
import struct
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence

from proto_recover.core.binfmt import LoadedBinary, load_binary
from proto_recover.core.descriptor import FileBlob, parse_descriptor_set
from proto_recover.core.image import MemoryImage, Region
from proto_recover.core.wire import encode_varint, len_field, varint_field

import synthbin

DATA = Path(__file__).resolve().parent / "data"
#: Small files built from the fixture protos (tests/data/PROVENANCE.md), stored gzip-compressed.
STORED = {
    "macho": "clang_mimic_arm64_macho.o",
    "pyc": "python_p3_pb2.pyc",
    "pyz": "python_p2_pb2_pyz_entry.zlib",
}
#: Every fixture binary: the stored ones and the synthetic ones tests/synthbin.py builds in memory.
BINARIES = tuple(sorted(set(STORED) | set(synthbin.BUILDERS)))
FIXTURE_FILES = ("fixtures/opts.proto", "fixtures/base.proto", "fixtures/p2.proto", "fixtures/p3.proto",
                 "fixtures/ed2023.proto", "fixtures/ed2024.proto", "ten1.proto", "fixtures/legacy.proto",
                 "fixtures/deeply/nested/directory_with_a_rather_long_name_to_force_two_byte_lengths/"
                 "and_some_more_padding_here_xxxxxxxx/long.proto")


@functools.lru_cache(maxsize=None)
def binary_bytes(key: str) -> bytes:
    if key in STORED:
        return gzip.decompress((DATA / (STORED[key] + ".gz")).read_bytes())
    return synthbin.build(key).data


@functools.lru_cache(maxsize=None)
def loaded(key: str) -> LoadedBinary:
    return load_binary(binary_bytes(key))


@functools.lru_cache(maxsize=None)
def manifest() -> Dict:
    return json.loads((DATA / "fixtures.json").read_text(encoding="utf-8"))


def expected(key: str) -> Dict:
    """What the analysis must find in the fixture binary ``key`` (fixtures.json, or the synthetic builder's record)."""
    if key in STORED:
        return manifest()[STORED[key]]
    return synthbin.build(key).manifest


@functools.lru_cache(maxsize=None)
def descriptor_set_bytes() -> bytes:
    return (DATA / "fixtures.binpb").read_bytes()


def descriptor_blobs() -> List[FileBlob]:
    return parse_descriptor_set(descriptor_set_bytes())


def blob_bytes(name: str) -> bytes:
    data = descriptor_set_bytes()
    blob = next(b for b in parse_descriptor_set(data) if b.name == name)
    return bytes(data[blob.start:blob.end])


def golden(name: str, qualified: bool = False) -> str:
    return (DATA / ("golden_qualified" if qualified else "golden") / name).read_text(encoding="utf-8")


# --------------------------------------------------------------------------- descriptor builders


def field(name: str, number: int, type_: Optional[int] = 9, label: Optional[int] = 1, type_name: str = "",
          *, extendee: str = "", default: Optional[str] = None, oneof: Optional[int] = None,
          json_name: Optional[str] = None, options: bytes = b"", proto3_optional: bool = False,
          extra: bytes = b"") -> bytes:
    """A serialized FieldDescriptorProto."""
    out = len_field(1, name)
    if extendee:
        out += len_field(2, extendee)
    out += varint_field(3, number)
    if label is not None:
        out += varint_field(4, label)
    if type_ is not None:
        out += varint_field(5, type_)
    if type_name:
        out += len_field(6, type_name)
    if default is not None:
        out += len_field(7, default)
    if options:
        out += len_field(8, options)
    if oneof is not None:
        out += varint_field(9, oneof)
    if json_name is not None:
        out += len_field(10, json_name)
    if proto3_optional:
        out += varint_field(17, 1)
    return out + extra


def message(name: str, fields: Sequence[bytes] = (), *, nested: Sequence[bytes] = (), enums: Sequence[bytes] = (),
            extensions: Sequence[bytes] = (), ranges: Sequence[tuple] = (), options: bytes = b"",
            oneofs: Sequence[bytes] = (), reserved: Sequence[tuple] = (), reserved_names: Sequence[str] = (),
            visibility: Optional[int] = None, extra: bytes = b"") -> bytes:
    """A serialized DescriptorProto (``ranges`` are extension ranges ``(start, end[, options])``)."""
    out = len_field(1, name)
    out += b"".join(len_field(2, f) for f in fields)
    out += b"".join(len_field(3, n) for n in nested)
    out += b"".join(len_field(4, e) for e in enums)
    for item in ranges:
        body = varint_field(1, item[0]) + varint_field(2, item[1])
        if len(item) > 2:
            body += len_field(3, item[2])
        out += len_field(5, body)
    out += b"".join(len_field(6, x) for x in extensions)
    if options:
        out += len_field(7, options)
    out += b"".join(len_field(8, o) for o in oneofs)
    for start, end in reserved:
        out += len_field(9, varint_field(1, start) + varint_field(2, end))
    out += b"".join(len_field(10, n) for n in reserved_names)
    if visibility is not None:
        out += varint_field(11, visibility)
    return out + extra


def enum(name: str, values: Sequence[tuple], *, options: bytes = b"", reserved: Sequence[tuple] = (),
         reserved_names: Sequence[str] = (), visibility: Optional[int] = None) -> bytes:
    """A serialized EnumDescriptorProto; ``values`` are ``(name, number[, options])``."""
    out = len_field(1, name)
    for value in values:
        body = len_field(1, value[0]) + varint_field(2, value[1])
        if len(value) > 2:
            body += len_field(3, value[2])
        out += len_field(2, body)
    if options:
        out += len_field(3, options)
    for start, end in reserved:
        out += len_field(4, varint_field(1, start) + varint_field(2, end))
    out += b"".join(len_field(5, n) for n in reserved_names)
    if visibility is not None:
        out += varint_field(6, visibility)
    return out


def method(name: str, input_type: str, output_type: str, *, options: bytes = b"", client: bool = False,
           server: bool = False) -> bytes:
    out = len_field(1, name) + len_field(2, input_type) + len_field(3, output_type)
    if options:
        out += len_field(4, options)
    if client:
        out += varint_field(5, 1)
    if server:
        out += varint_field(6, 1)
    return out


def service(name: str, methods: Sequence[bytes] = (), *, options: bytes = b"") -> bytes:
    out = len_field(1, name) + b"".join(len_field(2, m) for m in methods)
    if options:
        out += len_field(3, options)
    return out


def file(name: str, *, package: str = "", syntax: Optional[str] = None, edition: Optional[int] = None,
         deps: Sequence[str] = (), public: Sequence[int] = (), weak: Sequence[int] = (),
         option_deps: Sequence[str] = (), messages: Sequence[bytes] = (), enums: Sequence[bytes] = (),
         services: Sequence[bytes] = (), extensions: Sequence[bytes] = (), options: bytes = b"",
         extra: bytes = b"") -> bytes:
    """A serialized FileDescriptorProto with its fields in number order (as protoc writes them)."""
    out = len_field(1, name)
    if package:
        out += len_field(2, package)
    out += b"".join(len_field(3, d) for d in deps)
    out += b"".join(len_field(4, m) for m in messages)
    out += b"".join(len_field(5, e) for e in enums)
    out += b"".join(len_field(6, s) for s in services)
    out += b"".join(len_field(7, x) for x in extensions)
    if options:
        out += len_field(8, options)
    out += b"".join(varint_field(10, i) for i in public)
    out += b"".join(varint_field(11, i) for i in weak)
    if syntax is not None:
        out += len_field(12, syntax)
    if edition is not None:
        out += varint_field(14, edition)
    out += b"".join(len_field(15, d) for d in option_deps)
    return out + extra


def descriptor_set(blobs: Iterable[bytes]) -> bytes:
    return b"".join(len_field(1, b) for b in blobs)


def marshal_bytes(payload: bytes) -> bytes:
    """A Python marshal ``bytes`` object (type code ``s``, little-endian length)."""
    return b"s" + len(payload).to_bytes(4, "little") + payload


#: Where :func:`cpp_table_image` puts the descriptor and its tables.
TABLE_BLOB = 0x10010
TABLE_DATA = 0x20000
_TABLE_SIZE = 72


def cpp_table_image(blob: bytes, name: str, num_messages: int, *, tables: int = 1) -> MemoryImage:
    """A 64-bit image with ``blob`` (the file ``name``) at :data:`TABLE_BLOB` and C++ ``DescriptorTable`` objects.

    ``tables`` tables at :data:`TABLE_DATA` (72 bytes apart) all point at the
    blob, its file name and one shared array of ``num_messages`` default
    instance pointers; the instances are zeroed objects (no vtable).
    """
    filename = TABLE_BLOB + len(blob) + 16
    rodata = bytes(16) + blob + bytes(16) + name.encode("utf-8") + b"\x00"
    array = TABLE_DATA + tables * _TABLE_SIZE
    objects = array + 8 * num_messages
    data = bytearray()
    for _ in range(tables):
        data += struct.pack("<BBxxi", 0, 0, len(blob))
        data += struct.pack("<QQQQiiQQQ", TABLE_BLOB, filename, 0, 0, 0, num_messages, 0, array, 0)
    data += b"".join(struct.pack("<Q", objects + 8 * index) for index in range(num_messages))
    data += bytes(8 * num_messages)
    return MemoryImage([Region(TABLE_BLOB - 16, rodata, ".rodata"), Region(TABLE_DATA, bytes(data), ".data",
                                                                            writable=True)])


def group_tower(depth: int, copies: int = 3) -> bytes:
    """Group bodies nested ``depth`` deep, each used by ``copies`` group fields named ``g`` (protoc writes one)."""
    body = message("G")
    for level in range(depth - 1, 0, -1):
        body = message("G", [field("g", n + 1, 10, 1, ".p.M" + ".G" * (level + 1)) for n in range(copies)],
                       nested=[body])
    top = message("M", [field("g", n + 1, 10, 1, ".p.M.G") for n in range(copies)], nested=[body])
    return file("g.proto", package="p", messages=[top])


#: Where :func:`go_types_candidates` puts the backing arrays and, from ``+ 0x100``, the slice headers.
GO_DATA = 0x10000


def go_types_candidates(groups: Sequence[tuple]) -> MemoryImage:
    """goTypes candidates for a one-message layout, ``groups`` = ``(Go kind, header count)`` per backing array.

    Array ``i`` (at ``GO_DATA + 16 * i``) holds one element whose type
    descriptor has the Go kind given (22 is a pointer, as a message needs);
    the slice headers ``(array, 1, 1)`` follow from ``GO_DATA + 0x100``.
    """
    rodata = bytearray(0x40 * len(groups))
    arrays = bytearray()
    headers = bytearray()
    for index, (kind, count) in enumerate(groups):
        rodata[0x40 * index + 23] = kind
        arrays += struct.pack("<QQ", 0x1000 + 0x40 * index, 0)
        headers += struct.pack("<QQQ", GO_DATA + 16 * index, 1, 1) * count
    data = bytes(arrays).ljust(0x100, b"\x00") + bytes(headers)
    return MemoryImage([Region(0x1000, bytes(rodata), ".rodata"), Region(GO_DATA, data, ".data", writable=True)])


#: Where :func:`go_types_trap` puts its descriptor and its writable data.
GO_TRAP_BLOB = 0x1020
GO_TRAP_DATA = 0x200000


def go_types_trap_blob(count: int) -> bytes:
    """A descriptor whose goTypes layout is ``count`` map entries (nil elements) and then one message."""
    entries = [message(f"E{index}", options=varint_field(7, 1)) for index in range(count)]
    return file("g.proto", package="p", syntax="proto3", messages=entries + [message("M")])


def go_types_trap(count: int, headers: int) -> MemoryImage:
    """A Go-flavored image with ``headers`` distinct candidate arrays for the layout of ``go_types_trap_blob``.

    The descriptor sits at :data:`GO_TRAP_BLOB`.  From :data:`GO_TRAP_DATA`
    (writable) come the slice headers ``(array_i, count + 1, count + 1)``,
    then one run of zeros in which array ``i`` starts ``16 * i`` bytes in:
    every array passes its ``count`` nil elements and fails only at the last
    one, so checking them all costs ``count * headers`` element checks.
    """
    blob = go_types_trap_blob(count)
    rodata = b"\xff Go buildinf:".ljust(GO_TRAP_BLOB - 0x1000, b"\x00") + blob + bytes(16)
    zeros = GO_TRAP_DATA + ((24 * headers + 15) & ~15)
    table = b"".join(struct.pack("<QQQ", zeros + 16 * index, count + 1, count + 1) for index in range(headers))
    data = table.ljust(zeros - GO_TRAP_DATA, b"\x00") + bytes(16 * (count + 1 + headers))
    return MemoryImage([Region(0x1000, rodata, ".rodata"), Region(GO_TRAP_DATA, data, ".data", writable=True)])


__all__ = ["BINARIES", "DATA", "FIXTURE_FILES", "GO_DATA", "GO_TRAP_BLOB", "GO_TRAP_DATA", "STORED", "TABLE_BLOB",
           "TABLE_DATA", "binary_bytes", "blob_bytes", "cpp_table_image", "descriptor_blobs", "descriptor_set",
           "descriptor_set_bytes", "encode_varint", "enum", "expected", "field", "file", "go_types_candidates",
           "go_types_trap", "go_types_trap_blob", "golden", "group_tower", "loaded", "manifest", "marshal_bytes",
           "message", "method", "service"]
