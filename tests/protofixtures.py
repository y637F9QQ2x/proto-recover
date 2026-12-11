"""Test helpers: descriptor builders, the bundled fixtures and fake views made from them."""

from __future__ import annotations

import functools
import gzip
import json
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence

from proto_recover.core.binfmt import LoadedBinary, load_binary
from proto_recover.core.descriptor import FileBlob, parse_descriptor_set
from proto_recover.core.wire import encode_varint, len_field, varint_field

DATA = Path(__file__).resolve().parent / "data"
BINARIES = {
    "cpp36": "cpp_protobuf36_x86_64.elf",
    "cpp321": "cpp_protobuf321_x86_64.elf",
    "mingw": "mingw_mimic_x86_64.exe",
    "macho": "clang_mimic_arm64_macho.o",
    "go": "go_protobuf_v1.36.12_x86_64.elf",
    "golegacy": "go_golang_protobuf_v1.3.5_x86_64.elf",
    "pyc": "python_p3_pb2.pyc",
    "pyz": "python_p2_pb2_pyz_entry.zlib",
}
FIXTURE_FILES = ("fixtures/opts.proto", "fixtures/base.proto", "fixtures/p2.proto", "fixtures/p3.proto",
                 "fixtures/ed2023.proto", "fixtures/ed2024.proto", "ten1.proto", "fixtures/legacy.proto",
                 "fixtures/deeply/nested/directory_with_a_rather_long_name_to_force_two_byte_lengths/"
                 "and_some_more_padding_here_xxxxxxxx/long.proto")


@functools.lru_cache(maxsize=None)
def binary_bytes(key: str) -> bytes:
    return gzip.decompress((DATA / (BINARIES[key] + ".gz")).read_bytes())


@functools.lru_cache(maxsize=None)
def loaded(key: str) -> LoadedBinary:
    return load_binary(binary_bytes(key))


@functools.lru_cache(maxsize=None)
def manifest() -> Dict:
    return json.loads((DATA / "fixtures.json").read_text(encoding="utf-8"))


def expected(key: str) -> Dict:
    return manifest()[BINARIES[key]]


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


__all__ = ["DATA", "BINARIES", "FIXTURE_FILES", "binary_bytes", "blob_bytes", "descriptor_blobs",
           "descriptor_set", "descriptor_set_bytes", "encode_varint", "enum", "expected", "field", "file", "golden",
           "loaded", "manifest", "marshal_bytes", "message", "method", "service"]
