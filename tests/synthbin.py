"""Synthetic fixture binaries, built in memory by the tests (see tests/data/PROVENANCE.md).

The analysis reads a few structures that toolchains lay out around an embedded
descriptor: file headers, sections, symbols and relocations; a
``protodesc_cold`` section; C++ ``DescriptorTable`` objects with their default
instances, vtables and RTTI type names; Go ``goTypes`` slices with the kind byte
of each type descriptor they point at; gzip streams.  The builders below write
exactly those structures around the fixture descriptors and leave every other
byte zero, so no compiler, linker, runtime library or other program
contributed a byte to these files.  The containers follow the public ELF-64,
PE/COFF and Itanium C++ ABI specifications; the protobuf layouts are the ones
described in ``proto_recover/core/cpp.py`` and ``proto_recover/core/golang.py``.

What was recorded from real toolchain output is data about the fixture files
only: the descriptor bytes each code generator embeds for them
(``tests/data/cpp_embedded.binpb``, ``tests/data/go_embedded.binpb``), the
order in which protoc's C++ generator lists their default instances
(:data:`CPP_CLASSES`) and the element kinds of each ``goTypes`` table
protoc-gen-go writes for them (:data:`GO_TYPES`).  The tests check the
analysis against these records.

:func:`build` returns a file and what the analysis must find in it, in the form
of an entry of ``tests/data/fixtures.json``.
"""

from __future__ import annotations

import functools
import gzip
import struct
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Iterator, List, Optional, Sequence, Tuple

DATA = Path(__file__).resolve().parent / "data"
PAGE = 0x1000
LONG = ("fixtures/deeply/nested/directory_with_a_rather_long_name_to_force_two_byte_lengths/"
        "and_some_more_padding_here_xxxxxxxx/long.proto")
EMPTY = "google/protobuf/empty.proto"

#: The C++ class of each default instance, in the order protoc's C++ generator lists them in a file's table
#: (recorded from the code protoc 36.2 and 3.21.12 generated for tests/data/protos; both use this order).
CPP_CLASSES: Dict[str, Tuple[str, ...]] = {
    "fixtures/base.proto": ("fixtures::base::Base",),
    LONG: ("fixtures::long_::LongPath",),
    "fixtures/ed2023.proto": ("fixtures::ed::Sub", "fixtures::ed::Thing_SubsEntry_DoNotUse", "fixtures::ed::Thing",
                              "fixtures::ed::Relaxed"),
    "fixtures/ed2024.proto": ("fixtures::ed24::Visible_Hidden", "fixtures::ed24::Visible", "fixtures::ed24::Plain"),
    "fixtures/legacy.proto": ("fixtures::legacy::Request_WeightsEntry_DoNotUse", "fixtures::legacy::Request_Nested",
                              "fixtures::legacy::Request", "fixtures::legacy::Response"),
    "fixtures/opts.proto": ("fixtures::opts::Meta_Inner", "fixtures::opts::Meta"),
    "fixtures/p2.proto": ("fixtures::p2::Kitchen_CountsEntry_DoNotUse", "fixtures::p2::Kitchen_InnersEntry_DoNotUse",
                          "fixtures::p2::Kitchen_StatusesEntry_DoNotUse", "fixtures::p2::Kitchen_Result",
                          "fixtures::p2::Kitchen_Entry", "fixtures::p2::Kitchen_Grouped", "fixtures::p2::Kitchen_Inner",
                          "fixtures::p2::Kitchen", "fixtures::p2::Wire", "fixtures::p2::WireItem"),
    "fixtures/p3.proto": ("fixtures::p3::Status", "fixtures::p3::Option", "fixtures::p3::Outer_Status",
                          "fixtures::p3::Outer_ByNameEntry_DoNotUse", "fixtures::p3::Outer_ColorsEntry_DoNotUse",
                          "fixtures::p3::Outer_FlagsEntry_DoNotUse", "fixtures::p3::Outer"),
    "ten1.proto": ("ten::T",),
}

#: The goTypes elements protoc-gen-go v1.36.12 writes per file (recorded from its output for tests/data/protos):
#: ``E`` an enum value (type and data), ``P`` a message pointer (type, nil data), ``N`` nil (a map entry).
GO_TYPES: Dict[str, str] = {
    "fixtures/ed2023.proto": "EEPPPN",
    "fixtures/legacy.proto": "EPPNP",
    "fixtures/opts.proto": "EPPPPPPPPPP",
    "fixtures/p3.proto": "EEPPPPNNNPPP",
    "ten1.proto": "P",
    LONG: "P",
    EMPTY: "P",
}

#: The Go package of each file in the Go build (files without ``go_package`` were mapped with protoc's ``M`` flag).
GO_PACKAGES: Dict[str, str] = {
    "fixtures/ed2023.proto": "example.com/fixtures/ed",
    "fixtures/legacy.proto": "example.com/fixtures/legacy",
    "fixtures/opts.proto": "example.com/fixtures/opts",
    "fixtures/p3.proto": "example.com/fixtures/p3",
    "ten1.proto": "example.com/gen/ten1",
    LONG: "example.com/gen/long",
    EMPTY: "example.com/gen/empty",
}

#: protoc-gen-go's variable name stem of each file (``file_<stem>_rawDesc``, ``file_<stem>_goTypes``).
GO_STEMS: Dict[str, str] = {
    "fixtures/ed2023.proto": "fixtures_ed2023_proto",
    "fixtures/legacy.proto": "fixtures_legacy_proto",
    "fixtures/opts.proto": "fixtures_opts_proto",
    "fixtures/p3.proto": "fixtures_p3_proto",
    "ten1.proto": "ten1_proto",
    LONG: ("fixtures_deeply_nested_directory_with_a_rather_long_name_to_force_two_byte_lengths_"
           "and_some_more_padding_here_xxxxxxxx_long_proto"),
    EMPTY: "google_protobuf_empty_proto",
}

#: golang/protobuf v1's variable for legacy.proto: ``fileDescriptor_`` + the first 8 bytes of SHA-256 of the path.
LEGACY_VARIABLE = "fileDescriptor_e536998f61b2aaca"


# --------------------------------------------------------------------------- protobuf wire format (minimal)


def _varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if not value:
            out.append(byte)
            return bytes(out)
        out.append(byte | 0x80)


def _len_field(number: int, payload) -> bytes:
    data = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    return _varint(number << 3 | 2) + _varint(len(data)) + data


def _read_varint(data: bytes, pos: int) -> Tuple[int, int]:
    value = shift = 0
    while True:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return value, pos


def _fields(data: bytes) -> Iterator[Tuple[int, bytes]]:
    """``(number, payload)`` of every top-level field of ``data`` (varints re-encoded; no groups)."""
    pos = 0
    while pos < len(data):
        tag, pos = _read_varint(data, pos)
        wire = tag & 7
        if wire == 0:
            value, pos = _read_varint(data, pos)
            yield tag >> 3, _varint(value)
        elif wire == 2:
            length, pos = _read_varint(data, pos)
            yield tag >> 3, data[pos:pos + length]
            pos += length
        elif wire in (1, 5):
            size = 8 if wire == 1 else 4
            yield tag >> 3, data[pos:pos + size]
            pos += size
        else:
            raise ValueError(f"unexpected wire type {wire} in a fixture descriptor")


@functools.lru_cache(maxsize=None)
def descriptors(set_name: str) -> Dict[str, bytes]:
    """File name -> descriptor bytes of the descriptor set ``tests/data/<set_name>.binpb``."""
    data = (DATA / f"{set_name}.binpb").read_bytes()
    result = {}
    for number, blob in _fields(data):
        if number == 1:
            name = next(value for field, value in _fields(blob) if field == 1).decode("utf-8")
            result[name] = bytes(blob)
    return result


def embedded(kind: str) -> Dict[str, bytes]:
    """File name -> descriptor as protoc's C++ generator (``cpp``) or protoc-gen-go (``go``) embeds it."""
    return descriptors(f"{kind}_embedded")


def dependencies(blob: bytes) -> List[str]:
    return [value.decode("utf-8") for number, value in _fields(blob) if number == 3]


def go_package_option(blob: bytes) -> str:
    """The import path of a descriptor's ``option go_package`` (FileOptions field 11), or ``""``."""
    for number, options in _fields(blob):
        if number == 8:
            for option, value in _fields(options):
                if option == 11:
                    return value.decode("utf-8").split(";", 1)[0]
    return ""


def empty_descriptor() -> bytes:
    """A minimal descriptor of a file named like protoc's own ``empty.proto`` (written for these tests)."""
    return (_len_field(1, EMPTY) + _len_field(2, "google.protobuf") + _len_field(4, _len_field(1, "Empty"))
            + _len_field(12, "proto3"))


# --------------------------------------------------------------------------- sections, references and symbols


def _align(value: int, alignment: int) -> int:
    return value + (-value % alignment)


class Section:
    """Contents of one section; pointers are resolved when the file is laid out."""

    def __init__(self, name: str, kind: str, align: int = 16, nobits: bool = False) -> None:
        self.name = name
        self.kind = kind  # "r", "rx" or "rw"
        self.align = align
        self.nobits = nobits
        self.data = bytearray()
        self.reserved = 0
        self.pointers: List[Tuple[int, "Ref"]] = []
        self.addr = 0
        self.offset = 0
        self.index = 0

    @property
    def size(self) -> int:
        return self.reserved if self.nobits else len(self.data)

    def put(self, data: bytes, align: int = 1) -> "Ref":
        if self.nobits:
            self.reserved = _align(self.reserved, align)
            ref = Ref(self, self.reserved)
            self.reserved += len(data)
            return ref
        self.data += bytes(-len(self.data) % align)
        ref = Ref(self, len(self.data))
        self.data += data
        return ref

    def pointer(self, target: Optional["Ref"]) -> "Ref":
        """An 8-byte pointer to ``target`` (``None``: a null pointer, or one only the dynamic linker fills in)."""
        ref = self.put(bytes(8), 8)
        if target is not None:
            self.pointers.append((ref.offset, target))
        return ref

    def pointer_at(self, ref: "Ref", target: Optional["Ref"]) -> None:
        if target is not None:
            self.pointers.append((ref.offset, target))


class Ref:
    """A position inside a section; its address is known once the file is laid out."""

    def __init__(self, section: Section, offset: int) -> None:
        self.section = section
        self.offset = offset

    def __add__(self, delta: int) -> "Ref":
        return Ref(self.section, self.offset + delta)

    @property
    def address(self) -> int:
        return self.section.addr + self.offset


@dataclass(frozen=True)
class Symbol:
    name: str
    ref: Ref
    size: int = 0
    local: bool = False
    function: bool = False


@dataclass(frozen=True)
class Built:
    data: bytes
    manifest: Dict


# --------------------------------------------------------------------------- ELF-64 (x86-64)


_ELF_SECTION_FLAGS = {"r": 0x2, "rx": 0x6, "rw": 0x3}  # SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE
_ELF_SEGMENT_FLAGS = {"r": 0x4, "rx": 0x5, "rw": 0x6}  # PF_R, PF_X, PF_W
_R_X86_64_RELATIVE = 8


def write_elf(segments: Sequence[Tuple[str, Sequence[Section]]], symbols: Sequence[Symbol], *, base: int, pie: bool,
              entry: Ref) -> bytes:
    """An ELF-64 x86-64 file with one PT_LOAD per ``(kind, sections)``; the first one also maps the headers.

    In a position-independent file (``pie``) every pointer is left zero and
    described by an ``R_X86_64_RELATIVE`` relocation, as the static linker
    leaves them; otherwise pointers hold their final value.
    """
    layout = [(kind, list(sections)) for kind, sections in segments]
    rela: Optional[Section] = None
    if pie:
        count = sum(len(s.pointers) for _kind, sections in layout for s in sections)
        rela = Section(".rela.dyn", "r", 8)
        rela.put(bytes(24 * count))
        layout[0][1].insert(0, rela)
    sections = [s for _kind, group in layout for s in group]
    offset = 64 + 56 * len(layout)
    programs = []
    for number, (kind, group) in enumerate(layout):
        start = 0 if number == 0 else _align(offset, PAGE)
        offset = max(offset, start)
        for section in group:
            if not section.nobits:
                offset = _align(offset, section.align)
                section.offset, section.addr = offset, base + offset
                offset += section.size
        memory = base + offset
        for section in group:
            if section.nobits:
                memory = _align(memory, section.align)
                section.offset, section.addr = offset, memory
                memory += section.size
        programs.append(struct.pack("<IIQQQQQQ", 1, _ELF_SEGMENT_FLAGS[kind], start, base + start, base + start,
                                    offset - start, memory - base - start, PAGE))
    relocations = []
    for section in sections:
        for at, target in section.pointers:
            if pie:
                relocations.append((section.addr + at, target.address))
            else:
                struct.pack_into("<Q", section.data, at, target.address)
    if rela is not None:
        rela.data[:] = b"".join(struct.pack("<QQq", where, _R_X86_64_RELATIVE, value)
                                for where, value in sorted(relocations))
    for index, section in enumerate(sections, 1):
        section.index = index
    out = bytearray(offset)
    for section in sections:
        if not section.nobits:
            out[section.offset:section.offset + section.size] = section.data
    # the symbol table: local symbols first, as the format requires
    strtab = bytearray(b"\x00")
    entries = [bytes(24)]
    ordered = [s for s in symbols if s.local] + [s for s in symbols if not s.local]
    for symbol in ordered:
        name = len(strtab)
        strtab += symbol.name.encode("utf-8") + b"\x00"
        info = (0 if symbol.local else 1) << 4 | (2 if symbol.function else 1)
        entries.append(struct.pack("<IBBHQQ", name, info, 0, symbol.ref.section.index, symbol.ref.address,
                                   symbol.size))
    first_global = 1 + sum(1 for s in symbols if s.local)
    names = bytearray(b"\x00")

    def name_of(text: str) -> int:
        position = len(names)
        names.extend(text.encode("ascii") + b"\x00")
        return position

    headers = [bytes(64)]
    for section in sections:
        sh_type = 8 if section.nobits else (4 if section.name.startswith(".rela") else 1)
        headers.append(struct.pack("<IIQQQQIIQQ", name_of(section.name), sh_type, _ELF_SECTION_FLAGS[section.kind],
                                   section.addr, section.offset, section.size, 0, 0, section.align,
                                   24 if sh_type == 4 else 0))
    symtab_name, strtab_name, shstrtab_name = name_of(".symtab"), name_of(".strtab"), name_of(".shstrtab")
    symtab_index = len(sections) + 1
    tables = []
    for name, sh_type, content, link, info, align, entsize in (
            (symtab_name, 2, b"".join(entries), symtab_index + 1, first_global, 8, 24),
            (strtab_name, 3, bytes(strtab), 0, 0, 1, 0),
            (shstrtab_name, 3, bytes(names), 0, 0, 1, 0)):
        out += bytes(-len(out) % align)
        tables.append(struct.pack("<IIQQQQIIQQ", name, sh_type, 0, 0, len(out), len(content), link, info, align,
                                  entsize))
        out += content
    headers += tables
    out += bytes(-len(out) % 8)
    section_headers = len(out)
    out += b"".join(headers)
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    out[0:64] = struct.pack("<16sHHIQQQIHHHHHH", ident, 3 if pie else 2, 62, 1, entry.address, 64, section_headers, 0,
                            64, 56, len(programs), 64, len(headers), len(headers) - 1)
    out[64:64 + 56 * len(programs)] = b"".join(programs)
    return bytes(out)


# --------------------------------------------------------------------------- PE32+ (x86-64) with a COFF symbol table


_PE_FLAGS = {"rx": 0x60000020, "r": 0x40000040, "rw": 0xC0000040}


def write_pe(sections: Sequence[Section], symbols: Sequence[Symbol], *, base: int, entry: Ref) -> bytes:
    """A PE32+ image (headers in the first 0x400 bytes) with every pointer already relocated to ``base``."""
    header_size = 0x400
    rva = 0x1000
    raw = header_size
    for index, section in enumerate(sections, 1):
        section.index = index
        section.addr = base + rva
        if not section.nobits:
            section.offset = raw
            raw += _align(section.size, 0x200)
        rva += _align(max(section.size, 1), 0x1000)
    for section in sections:
        for at, target in section.pointers:
            struct.pack_into("<Q", section.data, at, target.address)
    out = bytearray(raw)
    for section in sections:
        if not section.nobits:
            out[section.offset:section.offset + section.size] = section.data
    strings = bytearray(4)
    records = []
    for symbol in symbols:
        encoded = symbol.name.encode("utf-8")
        if len(encoded) <= 8:
            name = encoded.ljust(8, b"\x00")
        else:
            name = struct.pack("<II", 0, len(strings))
            strings += encoded + b"\x00"
        records.append(struct.pack("<8sIhHBB", name, symbol.ref.offset, symbol.ref.section.index,
                                   0x20 if symbol.function else 0, 3 if symbol.local else 2, 0))
    struct.pack_into("<I", strings, 0, len(strings))
    symtab = len(out)
    out += b"".join(records) + strings
    code = sum(s.size for s in sections if s.kind == "rx")
    initialized = sum(s.size for s in sections if s.kind != "rx" and not s.nobits)
    uninitialized = sum(s.size for s in sections if s.nobits)
    optional = bytearray(0xF0)
    struct.pack_into("<HBBIIIII", optional, 0, 0x20B, 2, 41, code, initialized, uninitialized, entry.address - base,
                     0x1000)
    struct.pack_into("<QIIHHHHHHIIIIHHQQQQII", optional, 24, base, 0x1000, 0x200, 4, 0, 0, 0, 5, 2, 0, rva,
                     header_size, 0, 3, 0x100, 0x200000, 0x1000, 0x100000, 0x1000, 0, 16)
    table = bytearray()
    for section in sections:
        table += struct.pack("<8sIIIIIIHHI", section.name.encode("ascii"), section.size, section.addr - base,
                             0 if section.nobits else _align(section.size, 0x200),
                             0 if section.nobits else section.offset, 0, 0, 0, 0,
                             0xC0000080 if section.nobits else _PE_FLAGS[section.kind])
    header = bytearray(header_size)
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x80)
    coff = struct.pack("<4sHHIIIHH", b"PE\x00\x00", 0x8664, len(sections), 0, symtab, len(records), 0xF0, 0x0023)
    headers = coff + bytes(optional) + bytes(table)
    header[0x80:0x80 + len(headers)] = headers
    out[0:header_size] = header
    return bytes(out)


# --------------------------------------------------------------------------- C++ (protoc's C++ generator)


def filename_identifier(name: str) -> str:
    """protoc's C++ identifier for a file name: ``foo/bar.proto`` -> ``foo_2fbar_2eproto`` (per UTF-8 byte)."""
    return "".join(chr(b) if chr(b).isascii() and chr(b).isalnum() else f"_{b:x}" for b in name.encode("utf-8"))


def _nested(parts: Sequence[str]) -> str:
    """An Itanium C++ ABI (nested) name."""
    encoded = "".join(f"{len(p)}{p}" for p in parts)
    return f"N{encoded}E" if len(parts) > 1 else encoded


def _cpp_build(files: Sequence[str], blobs_of: Dict[str, bytes], *, style: str, blobs: Section, tables: Section,
               arrays: Section, vtables: Section, objects: Section, strings: Section, once: Section, text: Section,
               method: str) -> Tuple[List[Symbol], Callable[[], Dict]]:
    """Lay out the descriptor, table, default instances, vtables and RTTI of each file (protoc's C++ output).

    ``style`` names the default instances as protobuf 36 (``globals``) or
    3.21 (``default_instance``) does.  Returns the symbols and a function that
    gives the manifest once the file is laid out.
    """
    symbols: List[Symbol] = []
    function = 0
    table_refs: Dict[str, Ref] = {}
    placed: Dict[str, Tuple[Ref, Ref, List[Tuple[Ref, str, str]]]] = {}
    for name in files:  # reserve every table first: a table points at the tables of its imports
        table_refs[name] = tables.put(bytes(96), 16)
    for name in files:
        data = blobs_of[name]
        ident = filename_identifier(name)
        blob = blobs.put(data + b"\x00", 16)  # a string literal: NUL-terminated
        protodef = f"descriptor_table_protodef_{ident}"
        symbols.append(Symbol(f"_ZL{len(protodef)}{protodef}", blob, len(data) + 1, local=True))
        filename = strings.put(b"\x00" + name.encode("utf-8") + b"\x00") + 1
        classes = CPP_CLASSES[name]
        vtable_of = {}
        for cls in classes:
            parts = cls.split("::")
            mangled = _nested(parts)
            type_name = strings.put(mangled.encode("ascii") + b"\x00")
            # the typeinfo: the vtable of __cxxabiv1::__si_class_type_info, the name and the base class typeinfo;
            # the first and last point outside these files and are left null (the analysis reads only the name)
            typeinfo = vtables.pointer(None)
            vtables.pointer(type_name)
            vtables.pointer(None)
            vtable = vtables.pointer(None)  # offset to top
            vtables.pointer(typeinfo)
            for _slot in range(4):  # virtual functions: somewhere in the (zeroed) code
                vtables.pointer(Ref(text, (function % 64) * 16))
                function += 1
            symbols += [Symbol(f"_ZTV{mangled}", vtable, 48), Symbol(f"_ZTI{mangled}", typeinfo, 24),
                        Symbol(f"_ZTS{mangled}", type_name, len(mangled) + 1)]
            vtable_of[cls] = vtable
        instances = []
        for cls in reversed(classes):  # objects are laid out in another order than the table lists them
            obj = objects.pointer(vtable_of[cls] + 16)  # the vtable's address point
            objects.put(bytes(32))
            parts = cls.split("::")
            member = f"{parts[-1]}_globals_" if style == "globals" else f"_{parts[-1]}_default_instance_"
            symbol = "_Z" + _nested(parts[:-1] + [member])
            symbols.append(Symbol(symbol, obj, 40))
            instances.append((obj, cls, symbol))
        instances.reverse()
        array = arrays.put(b"", 8)
        for obj, _cls, _symbol in instances:
            arrays.pointer(obj)
        deps = [table_refs.get(dep) for dep in dependencies(data)]
        deps_array = arrays.put(b"", 8) if deps else None
        for dep in deps:
            arrays.pointer(dep)
        zeros = strings.put(bytes(16), 8)
        flag = once.put(bytes(8), 8)
        table = table_refs[name]
        struct.pack_into("<BBxxi", tables.data, table.offset, 0, 0, len(data))
        struct.pack_into("<ii", tables.data, table.offset + 40, len(deps), len(classes))
        for slot, target in ((8, blob), (16, filename), (24, flag), (32, deps_array), (48, zeros), (56, array),
                             (64, zeros)):
            tables.pointer_at(table + slot, target)
        symbols.append(Symbol(f"descriptor_table_{ident}", table, 96))
        placed[name] = (blob, table, instances)

    def manifest() -> Dict:
        files_out, labels = {}, {}
        for name, (blob, table, instances) in placed.items():
            ident = filename_identifier(name)
            files_out[name] = {"address": blob.address, "copies": 1, "flavor": "cpp",
                               "label": f"descriptor_table_protodef_{ident}", "method": method,
                               "size": len(blobs_of[name])}
            labels[name] = {"instances": [[obj.address, cls, True, symbol] for obj, cls, symbol in instances],
                            "table": table.address, "table_symbol": f"descriptor_table_{ident}"}
        return {"arch": "x86_64", "files": files_out, "labels": labels}

    return symbols, manifest


def cpp_elf(style: str, files: Sequence[str]) -> Built:
    """A position-independent x86-64 ELF executable laid out like g++ output for protoc's C++ code."""
    rodata = Section(".rodata", "r", 16)
    cold = Section("protodesc_cold", "r", 32)
    text = Section(".text", "rx", 16)
    text.put(bytes(0x400))
    relro = Section(".data.rel.ro", "rw", 32)
    data = Section(".data", "rw", 32)
    bss = Section(".bss", "rw", 32, nobits=True)
    bss.put(bytes(0x40))
    symbols, manifest = _cpp_build(files, embedded("cpp"), style=style, blobs=cold, tables=data, arrays=relro,
                                   vtables=relro, objects=data, strings=rodata, once=bss, text=text, method="section")
    image = write_elf([("r", [rodata, cold]), ("rx", [text]), ("rw", [relro, data, bss])], symbols, base=0,
                      pie=True, entry=Ref(text, 0))
    return Built(image, dict(manifest(), format="elf"))


def mingw_pe() -> Built:
    """A PE32+ executable laid out like MinGW-w64 g++ output for protoc's C++ code (no protodesc_cold)."""
    text = Section(".text", "rx")
    text.put(bytes(0x400))
    data = Section(".data", "rw")
    rdata = Section(".rdata", "r")
    bss = Section(".bss", "rw", nobits=True)
    bss.put(bytes(0x40))
    # the descriptors as protoc writes them into a descriptor set (json_name included)
    symbols, manifest = _cpp_build(["ten1.proto", "fixtures/p3.proto"], descriptors("fixtures"),
                                   style="default_instance", blobs=rdata, tables=rdata, arrays=rdata, vtables=rdata,
                                   objects=data, strings=rdata, once=bss, text=text, method="symbol")
    image = write_pe([text, data, rdata, bss], symbols, base=0x140000000, entry=Ref(text, 0))
    return Built(image, dict(manifest(), format="pe"))


# --------------------------------------------------------------------------- Go (protoc-gen-go, golang/protobuf v1)


def _go_type(rodata: Section, name: str, enum: bool) -> Ref:
    """The first 64 bytes of a Go type descriptor: what goTypes points at (only the kind byte is read)."""
    head = struct.pack("<QQIBBBB", 4 if enum else 8, 0 if enum else 8, zlib.crc32(name.encode("utf-8")),
                       0x0F if enum else 0x09, 4 if enum else 8, 4 if enum else 8, 0x05 if enum else 0x36)
    return rodata.put(head + bytes(64 - len(head)), 32)


def _go_sections() -> Tuple[Section, ...]:
    text = Section(".text", "rx", PAGE)
    text.put(bytes(0x400))
    rodata = Section(".rodata", "r", 32)
    buildinfo = Section(".go.buildinfo", "rw", 16)
    buildinfo.put(b"\xff Go buildinf:" + bytes([8, 2]) + bytes(16))
    noptrdata = Section(".noptrdata", "rw", 32)
    data = Section(".data", "rw", 32)
    bss = Section(".bss", "rw", 32, nobits=True)
    bss.put(bytes(0x2000))
    noptrbss = Section(".noptrbss", "rw", 32, nobits=True)
    noptrbss.put(bytes(0x1000))
    return text, rodata, buildinfo, noptrdata, data, bss, noptrbss


def _go_elf(sections: Tuple[Section, ...], symbols: Sequence[Symbol]) -> bytes:
    text, rodata, buildinfo, noptrdata, data, bss, noptrbss = sections
    return write_elf([("rx", [text]), ("r", [rodata]), ("rw", [buildinfo, noptrdata, data, bss, noptrbss])], symbols,
                     base=0x400000, pie=False, entry=Ref(text, 0))


def go_elf() -> Built:
    """A static x86-64 Go executable laid out like protoc-gen-go v1.36 code: rawDesc string constants and goTypes."""
    sections = _go_sections()
    _text, rodata, _buildinfo, noptrdata, data, _bss, _noptrbss = sections
    blobs_of = dict(embedded("go"))
    blobs_of[EMPTY] = empty_descriptor()
    symbols: List[Symbol] = []
    zero = noptrdata.put(bytes(8), 8)  # the zero value enum elements point at
    headers: Dict[str, Ref] = {}
    for name, shape in GO_TYPES.items():
        array = data.put(b"", 16)
        for index, element in enumerate(shape):
            if element == "N":
                data.pointer(None)
                data.pointer(None)
                continue
            data.pointer(_go_type(rodata, f"{GO_PACKAGES[name]}#{index}", element == "E"))
            data.pointer(zero if element == "E" else None)
        header = data.pointer(array)
        data.put(struct.pack("<QQ", len(shape), len(shape)))
        variable = f"{GO_PACKAGES[name]}.file_{GO_STEMS[name]}_goTypes"
        symbols.append(Symbol(variable, header, 24))
        headers[name] = header
    found: Dict[str, Ref] = {}
    for name, blob in sorted(blobs_of.items()):
        # string data sits back to back in a Go binary: the next string starts right after the descriptor
        found[name] = rodata.put(blob)
        rodata.put(f"{GO_PACKAGES[name]}.file_{GO_STEMS[name]}_rawDesc".encode("ascii"))
    image = _go_elf(sections, symbols)
    files_out, labels = {}, {}
    for name, ref in found.items():
        package = go_package_option(blobs_of[name])  # protoc-gen-go names the data after go_package
        variable = f"file_{GO_STEMS[name]}_rawDesc"
        files_out[name] = {"address": ref.address, "copies": 1, "flavor": "go",
                           "label": f"{package}.{variable}" if package else variable, "method": "filename",
                           "size": len(blobs_of[name])}
        labels[name] = {}
        if len(GO_TYPES[name]) > 1:  # single-message files share one shape: their tables are ambiguous
            labels[name] = {"go_types": headers[name].address,
                            "go_types_symbol": f"{GO_PACKAGES[name]}.file_{GO_STEMS[name]}_goTypes"}
    return Built(image, {"arch": "x86_64", "files": files_out, "format": "elf", "labels": labels})


def golegacy_elf() -> Built:
    """A static x86-64 Go executable laid out like golang/protobuf v1 code: a gzipped descriptor in a []byte."""
    sections = _go_sections()
    _text, _rodata, _buildinfo, noptrdata, data, _bss, _noptrbss = sections
    blob = embedded("go")["fixtures/legacy.proto"]
    stream = noptrdata.put(gzip.compress(blob, compresslevel=9, mtime=0), 32)
    length = noptrdata.size - stream.offset
    header = data.pointer(stream)
    data.put(struct.pack("<QQ", length, length))
    symbols = [Symbol(f"example.com/fixtures/legacy.{LEGACY_VARIABLE}", header, 24)]
    image = _go_elf(sections, symbols)
    files_out = {"fixtures/legacy.proto": {"address": stream.address, "copies": 1, "flavor": "go-legacy",
                                           "label": f"example.com/fixtures/legacy.{LEGACY_VARIABLE}",
                                           "method": "gzip", "size": len(blob)}}
    return Built(image, {"arch": "x86_64", "files": files_out, "format": "elf",
                         "labels": {"fixtures/legacy.proto": {}}})


# --------------------------------------------------------------------------- entry point


CPP36_FILES = ("fixtures/base.proto", LONG, "fixtures/ed2023.proto", "fixtures/ed2024.proto", "fixtures/legacy.proto",
               "fixtures/opts.proto", "fixtures/p2.proto", "fixtures/p3.proto", "ten1.proto")
CPP321_FILES = ("fixtures/base.proto", "fixtures/legacy.proto", "fixtures/opts.proto", "fixtures/p2.proto",
                "fixtures/p3.proto", "ten1.proto")
BUILDERS = {
    "cpp36": lambda: cpp_elf("globals", CPP36_FILES),
    "cpp321": lambda: cpp_elf("default_instance", CPP321_FILES),
    "mingw": mingw_pe,
    "go": go_elf,
    "golegacy": golegacy_elf,
}


@functools.lru_cache(maxsize=None)
def build(key: str) -> Built:
    """The synthetic binary ``key`` (one of :data:`BUILDERS`) and what the analysis must find in it."""
    return BUILDERS[key]()


__all__ = ["BUILDERS", "Built", "CPP_CLASSES", "EMPTY", "GO_TYPES", "LONG", "build", "dependencies", "descriptors",
           "embedded", "empty_descriptor", "filename_identifier", "go_package_option"]
