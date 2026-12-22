"""Hostile input: crafted files and descriptors must give clean errors with bounded memory and work.

Each case here once crashed the analysis (``ValueError``, ``RecursionError``),
made it allocate gigabytes from a few kilobytes, or made it quadratic.  The
assertions count work (bytes decoded, symbols kept) instead of timing it; the
few clock bounds below run only when ``PROTO_RECOVER_PERF=1`` asks for them
(shared CI runners are too slow for fixed seconds).  The new fast paths are
checked against straightforward reference versions.
"""

from __future__ import annotations

import functools
import gzip
import itertools
import os
import random
import re
import struct
import sys
import time
import zlib

import pytest

from proto_recover.core import binfmt, cpp, emit as emit_module, errors as errors_module, golang, \
    image as image_module, locate as locate_module, recover as recover_module, registry as registry_module, \
    wire as wire_module
from proto_recover.core.binfmt import load_binary, load_elf, load_macho
from proto_recover.core.cpp import MAX_POINTERS
from proto_recover.core.descriptor import (MAX_NAME, NAME_LOAD_BASE, NAME_LOAD_PER_BYTE, name_load,
                                           parse_descriptor_set, read_file_descriptor, scan_file_descriptor)
from proto_recover.core.emit import MAX_NAME_CANDIDATES, MAX_OPTION_VALUES, TRUNCATED, output_budget, render_file
from proto_recover.core.errors import AnalysisCancelled, LimitError, ParseError
from proto_recover.core.golang import go_types_layout, match_go_types
from proto_recover.core.image import MemoryImage, Region, SectionHint, SymbolHint
from proto_recover.core.locate import LocateOptions, _inflate, _message_count, _name_candidates, locate
from proto_recover.core.message import MAX_DEPTH, decode_message
from proto_recover.core.recover import analyze_image, descriptor_set, export_plan
from proto_recover.core.registry import AGGREGATES, TYPES, Registry
from proto_recover.core.wire import len_field, varint_field

from protofixtures import (FIXTURE_FILES, GO_DATA, GO_TRAP_DATA, TABLE_BLOB, TABLE_DATA, blob_bytes, cpp_table_image,
                           descriptor_set_bytes, enum, field, file, go_types_candidates, go_types_trap,
                           go_types_trap_blob, group_tower, loaded, message, method, service)


#: Opt-in clock bounds (``PROTO_RECOVER_PERF=1``): the work and every functional assertion run either way.
PERF = os.environ.get("PROTO_RECOVER_PERF") == "1"


def decoded(data: bytes):
    return decode_message(data, "FileDescriptorProto")


def image_of(*chunks: bytes, start: int = 0x1000) -> MemoryImage:
    return MemoryImage([Region(start, b"".join(chunks), ".rodata")])


# --------------------------------------------------------------------------- binary loaders


def pe(sections, *, size: int = 0x400) -> bytes:
    """A PE32+ file with ``sections`` = ``(name, vsize, raw_size, raw_ptr)`` and room for them."""
    data = bytearray(max(size, 0x200 + 40 * len(sections)))
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x40)
    data[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", data, 0x44, 0x8664, len(sections), 0, 0, 0, 0xF0, 0)
    struct.pack_into("<H", data, 0x58, 0x20B)
    struct.pack_into("<Q", data, 0x58 + 24, 0x140000000)
    struct.pack_into("<I", data, 0x58 + 60, 0x200)
    for index, (name, vsize, raw_size, raw_ptr) in enumerate(sections):
        struct.pack_into("<8sIIIIIIHHI", data, 0x58 + 0xF0 + 40 * index, name, vsize, 0x1000 * (index + 1),
                         raw_size, raw_ptr, 0, 0, 0, 0, 0x40000040)
    return bytes(data)


def test_pe_long_name_offsets_must_be_ascii_digits():
    # "/²" passes str.isdigit() but int() rejects it: the name stays as written
    for raw in ("/²".encode(), "/１".encode()):
        binary = load_binary(pe([(raw.ljust(8, b"\x00"), 0x100, 0, 0)]))
        assert binary.format == "pe" and binary.sections[0].name == raw.decode()


def test_universal_binary_inside_a_universal_binary_is_refused():
    looped = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">IIIII", 0x01000007, 3, 0, 48, 0)
    looped += bytes(48 - len(looped))
    with pytest.raises(ParseError, match="universal binary inside"):
        load_macho(looped)
    assert load_binary(looped).format == "raw"


def elf64(phdrs=(), *, phentsize: int = 56, shentsize: int = 64, shnum: int = 0, shoff: int = 0,
          body: bytes = b"") -> bytes:
    """An ELF64 x86-64 executable header, ``phdrs`` program headers right after it, then ``body``."""
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQIHHHHHH", header, 16, 2, 62, 1, 0, 64, shoff, 0, 64, phentsize, len(phdrs), shentsize,
                     shnum, 0)
    table = b"".join(struct.pack("<IIQQQQQQ", *ph) for ph in phdrs)
    return bytes(header) + table + body


def test_elf_header_entries_smaller_than_the_structures_are_refused():
    # entsize 0 would read every header from one place: thousands of copies of one big segment
    tiny = elf64([(1, 4, 0, 0x400000, 0x400000, 0, 16 << 20, 0x1000)] * 64, phentsize=0)
    with pytest.raises(ParseError, match="program header entries of 0 bytes"):
        load_elf(tiny)
    assert load_binary(tiny).format == "raw"
    sections = elf64(shentsize=8, shnum=4, shoff=64, body=bytes(64))
    with pytest.raises(ParseError, match="section header entries of 8 bytes"):
        load_elf(sections)


def test_files_that_map_their_data_many_times_over_are_refused():
    size = 0x10000
    # forty sections that each map (nearly) the whole file: 2.4 MiB from 64 KiB
    data = pe([(b".dup", size - 0x1000, size - 0x1000, 0x1000)] * 40, size=size)
    with pytest.raises(ParseError, match="maps more data than it holds"):
        binfmt.load_pe(data)
    assert load_binary(data).format == "raw"
    assert binfmt.load_pe(pe([(b".dup", size - 0x1000, size - 0x1000, 0x1000)] * 4, size=size)).format == "pe"


def test_zero_fill_is_capped_per_segment_and_per_file(monkeypatch):
    monkeypatch.setattr(binfmt, "MAX_FILL", 0x1000)
    monkeypatch.setattr(binfmt, "MAX_TOTAL_FILL", 0x2800)
    binary = load_binary(pe([(b".bss", 1 << 30, 0, 0)] * 6))
    sizes = [len(region.data) for region in binary.image.regions if region.name == ".bss"]
    assert sizes == [0x1000, 0x1000, 0x800]  # then nothing is left to fill the others with


def macho64(commands) -> bytes:
    header = struct.pack("<IiiIIII", 0xFEEDFACF, 0x01000007, 3, 2, len(commands), 0, 0) + bytes(4)
    data = bytearray(header + b"".join(commands))
    data += bytes(max(0, 0x400 - len(data)))
    return bytes(data)


def test_macho_inaccessible_segments_map_no_zero_fill():
    pagezero = struct.pack("<II16sQQQQiiII", 0x19, 72, b"__PAGEZERO", 0, 1 << 32, 0, 0, 0, 0, 0, 0)
    text = struct.pack("<II16sQQQQiiII", 0x19, 72, b"__TEXT", 0x100000000, 0x1000, 0, 0x400, 5, 5, 0, 0)
    binary = load_macho(macho64([pagezero, text]))
    assert binary.image.region_at(0) is None and binary.image.region_at(0x100000000) is not None


def test_macho_section_counts_are_bounded_by_the_command():
    section = struct.pack("<16s16sQQIIIIIIII", b"__const", b"__TEXT", 0x1000, 8, 0, 0, 0, 0, 0, 0, 0, 0)
    claims = struct.pack("<II16sQQQQiiII", 0x19, 72 + 80, b"__TEXT", 0x1000, 0x1000, 0, 0, 5, 5, 4096, 0)
    binary = load_macho(macho64([claims + section]))
    assert [s.name for s in binary.sections] == ["__TEXT,__const"]


def test_macho_reads_only_its_first_symbol_table():
    def symtab(symoff):
        return struct.pack("<IIIIII", 0x2, 24, symoff, 1, 0x380, 16)
    data = bytearray(macho64([symtab(0x300), symtab(0x340)]))
    struct.pack_into("<IBBHQ", data, 0x300, 1, 0x0F, 1, 0, 0x1111)
    struct.pack_into("<IBBHQ", data, 0x340, 6, 0x0F, 1, 0, 0x2222)
    data[0x380:0x38C] = b"\x00first\x00secnd\x00"
    assert [(s.name, s.address) for s in load_macho(bytes(data)).symbols] == [("first", 0x1111)]


def elf_with_symbols(copies: int, count: int) -> bytes:
    """An ELF64 whose ``copies`` symbol table headers all point at one table of ``count`` symbols."""
    strtab = b"\x00" + b"".join(b"s%d\x00" % i for i in range(count))
    symbols = bytes(24)  # the null symbol
    offset = 1
    for i in range(count):
        symbols += struct.pack("<IBBHQQ", offset, 0x11, 0, 1, 0x1000 + i, 0)
        offset += len(b"s%d\x00" % i)
    body_start = 64
    sym_off = body_start
    str_off = sym_off + len(symbols)
    sh_off = (str_off + len(strtab) + 7) & ~7
    shdrs = [struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
             struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, str_off, len(strtab), 0, 0, 1, 0)]
    shdrs += [struct.pack("<IIQQQQIIQQ", 0, 2, 0, 0, sym_off, len(symbols), 1, 1, 8, 24)] * copies
    body = symbols + strtab
    body += bytes(sh_off - body_start - len(body))
    return elf64(shoff=sh_off, shnum=len(shdrs), body=body + b"".join(shdrs))


def test_symbols_are_capped_across_all_tables(monkeypatch):
    assert len(load_elf(elf_with_symbols(3, 5)).symbols) == 15
    monkeypatch.setattr(binfmt, "MAX_SYMBOLS", 7)
    assert len(load_elf(elf_with_symbols(3, 5)).symbols) == 7


def test_string_table_reads_are_bounded():
    table = b"x" * (binfmt.MAX_STRING * 3)  # no terminator anywhere
    assert binfmt._cstr(table, 5) == "x" * binfmt.MAX_STRING
    assert binfmt._cstr(b"ab\x00cd", 0) == "ab" and binfmt._cstr(b"ab", 7) == ""


def test_relocations_go_to_the_segment_that_is_kept():
    # the second PT_LOAD overlaps the first and is dropped from the image; a relocation inside the
    # overlap must land in the segment that is kept (it used to be written into the dropped one)
    body_off = 64 + 2 * 56
    segment = bytes(0x3000)
    rela_off = body_off + len(segment)
    rela = struct.pack("<QQq", 0x2800, 8, 0x1234)  # R_X86_64_RELATIVE
    rela += struct.pack("<QQq", 0x10, 8, 0x5678)  # below every segment: ignored
    sh_off = rela_off + len(rela)
    shdrs = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    shdrs += struct.pack("<IIQQQQIIQQ", 0, 4, 0, 0, rela_off, len(rela), 0, 0, 8, 24)
    phdrs = [(1, 6, body_off + 0x1000, 0x2000, 0x2000, 0x2000, 0x2000, 0x1000),
             (1, 6, body_off, 0x1000, 0x1000, 0x3000, 0x3000, 0x1000)]
    binary = load_elf(elf64(phdrs, shoff=sh_off, shnum=2, body=segment + rela + shdrs))
    assert [r.start for r in binary.image.regions] == [0x1000]
    assert binary.image.read_pointer(0x2800) == 0x1234


def test_demangle_rejects_lengths_that_are_not_short_ascii_numbers():
    assert cpp.demangle("N²abE") is None and cpp.demangle("²ab") is None
    assert cpp.demangle("N" + "9" * 5000 + "aE") is None and cpp.demangle("1234567890a") is None
    assert cpp.demangle("N3foo3BarE") == "foo::Bar" and cpp.demangle("3Bar") == "Bar"


# --------------------------------------------------------------------------- descriptor names


def registry_chars(files) -> int:
    reg = Registry(files, builtins=False)
    return sum(len(name) for name in reg.symbols)


def test_name_load_measures_what_the_registry_builds():
    for blob in parse_descriptor_set(descriptor_set_bytes()):
        load = name_load(blob.file)
        reg = Registry([blob.file], builtins=False)
        assert (load.chars, load.symbols) == (sum(len(n) for n in reg.symbols), len(reg.symbols)), blob.name
    sample = decoded(file("s.proto", package="a.b.c", messages=[
        message("M", [field("f", 1), field("g", 2, oneof=0)], oneofs=[b"\x0a\x01o"],
                nested=[message("N", [field("h", 1)], enums=[enum("E", [("E0", 0), ("E1", 1)])])],
                extensions=[field("x", 100, 5, extendee="M")])],
        enums=[enum("Top", [("T0", 0)])], services=[service("S", [method("Do", ".a.b.c.M", ".a.b.c.M")])],
        extensions=[field("y", 101, 5, extendee=".a.b.c.M")]))
    assert name_load(sample).chars == registry_chars([sample])


def test_names_far_longer_than_their_blob_are_rejected():
    # a package of 2000 components defines 2000 prefixes of up to 4000 characters each
    deep = file("x.proto", package=".".join(["a"] * 2000), messages=[message("M", [field("f", 1)])])
    with pytest.raises(ParseError, match="implausibly many"):
        read_file_descriptor(deep, 0, length=len(deep))
    # thousands of fields under one 10 000-character name
    wide = file("x.proto", package="p", messages=[message("A" * 10000, [field(f"f{i}", i + 1) for i in range(2000)])])
    with pytest.raises(ParseError, match="implausibly many"):
        read_file_descriptor(wide, 0)
    assert scan_file_descriptor(wide, 0)[0] is None
    found = analyze_image(image_of(b"\x00" * 8, deep, b"\x00" * 8, wide, b"\x00" * 8))
    assert found.empty
    # the real fixtures stay far below the limit
    for blob in parse_descriptor_set(descriptor_set_bytes()):
        assert name_load(blob.file).chars < NAME_LOAD_PER_BYTE * blob.size // 4 + NAME_LOAD_BASE


def test_scans_report_how_far_rejected_candidates_were_read():
    inner = len_field(2, len_field(1, "f") + b"\x18\x01" + b"\xff\xff")  # a field record that breaks at its end
    broken = len_field(1, "a.proto") + len_field(4, len_field(1, "M") + inner) + b"\x00" * 8
    blob, examined = scan_file_descriptor(broken, 0)
    assert blob is None and examined == len(broken) - 8  # the failing message_type was read to its end
    blob, examined = scan_file_descriptor(broken, 0, length=len(broken) - 8)
    assert blob is None and 0 < examined <= len(broken) - 8
    good = blob_bytes("ten1.proto")
    blob, examined = scan_file_descriptor(good, 0)
    assert blob is not None and examined == blob.end == len(good)
    with pytest.raises(ParseError, match="outside"):
        scan_file_descriptor(good, len(good))


def test_exact_reads_keep_the_decoders_own_errors():
    deep = b""
    for _ in range(MAX_DEPTH + 2):
        deep = len_field(3, len_field(1, "N") + deep)  # nested_type inside nested_type ...
    blob = len_field(1, "d.proto") + len_field(4, len_field(1, "M") + deep)
    with pytest.raises(LimitError, match="nest too deeply"):
        read_file_descriptor(blob, 0, length=len(blob))
    assert scan_file_descriptor(blob, 0, length=len(blob))[0] is None


# --------------------------------------------------------------------------- name resolution


def string_resolve(reg: Registry, name: str, relative_to: str, types_only: bool = False):
    """The reference: the lookup as it was written before it walked a tree of name components."""
    if name.startswith("."):
        return reg.find(name)
    first, _dot, rest = name.partition(".")
    scope = relative_to
    while True:
        cut = scope.rfind(".")
        if cut < 0:
            return reg.find(name)
        scope = scope[:cut]
        found = reg.symbols.get(f"{scope}.{first}")
        if found is None:
            continue
        if rest:
            if found.kind in AGGREGATES:
                return reg.symbols.get(f"{scope}.{name}")
        elif not types_only or found.kind in TYPES:
            return found


WORDS = ("a", "b", "c", "M", "N", "E", "x", "")


def random_name(rng: random.Random, parts: int) -> str:
    return ".".join(rng.choice(WORDS) for _ in range(parts))


def random_message(rng: random.Random, depth: int) -> bytes:
    nested = [random_message(rng, depth + 1) for _ in range(rng.randint(0, 2))] if depth < 4 else []
    return message(random_name(rng, 1 if rng.random() < 0.9 else 2),
                   [field(random_name(rng, 1), i + 1, rng.choice((5, 9, 11, 14))) for i in range(rng.randint(0, 3))],
                   nested=nested, enums=[enum(rng.choice(WORDS), [(rng.choice(WORDS), 0)])] if rng.random() < 0.3
                   else [], oneofs=[len_field(1, rng.choice(WORDS))] if rng.random() < 0.2 else [])


def random_registry(rng: random.Random) -> Registry:
    files = []
    for index in range(rng.randint(1, 3)):
        files.append(decoded(file(f"f{index}.proto", package=random_name(rng, rng.randint(0, 3)),
                                  messages=[random_message(rng, 0) for _ in range(rng.randint(1, 3))],
                                  enums=[enum(rng.choice(WORDS), [(rng.choice(WORDS), 1)])],
                                  services=[service(rng.choice(WORDS), [method(rng.choice(WORDS), ".a", ".b")])])))
    return Registry(files, builtins=rng.random() < 0.3)


def test_tree_lookup_matches_the_string_lookup():
    rng = random.Random(2026)
    checked = 0
    for _ in range(150):
        reg = random_registry(rng)
        names = list(reg.symbols)
        for _ in range(60):
            relative_to = rng.choice(names) if names and rng.random() < 0.8 else random_name(rng, rng.randint(0, 6))
            if rng.random() < 0.5:
                relative_to += "." + random_name(rng, rng.randint(1, 2))
            name = random_name(rng, rng.randint(1, 4))
            if rng.random() < 0.1:
                name = "." + name
            for types_only in (False, True):
                assert reg.resolve(name, relative_to, types_only=types_only) is \
                    string_resolve(reg, name, relative_to, types_only), (name, relative_to, types_only)
                checked += 1
    assert checked == 150 * 60 * 2


def string_import_alias(reg: Registry, path: str):
    """The reference: the longest recovered name that ends the path after a "/"."""
    if path in reg.files:
        return path
    matches = sorted((name for name in reg.files if path.endswith("/" + name)), key=len, reverse=True)
    return matches[0] if matches else None


def test_import_alias_matches_the_reference():
    rng = random.Random(7)
    parts = ("a", "b", "x.proto", "y.proto", "")
    for _ in range(200):
        names = {"/".join(rng.choice(parts) for _ in range(rng.randint(1, 3))) for _ in range(rng.randint(1, 6))}
        reg = Registry([decoded(file(n, package="p")) for n in sorted(names)], builtins=False)
        for _ in range(20):
            path = "/".join(rng.choice(parts) for _ in range(rng.randint(1, 5)))
            assert reg.import_alias(path) == string_import_alias(reg, path), (sorted(names), path)
            assert reg.import_alias(path) == string_import_alias(reg, path)  # the remembered answer too


def test_registry_refuses_files_beyond_its_name_budget(monkeypatch):
    first = decoded(file("a.proto", package="pkg", messages=[message("M", [field("f", 1)])]))
    second = decoded(file("b.proto", package="other", messages=[message("N")]))
    monkeypatch.setattr(registry_module, "MAX_NAME_CHARS", name_load(first).chars + 3)
    reg = Registry([first, second], builtins=False)
    assert list(reg.files) == ["a.proto"] and reg.find("other.N") is None
    assert "left out of name resolution" in reg.conflicts[-1]
    assert "message N {" in render_file(second, reg).text  # a file left out still prints


def test_conflicts_are_capped_and_cut_short():
    same = decoded(file("x.proto", package="p", messages=[message("M", [field("f", i + 1) for i in range(1500)])]))
    reg = Registry([same], builtins=False)
    assert len(reg.conflicts) == registry_module.MAX_CONFLICTS + 1
    assert reg.conflicts[0] == "p.M.f is defined in x.proto and x.proto"
    assert reg.conflicts[-1] == f"more conflicts follow; only the first {registry_module.MAX_CONFLICTS} are listed"
    long = "N" * 5000
    twice = decoded(file("y.proto", package="p", messages=[message(long), message(long)]))
    [text] = Registry([twice], builtins=False).conflicts
    assert len(text) == 1003 and text.endswith("...")


def test_deep_type_references_stay_correct_past_the_candidate_limit():
    depth = MAX_NAME_CANDIDATES + 6
    inner = message(f"A{depth - 1}")
    for level in range(depth - 2, -1, -1):
        inner = message(f"A{level}", nested=[inner])
    target = ".p." + ".".join(f"A{i}" for i in range(depth))
    blob = decoded(file("deep.proto", package="p", syntax="proto3",
                        messages=[inner, message("B", [field("ref", 1, 11, 1, target)])]))
    reg = Registry([blob])
    text = render_file(blob, reg).text
    line = next(line for line in text.split("\n") if line.strip().endswith("ref = 1;"))
    written = line.split()[0]
    # the shortest tail that resolves ("A0.A1...") is longer than the candidates tried: the
    # package-qualified name is written instead, which resolves to the same message
    assert written == target[1:]
    assert reg.resolve(written, "p.B.ref", types_only=True).full_name == target[1:]
    shallow = decoded(file("s.proto", package="p", messages=[message("A0", nested=[message("A1")]),
                                                           message("B", [field("ref", 1, 11, 1, ".p.A0.A1")])]))
    assert "A0.A1 ref = 1;" in render_file(shallow, Registry([shallow])).text


# --------------------------------------------------------------------------- search budgets


def quadratic_trap(count: int) -> bytes:
    """Thousands of ".proto" candidates whose scans each read to the end of the data before failing.

    Every inner field name restarts a scan that runs through all the message types after it; the
    file is an editions file without an edition, so each candidate is rejected only at the end.
    """
    msgs = b"".join(len_field(4, len_field(1, "M") + len_field(2, len_field(1, "b.proto"))) for _ in range(count))
    return len_field(1, "a.proto") + msgs + len_field(12, "editions")


def test_rejected_candidates_share_a_decoding_budget():
    good = blob_bytes("ten1.proto")
    trap = quadratic_trap(600)
    img = image_of(good, b"\x00" * 8, trap)
    options = LocateOptions(scan_work_per_byte=1, scan_work_base=20000, compressed=False)
    result = locate(img, options=options)
    assert [f.name for f in result.found] == ["ten1.proto"]  # what comes before is still found
    assert any("stopped searching after decoding" in w for w in result.warnings)
    budget = img.size + 20000
    assert budget < result.stats["rejected_bytes"] <= budget + len(trap)
    # unbudgeted, the same search decodes about count**2 / 2 records
    roomy = locate(img, options=LocateOptions(scan_work_per_byte=1, scan_work_base=1 << 30, compressed=False))
    assert roomy.stats["rejected_bytes"] > 50 * len(trap) and not roomy.warnings


def test_the_default_budget_bounds_the_trap_linearly():
    trap = quadratic_trap(2000)
    img = image_of(trap)
    result = locate(img, options=LocateOptions(compressed=False))
    defaults = LocateOptions()
    assert result.stats["rejected_bytes"] <= defaults.scan_work_per_byte * img.size + defaults.scan_work_base + len(trap)
    assert result.found == ()


def test_the_section_scan_shares_the_budget():
    trap = quadratic_trap(300)
    img = image_of(trap)
    result = locate(img, [SectionHint("protodesc_cold", 0x1000, 0x1000 + len(trap))],
                    options=LocateOptions(filenames=False, compressed=False, scan_work_per_byte=0,
                                          scan_work_base=5000))
    assert result.found == () and any("stopped searching" in w for w in result.warnings)
    assert result.stats["rejected_bytes"] <= 5000 + len(trap)


def test_symbols_at_one_address_are_tried_once():
    trap = quadratic_trap(50)
    img = image_of(trap)
    one = locate(img, symbols=[SymbolHint("descriptor_table_protodef_x", 0x1000)],
                 options=LocateOptions(filenames=False, compressed=False))
    many = locate(img, symbols=[SymbolHint("descriptor_table_protodef_x", 0x1000)] * 1000,
                  options=LocateOptions(filenames=False, compressed=False))
    assert one.stats["rejected_bytes"] == many.stats["rejected_bytes"] > 0
    # a gzipped (golang/protobuf v1) symbol at the same address is still read its own way
    stream = zlib.compressobj(9, zlib.DEFLATED, 31)
    gzipped = stream.compress(blob_bytes("ten1.proto")) + stream.flush()
    both = locate(image_of(gzipped), symbols=[SymbolHint("descriptor_table_protodef_x", 0x1000),
                                             SymbolHint("pkg.fileDescriptor_0011223344556677", 0x1000)],
                  options=LocateOptions(filenames=False, compressed=False))
    assert [(f.method, f.symbol) for f in both.found] == [("gzip", "pkg.fileDescriptor_0011223344556677")]


def test_the_budget_warning_is_given_once():
    search = locate_module._Search(image_of(b"\x00"), LocateOptions(scan_work_per_byte=0, scan_work_base=10),
                                   None, None)
    search.charge(0, 8)
    assert not search.exhausted and not search.warnings
    search.charge(0, 8)
    search.charge(0, 8)
    assert search.exhausted and len(search.warnings) == 1 and "after decoding 16 bytes" in search.warnings[0]


def test_stream_search_has_an_input_budget():
    stream = zlib.compress(blob_bytes("ten1.proto"))
    img = image_of(stream, b"\x00" * 4, stream)
    result = locate(img, options=LocateOptions(filenames=False, stream_work_per_byte=0, stream_work_base=1))
    assert result.stats["streams_tried"] == 1 and any("compressed bytes" in w for w in result.warnings)
    assert len(locate(img, options=LocateOptions(filenames=False)).found) == 2


def test_inflate_feeds_a_non_stream_one_small_chunk():
    junk = bytes(random.Random(3).randrange(256) for _ in range(1 << 16))
    result, fed, produced = _inflate(b"\x78\x9c" + junk, 0, False, 1 << 20, 1 << 20)
    assert result is None and fed <= 1024 and produced <= (1 << 20) + 1
    stream = zlib.compress(b"x" * 300000, 9)
    result, fed, produced = _inflate(stream + b"tail", 0, False, 1 << 20, 1 << 20)
    assert result == (b"x" * 300000, len(stream)) and fed == len(stream) + 4 and produced == 300000
    result, fed, produced = _inflate(stream, 0, False, 1000, 1 << 20)
    assert result is None and produced == 1001  # a stream that decompresses to too much still counts its work


def test_symbol_slices_that_share_one_stream_inflate_it_once():
    bomb = gzip.compress(bytes(40 << 20), 9, mtime=0)  # about 40 KB that inflate to 40 MiB
    headers = b"".join(struct.pack("<QQQ", 0x100000, len(bomb), len(bomb)) for _ in range(20))
    img = MemoryImage([Region(0x1000, headers, ".data", writable=True), Region(0x100000, bomb, ".rodata")])
    symbols = [SymbolHint(f"pkg.fileDescriptor_{index:016x}", 0x1000 + 24 * index) for index in range(20)]
    result = locate(img, symbols=symbols, options=LocateOptions(filenames=False, compressed=False))
    assert result.found == () and result.stats["streams_tried"] == 1
    assert result.stats["decompressed_bytes"] <= LocateOptions().max_stream_output + 1


def test_rejected_streams_count_toward_the_output_budget():
    limit = 1 << 16
    streams = [gzip.compress(bytes([index + 1]) * (2 * limit), 9, mtime=0) for index in range(8)]
    img = image_of(*(bytes(16) + stream for stream in streams))
    options = LocateOptions(filenames=False, max_stream_output=limit, max_total_output=3 * limit)
    starts, address = [], 0x1000
    for stream in streams:
        starts.append(address + 16)
        address += 16 + len(stream)
    symbols = [SymbolHint(f"pkg.fileDescriptor_{index:016x}", start) for index, start in enumerate(starts)]
    scanned = locate(img, options=options)
    followed = locate(img, symbols=symbols, options=LocateOptions(
        filenames=False, compressed=False, max_stream_output=limit, max_total_output=3 * limit))
    for result in (scanned, followed):
        assert result.found == () and result.stats["streams_inflated"] == 0
        assert result.stats["streams_tried"] <= 4 and result.stats["decompressed_bytes"] <= 4 * (limit + 1)
        assert any("MiB of output" in w for w in result.warnings)


def test_the_symbol_path_has_the_stream_input_budget():
    img = image_of(gzip.compress(blob_bytes("ten1.proto"), mtime=0))
    symbol = [SymbolHint("pkg.fileDescriptor_0011223344556677", 0x1000)]
    starved = locate(img, symbols=symbol, options=LocateOptions(filenames=False, compressed=False,
                                                                stream_work_per_byte=0, stream_work_base=0))
    assert starved.found == () and starved.stats["streams_tried"] == 0
    assert any("compressed bytes" in w for w in starved.warnings)
    assert locate(img, symbols=symbol, options=LocateOptions(filenames=False, compressed=False)).found


def test_the_total_output_cap_follows_the_suite_limit():
    assert LocateOptions().max_total_output <= 256 << 20


def wide_file(count: int, package: str = "p") -> bytes:
    """A descriptor with ``count`` empty nested messages: two bytes each, one decoded message each."""
    return file("w.proto", package=package, messages=[message("M", extra=len_field(3, b"") * count)])


def test_copies_of_one_stream_share_one_decoded_tree():
    count = 20000
    stream = gzip.compress(wide_file(count), mtime=0)
    result = locate(image_of(*(bytes(8) + stream for _ in range(8))), options=LocateOptions(filenames=False))
    assert len(result.found) == 8 and len({id(f.file) for f in result.found}) == 1
    assert _message_count(result.found[0].file) == count + 2  # the file, M and the nested messages


def test_decoded_messages_kept_are_capped():
    count = 20000
    streams = [gzip.compress(wide_file(count, f"p{index}"), mtime=0) for index in range(4)]
    result = locate(image_of(*(bytes(8) + stream for stream in streams)),
                    options=LocateOptions(filenames=False, max_total_messages=50_000))
    assert 0 < len(result.found) <= 2 and sum(_message_count(f.file) for f in result.found) <= 50_000
    assert any("stopped keeping descriptors after" in w for w in result.warnings)


# --------------------------------------------------------------------------- amplification by sharing


def test_a_group_body_is_printed_once_however_many_fields_use_it():
    depth, copies = 12, 3
    blob = group_tower(depth, copies)
    assert len(blob) < 1500
    tree = decoded(blob)
    rendered = render_file(tree, Registry([tree]))
    assert rendered.text.count("group G = 1 {") == depth  # one body per level, not copies ** depth
    notes = [w for w in rendered.warnings if "cannot be written as a group here" in w]
    assert len(notes) == depth * (copies - 1)
    assert len(rendered.text) < 8 * len(blob)
    [item] = export_plan(analyze_image(image_of(bytes(8), blob, bytes(8))))
    assert item.text.count("group G = 1 {") == depth


def test_tables_that_share_one_instance_array_name_it_once(monkeypatch):
    count, tables = 2000, 64
    blob = file("t.proto", package="p", syntax="proto3", messages=[message(f"M{i}") for i in range(count)])
    img = cpp_table_image(blob, "t.proto", count, tables=tables)
    calls = []
    real = recover_module.instance_labels

    def counting(*args):
        calls.append(1)
        return real(*args)

    monkeypatch.setattr(recover_module, "instance_labels", counting)
    [item] = analyze_image(img).files
    assert len(item.cpp_tables) == tables and len(calls) == 1
    assert len({id(t.instances) for t in item.cpp_tables}) == 1 and len(item.cpp_tables[0].instances) == count
    monkeypatch.setattr(cpp, "MAX_INSTANCE_LABELS", count - 1)
    capped = analyze_image(img)
    assert [t.instances for t in capped.files[0].cpp_tables] == [()] * tables
    assert any("stopped naming default instances after" in w for w in capped.warnings)


def test_go_types_headers_that_share_an_array_check_it_once(monkeypatch):
    calls = []
    real = golang._check
    monkeypatch.setattr(golang, "_check", lambda *args: calls.append(args[1]) or real(*args))
    layout = [golang.GoTypeEntry("message", "p.M")]
    for kind in (22, 5):  # a pointer type as expected (verified), then an int32 (only the layout fits)
        calls.clear()
        cache: dict = {}
        assert match_go_types(go_types_candidates([(kind, 100)]), layout, cache) is None
        assert len(calls) == 1 and list(cache.values()) == [None]  # nothing per element is kept
    calls.clear()
    match = match_go_types(go_types_candidates([(5, 50), (22, 1)]), layout)
    assert match is not None and match.kinds_checked
    assert (match.header, match.array) == (GO_DATA + 0x100 + 24 * 50, GO_DATA + 16)
    assert len(calls) == 3  # each array once, then the winner's elements


def test_import_paths_with_a_million_components_resolve_in_linear_time():
    reg = Registry([decoded(file("y.proto", package="p")), decoded(file("b/x.proto", package="q"))], builtins=False)
    started = time.monotonic()
    assert reg.import_alias("a/" * 1_000_000 + "z.proto") is None
    assert reg.import_alias("a/" * 1_000_000 + "b/x.proto") == "b/x.proto"
    if PERF:
        assert time.monotonic() - started < 30  # an algorithmic bound: the quadratic search took hours


@pytest.mark.parametrize("dependency", ["d" * 5000 + ".proto", "a\x01b.proto"])
def test_implausible_import_names_reject_strict_blobs(dependency):
    bare = file("g.proto", syntax="proto3", deps=[dependency])
    with pytest.raises(ParseError, match="implausible dependency names"):
        read_file_descriptor(bare, 0, length=len(bare), strict=True)
    assert "implausible dependency names" in read_file_descriptor(bare, 0, length=len(bare)).warnings[0]
    options = LocateOptions(filenames=False)
    assert locate(image_of(bytes(8), gzip.compress(bare, mtime=0), bytes(8)), options=options).found == ()
    # with more in front of the import, the stream's name search may keep that part, never the import
    packaged = file("g.proto", package="p", syntax="proto3", deps=[dependency])
    found = locate(image_of(bytes(8), gzip.compress(packaged, mtime=0), bytes(8)), options=options).found
    assert all(not f.file.list("dependency") and not f.exact for f in found)
    optional = file("g.proto", syntax="proto3", option_deps=[dependency])
    warnings = read_file_descriptor(optional, 0, length=len(optional)).warnings
    assert any("implausible option dependency names" in w for w in warnings)


# --------------------------------------------------------------------------- fast paths for large binaries


@pytest.mark.parametrize("ptrsize, big", [(8, False), (4, False), (8, True), (4, True)])
def test_pointer_index_matches_find_pointers(ptrsize, big):
    rng = random.Random(ptrsize * 10 + big)
    targets = [rng.randrange(1 << (8 * ptrsize)) for _ in range(12)] + [0, (1 << (8 * ptrsize)) - 1]
    regions = []
    start = 0x1003
    for _ in range(3):
        data = bytearray(rng.randrange(256) for _ in range(rng.randint(100, 3000)))
        for _ in range(rng.randint(5, 40)):  # plant copies of targets, aligned or not
            target = rng.choice(targets)
            pos = rng.randrange(max(1, len(data) - ptrsize))
            data[pos:pos + ptrsize] = target.to_bytes(ptrsize, "big" if big else "little")
        regions.append(Region(start, bytes(data)))
        start += len(data) + rng.randint(1, 64)
    img = MemoryImage(regions, ptrsize=ptrsize, big_endian=big)
    for limit in (1, 3, 4096):
        index = img.pointer_index(targets + [-1, 1 << 70], limit=limit)
        assert set(index) == set(targets)
        for target in targets:
            assert index[target] == list(img.find_pointers(target, limit=limit)), (target, limit)
    assert img.pointer_index([-5, 1 << 80]) == {}


def test_one_pass_pointer_index_gives_the_same_recovery(monkeypatch):
    binary = loaded("cpp36")
    plain = analyze_image(binary.image, binary.sections, binary.symbols)
    monkeypatch.setattr(recover_module, "_INDEX_THRESHOLD", 0)
    messages: list = []
    indexed = analyze_image(binary.image, binary.sections, binary.symbols, progress=messages.append)
    assert [(f.name, f.cpp_tables) for f in indexed.files] == [(f.name, f.cpp_tables) for f in plain.files]
    assert sum(len(f.cpp_tables) for f in indexed.files) == 9
    assert any(m.startswith("Indexing pointers to") for m in messages)


def test_attempts_outside_the_buffer_are_no_candidates():
    charged: list = []
    assert locate_module._attempt(b"\x0a\x01a", 7, lambda *span: charged.append(span)) is None
    assert locate_module._attempt(b"\x0a\x01a", 0, lambda *span: charged.append(span), 99) is None
    assert charged == []


def test_go_types_cache_gives_the_same_answers():
    binary = loaded("go")
    recovery = analyze_image(binary.image, binary.sections, binary.symbols)
    cache: dict = {}
    for item in recovery.files:
        layout = go_types_layout(item.file)
        assert match_go_types(binary.image, layout, cache) == match_go_types(binary.image, layout), item.name
    assert cache  # the shapes were remembered


def test_descriptor_sets_order_import_chains_thousands_long():
    count = 1500
    blobs = [file(f"c{i:05d}.proto", package="p", syntax="proto3", deps=[f"c{i + 1:05d}.proto"] if i + 1 < count
                  else [], messages=[message(f"M{i}")]) for i in range(count)]
    recovery = analyze_image(image_of(*(b"\x00" * 8 + blob for blob in blobs)))
    assert len(recovery.files) == count
    order = [blob.name for blob in parse_descriptor_set(descriptor_set(recovery))]
    assert order == [f"c{i:05d}.proto" for i in range(count - 1, -1, -1)]  # every import before its importer
    cyclic = [file("x.proto", package="p", deps=["y.proto"]), file("y.proto", package="p", deps=["x.proto"])]
    assert len(parse_descriptor_set(descriptor_set(analyze_image(image_of(*(b"\x00" + b for b in cyclic)))))) == 2


def test_deeply_nested_descriptors_render_and_export():
    inner = message("L0", [field("x", 1, 11, 1, ".p.L0")])
    for level in range(1, MAX_DEPTH - 3):
        inner = message(f"L{level}", [field("x", 1, 11, 1, f"L{level - 1}")], nested=[inner])
    blob = file("deep.proto", package="p", syntax="proto3", messages=[inner])
    recovery = analyze_image(image_of(b"\x00" * 16, blob, b"\x00" * 16))
    assert len(recovery.files) == 1
    [item] = export_plan(recovery)
    assert item.text.count("message L") == MAX_DEPTH - 3
    assert descriptor_set(recovery)


def test_fixture_blobs_are_unchanged_by_the_new_checks():
    for name in FIXTURE_FILES:
        raw = blob_bytes(name)
        assert read_file_descriptor(raw, 0).end == len(raw)
        assert read_file_descriptor(raw, 0, length=len(raw)).name == name


# --------------------------------------------------------------------------- work that grew with a product
# Each layout below once cost the product of two sizes from the binary (minutes to hours in one call that
# cancelling could not interrupt).  The functional assertions (counts, budgets, results) always run; the
# time bounds are opt-in (PROTO_RECOVER_PERF=1): CPU seconds far above the fixed cost and far below the old
# one, to catch an algorithmic regression on a developer machine, never on a shared CI runner.


#: The float default pattern before it was made unambiguous: the reference for the language it accepts.
OLD_FLOAT_RE = re.compile(r"-?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\Z")


def float_like(rng: random.Random) -> str:
    """A random string near the float syntax (sign, digits, point, exponent, junk)."""
    def digits() -> str:
        return "".join(rng.choice("0123456789") for _ in range(rng.choice((0, 0, 1, 2, 5, 12))))
    text = rng.choice(("", "-")) + digits() + rng.choice(("", ".", ".", "..")) + digits()
    if rng.random() < 0.5:
        text += rng.choice("eE") + rng.choice(("", "+", "-", "+-")) + digits()
    if rng.random() < 0.3:
        position = rng.randint(0, len(text))
        text = text[:position] + rng.choice("01.-eE+x ") + text[position:]
    return text


def test_float_default_pattern_accepts_the_same_language_as_before():
    alphabet = "01.-eE+x"
    checked = 0
    for length in range(7):
        for chars in itertools.product(alphabet, repeat=length):
            text = "".join(chars)
            assert bool(emit_module._FLOAT_RE.match(text)) == bool(OLD_FLOAT_RE.match(text)), text
            checked += 1
    assert checked == sum(len(alphabet) ** length for length in range(7))
    rng = random.Random(56)
    matched = 0
    for _ in range(3000):
        for text in (float_like(rng), "".join(rng.choice(alphabet + "23456789") for _ in range(rng.randint(0, 40)))):
            expected = bool(OLD_FLOAT_RE.match(text))
            assert bool(emit_module._FLOAT_RE.match(text)) == expected, text
            matched += expected
    assert matched > 300  # the random strings hit both outcomes


def test_long_scalar_defaults_render_quickly_and_are_noted_briefly():
    fields = [field("d", 1, 1, default="1" * 100_000 + "x"), field("f", 2, 2, default="1" * 100_000 + "e"),
              field("near", 3, 1, default="1" * 4000 + "x"), field("i", 4, 5, default="1" * 100_000),
              field("ok", 5, 1, default="1" * 4000 + ".5"), field("edge", 6, 5, default="1" * MAX_NAME),
              field("past", 7, 5, default="1" * (MAX_NAME + 1)), field("s", 8, 9, default="y" * 100_000)]
    raw = file("f.proto", package="p", syntax="proto2", messages=[message("M", fields)])
    blob = decoded(raw)
    started = time.process_time()
    rendered = render_file(blob, Registry([blob]))
    [item] = export_plan(analyze_image(image_of(bytes(8), raw, bytes(8))))
    if PERF:
        assert time.process_time() - started < 10  # the ambiguous pattern needed minutes for these defaults
    notes = [w for w in rendered.warnings if "cannot be written" in w]
    assert len(notes) == 5 and all(len(w) < 200 for w in notes)  # d, f, near, i and past; quoted briefly
    assert sum("... (100001 characters)" in w for w in notes) == 2
    assert any(w.startswith("the default value '" + "1" * 64 + "'... (4097 characters)") for w in notes)
    for text in (rendered.text, item.text):
        assert f"[default = {'1' * 4000}.5]" in text and f"[default = {'1' * MAX_NAME}]" in text
        assert '[default = "' + "y" * 100_000 + '"]' in text  # string defaults are not capped
        assert "1" * 4001 + "x" not in text and "1" * (MAX_NAME + 1) not in text


def test_pointer_index_is_linear_in_the_targets_a_chunk_holds():
    chunk = image_module._INDEX_CHUNK
    targets = [0x10000000 + 16 * index for index in range(20000)]
    hot = 0x30000000  # pointed to far more often than the limit
    words = [0] * (2 * chunk)
    for index, target in enumerate(targets):
        words[index] = target
        words[chunk + 3 * index + 1] = target
    for index in range(MAX_POINTERS + 44):
        words[30000 + index] = hot
        words[chunk + 70000 + index] = hot
    start = 0x100000
    img = MemoryImage([Region(start, struct.pack(f"<{len(words)}Q", *words))])
    ticks: list = []
    started = time.process_time()
    index_of = img.pointer_index(targets + [hot], limit=MAX_POINTERS, tick=lambda: ticks.append(1))
    if PERF:
        assert time.process_time() - started < 30  # one scan of the chunk per matched target took about 80 s
    assert len(ticks) == 2
    for index, target in enumerate(targets):
        assert index_of[target] == [start + 8 * index, start + 8 * (chunk + 3 * index + 1)]
    assert index_of[hot] == [start + 8 * (30000 + index) for index in range(MAX_POINTERS)]
    for target in targets[::2500] + [hot]:
        assert index_of[target] == list(img.find_pointers(target, limit=MAX_POINTERS))


def test_pointer_index_polls_before_each_chunk(monkeypatch):
    monkeypatch.setattr(image_module, "_INDEX_CHUNK", 16)
    targets = [0x5000 + 8 * index for index in range(4)]
    img = MemoryImage([Region(0x1000, struct.pack("<48Q", *(targets[i % 4] for i in range(48))))])  # 3 chunks
    calls: list = []

    def cancelling() -> None:
        calls.append(1)
        if len(calls) == 2:
            raise AnalysisCancelled("stop")

    with pytest.raises(AnalysisCancelled):
        img.pointer_index(targets, tick=cancelling)
    assert len(calls) == 2
    calls.clear()
    index_of = img.pointer_index(targets, tick=lambda: calls.append(1))
    assert len(calls) == 3 and all(len(index_of[t]) == 12 for t in targets)
    calls.clear()
    full = img.pointer_index(targets, limit=4, tick=lambda: calls.append(1))
    assert len(calls) == 1 and all(len(full[t]) == 4 for t in targets)  # every target was full after one chunk
    assert img.pointer_index(targets, limit=0, tick=lambda: calls.append(1)) == {t: [] for t in targets}
    assert len(calls) == 1


def reference_pointer_index(img: MemoryImage, targets, limit: int):
    """The reference: the index as it was built before (one list.index scan per hit)."""
    p = img.ptrsize
    wanted = {}
    for target in targets:
        if 0 <= target < (1 << (8 * p)):
            wanted[int.from_bytes(img.pack_pointer(target), sys.byteorder)] = target
    index = {target: [] for target in wanted.values()}
    code = "Q" if p == 8 else "I"
    for region in img.regions:
        skip = (-region.start) % p
        count = max(0, (len(region.data) - skip) // p)
        words = memoryview(region.data)[skip:skip + count * p].cast(code)
        for base in range(0, count, image_module._INDEX_CHUNK):
            chunk = words[base:base + image_module._INDEX_CHUNK].tolist()
            for word in wanted.keys() & chunk:
                hits = index[wanted[word]]
                pos = chunk.index(word)
                while len(hits) < limit:
                    hits.append(region.start + skip + (base + pos) * p)
                    try:
                        pos = chunk.index(word, pos + 1)
                    except ValueError:
                        break
    return index


def test_pointer_index_matches_the_reference_on_many_layouts(monkeypatch):
    rng = random.Random(57)
    layouts = 0
    for ptrsize, big in [(8, False), (4, False), (8, True), (4, True)] * 500:
        monkeypatch.setattr(image_module, "_INDEX_CHUNK", rng.choice((1, 3, 8, 1 << 18)))
        targets = [rng.randrange(1 << (8 * ptrsize)) for _ in range(rng.randint(1, 6))] + [0]
        regions = []
        start = rng.randrange(0x1000, 0x1010)  # aligned or not
        for _ in range(rng.randint(1, 3)):
            data = bytearray(rng.randrange(256) for _ in range(rng.randint(0, 120)))
            for _ in range(rng.randint(0, 12)):  # plant copies of targets, aligned or not, some many times
                target = rng.choice(targets)
                pos = rng.randrange(max(1, len(data) - ptrsize + 1))
                data[pos:pos + ptrsize] = target.to_bytes(ptrsize, "big" if big else "little")
            regions.append(Region(start, bytes(data)))
            start += len(data) + rng.randint(0, 9)
        img = MemoryImage(regions, ptrsize=ptrsize, big_endian=big)
        asked = targets + [-1, 1 << (8 * ptrsize), rng.choice(targets)]
        for limit in (0, 1, 3, 4096):
            index_of = img.pointer_index(asked, limit=limit)
            assert index_of == reference_pointer_index(img, asked, limit), (limit, targets)
            if limit:
                for target in targets:
                    assert index_of[target] == list(img.find_pointers(target, limit=limit)), (target, limit)
        layouts += 1
    assert layouts == 2000


def tiny_copies(count: int) -> MemoryImage:
    """``count`` copies of one 15-byte descriptor: more than enough to index the pointers to them."""
    blob = len_field(1, "abcd.proto") + len_field(2, "p")
    return image_of(*(bytes(1) + blob for _ in range(count)))


def test_the_pointer_index_of_an_analysis_polls_for_cancelling(monkeypatch):
    monkeypatch.setattr(recover_module, "cancel_poll", functools.partial(errors_module.cancel_poll, interval=0))
    img = tiny_copies(4000)
    seen: list = []
    with pytest.raises(AnalysisCancelled) as caught:
        analyze_image(img, progress=seen.append,
                      should_cancel=lambda: any(m.startswith("Indexing pointers to 4000") for m in seen))
    assert any(entry.name == "pointer_index" for entry in caught.traceback)  # stopped inside the index
    calls: list = []
    real = MemoryImage.pointer_index
    monkeypatch.setattr(MemoryImage, "pointer_index",
                        lambda self, targets, **kwargs: calls.append(kwargs) or real(self, targets, **kwargs))
    assert len(analyze_image(img).files[0].copies) == 4000
    assert calls[-1]["tick"] is None and calls[-1]["limit"] == MAX_POINTERS
    analyze_image(img, should_cancel=lambda: False)
    assert callable(calls[-1]["tick"])


def recorded_budgets(monkeypatch) -> list:
    """The goTypes budgets the analyses make from now on."""
    made: list = []

    class Recorded(golang.GoTypesBudget):
        def __init__(self, total=None) -> None:
            super().__init__(total)
            made.append(self)

    monkeypatch.setattr(recover_module, "GoTypesBudget", Recorded)
    return made


def test_go_types_search_over_many_distinct_arrays_is_bounded(monkeypatch):
    budgets = recorded_budgets(monkeypatch)
    count = headers = 3000
    img = go_types_trap(count, headers)
    started = time.process_time()
    recovery = analyze_image(img)
    if PERF:
        assert time.process_time() - started < 30  # count * headers element checks took minutes
    [item] = recovery.files
    assert item.flavor == "go" and item.go_types is None
    [budget] = budgets
    assert budget.capped and budget.used == golang.MAX_GO_TYPES_ELEMENTS < count * headers
    assert (f"stopped matching Go goTypes tables after {golang.MAX_GO_TYPES_ELEMENTS} element checks"
            in recovery.warnings)
    monkeypatch.setattr(golang, "MAX_GO_TYPES_ELEMENTS", 50_000)
    budgets.clear()
    small = analyze_image(img)
    assert budgets[0].used == 50_000 and "stopped matching Go goTypes tables after 50000 element checks" in \
        small.warnings
    budgets.clear()
    few = analyze_image(go_types_trap(100, 100))  # under the budget: every array is checked, none fits
    assert few.files[0].go_types is None and budgets[0].used == 100 * 101 and not budgets[0].capped
    assert not any("goTypes" in w for w in few.warnings)


def test_go_types_search_over_many_distinct_arrays_can_be_cancelled(monkeypatch):
    budgets = recorded_budgets(monkeypatch)
    monkeypatch.setattr(golang, "cancel_poll", functools.partial(errors_module.cancel_poll, interval=0))
    checked: list = []
    real = golang._check
    monkeypatch.setattr(golang, "_check", lambda *args: checked.append(args[1]) or real(*args))
    with pytest.raises(AnalysisCancelled):
        analyze_image(go_types_trap(3000, 3000), should_cancel=lambda: bool(checked))
    assert len(checked) == 1 and budgets[0].used == 3001  # the next candidate header's poll stopped it


def test_go_types_search_polls_every_candidate_header():
    shape = golang._shape(go_types_layout(decoded(go_types_trap_blob(50))))
    ticks: list = []
    assert golang._fits(go_types_trap(50, 300), shape, lambda: ticks.append(1)) is None
    assert len(ticks) >= 300  # all 300 headers sit in the first search window


def test_long_go_types_array_checks_poll_and_charge_the_budget():
    count = 10000
    img = go_types_trap(count, 1)
    shape = golang._shape(go_types_layout(decoded(go_types_trap_blob(count))))
    array = GO_TRAP_DATA + 32
    ticks: list = []
    budget = golang.GoTypesBudget()
    assert golang._check(img, array, shape, lambda: ticks.append(1), budget) is None  # fails at the last element
    assert len(ticks) == 2 and budget.used == count + 1 and not budget.capped
    small = golang.GoTypesBudget(5000)
    assert golang._check(img, array, shape, None, small) is None
    assert small.capped and small.used == 5000 and small.left == 0
    assert golang._fits(img, shape, None, small) is None  # an exhausted budget searches no further

    def cancelling() -> None:
        raise AnalysisCancelled("stop")

    charged = golang.GoTypesBudget()
    with pytest.raises(AnalysisCancelled):
        golang._check(img, array, shape, cancelling, charged)
    assert charged.used == 4097 and not charged.capped
    assert golang.GoTypesBudget(-5).total == 0 and match_go_types(img, go_types_layout(decoded(
        go_types_trap_blob(count))), budget=golang.GoTypesBudget(0)) is None


def test_import_aliases_of_many_files_sharing_a_last_component_cost_the_path_length():
    names = [f"d{k}/x.proto" for k in range(20000)] + ["a/d7/x.proto"]
    reg = Registry([decoded(file(name, package="p")) for name in names], builtins=False)
    started = time.process_time()
    assert all(reg.import_alias(f"q{k}/x.proto") is None for k in range(200_000))
    assert reg.import_alias("z/d7/x.proto") == "d7/x.proto"
    assert reg.import_alias("z/a/d7/x.proto") == "a/d7/x.proto"  # the longest name the path ends with
    assert reg.import_alias("d7/x.proto") == "d7/x.proto" and reg.import_alias("x.proto") is None
    if PERF:
        assert time.process_time() - started < 30  # comparing every path with every such name took minutes


def test_an_importer_of_many_paths_next_to_many_files_is_related_quickly():
    count, imports = 10000, 100_000
    importer = file("imp.proto", package="p", deps=[f"q{k}/x.proto" for k in range(imports)] + ["z/d9/x.proto"])
    tiny = [file(f"d{k}/x.proto", package="p") for k in range(count)]
    img = image_of(bytes(8), importer, *(bytes(1) + blob for blob in tiny), bytes(8))
    started = time.process_time()
    recovery = analyze_image(img)
    if PERF:
        assert time.process_time() - started < 30  # the per-path name scan took over a minute here
    item = recovery.file("imp.proto")
    assert len(recovery.files) == count + 1
    assert item.missing == tuple(f"q{k}/x.proto" for k in range(imports))
    assert item.aliases == (("z/d9/x.proto", "d9/x.proto"),)


def test_import_alias_matches_the_reference_on_many_registries():
    rng = random.Random(59)
    parts = ("a", "b", "x.proto", "y.proto", "", "/", "a/b")
    for _ in range(2000):
        names = {"/".join(rng.choice(parts) for _ in range(rng.randint(1, 4))) for _ in range(rng.randint(1, 6))}
        if rng.random() < 0.3:
            names.add("/" + rng.choice(sorted(names)))
        if rng.random() < 0.3:
            names.add(rng.choice(sorted(names)) + "/")
        reg = Registry([decoded(file(name, package="p")) for name in sorted(names)], builtins=False)
        for round_ in range(2):
            for _ in range(8):
                path = "/".join(rng.choice(parts) for _ in range(rng.randint(1, 6)))
                if rng.random() < 0.2:
                    path = rng.choice(("/", "z/")) + path
                expected = string_import_alias(reg, path)
                assert reg.import_alias(path) == expected, (sorted(reg.files), path)
                assert reg.import_alias(path) == expected  # the remembered answer too
            if round_ == 0:  # a file added later is found too
                reg.add_file(decoded(file("/".join(rng.choice(parts) for _ in range(rng.randint(1, 5))),
                                          package="p")))


def test_import_alias_stays_exact_when_every_name_hash_collides(monkeypatch):
    monkeypatch.setattr(registry_module, "hash", lambda value: 0, raising=False)  # one bucket for every name
    rng = random.Random(60)
    parts = ("a", "b", "x.proto", "", "a/b")
    for _ in range(300):
        names = {"/".join(rng.choice(parts) for _ in range(rng.randint(1, 4))) for _ in range(rng.randint(1, 8))}
        reg = Registry([decoded(file(name, package="p")) for name in sorted(names)], builtins=False)
        for _ in range(10):
            path = "/".join(rng.choice(parts) for _ in range(rng.randint(1, 6)))
            assert reg.import_alias(path) == string_import_alias(reg, path), (sorted(reg.files), path)


# --------------------------------------------------------------------------- names read from symbol tables


def elf_with_sections(sections, body: bytes) -> bytes:
    """An ELF64 with ``body`` right after its header and then the section headers ``sections`` (field tuples)."""
    sh_off = (64 + len(body) + 7) & ~7
    body += bytes(sh_off - 64 - len(body))
    return elf64(shoff=sh_off, shnum=len(sections),
                 body=body + b"".join(struct.pack("<IIQQQQIIQQ", *section) for section in sections))


def test_aliased_symbol_tables_of_one_long_name_stay_within_the_names_budget():
    # 4094 headers name one table of 490 symbols that all point at one name of 8191 characters: without a
    # budget, two million names of 8191 characters (16 GB) from a file of 282 KB
    long = binfmt.MAX_STRING - 1
    strtab = b"\x00" + b"A" * long
    symbols = bytes(24) + struct.pack("<IBBHQQ", 1, 0x11, 0, 1, 0x1000, 0) * 489
    sections = [(0,) * 10, (0, 3, 0, 0, 64 + len(symbols), len(strtab), 0, 0, 1, 0)]
    sections += [(0, 2, 0, 0, 64, len(symbols), 1, 1, 8, 24)] * (binfmt.MAX_HEADERS - 2)
    data = elf_with_sections(sections, symbols + strtab)
    binary = load_binary(data)
    budget = max(binfmt.MAX_MAPPING_FACTOR * len(data), binfmt.MIN_NAME_CHARS)
    assert binary.format == "elf" and len(data) < 300_000
    assert sum(len(symbol.name) for symbol in binary.symbols) <= budget
    assert len(binary.symbols) == budget // long and binary.symbols[0].name == "A" * long


def test_macho_and_coff_symbol_names_are_charged_to_the_names_budget(monkeypatch):
    monkeypatch.setattr(binfmt, "MIN_NAME_CHARS", 1000)
    long = b"B" * (binfmt.MAX_STRING - 1)
    count = 5000
    symoff = 0x400
    macho = bytearray(macho64([struct.pack("<IIIIII", 0x2, 24, symoff, count, symoff + 16 * count, len(long) + 2)]))
    macho += struct.pack("<IBBHQ", 1, 0x0F, 1, 0, 0x1000) * count + b"\x00" + long + b"\x00"
    symbols = load_macho(bytes(macho)).symbols
    budget = binfmt.MAX_MAPPING_FACTOR * len(macho)
    assert len(symbols) == budget // len(long) < count and sum(len(s.name) for s in symbols) <= budget
    coff = bytearray(pe([(b".data", 0x100, 0, 0)]))
    struct.pack_into("<II", coff, 0x4C, len(coff), count)  # the COFF symbol table follows the sections
    coff += struct.pack("<8sIhHBB", bytes(4) + struct.pack("<I", 4), 0, 1, 0, 2, 0) * count
    coff += struct.pack("<I", 4 + len(long) + 1) + long + b"\x00"
    binary = load_binary(bytes(coff))
    budget = binfmt.MAX_MAPPING_FACTOR * len(coff)
    assert binary.format == "pe" and len(binary.symbols) == budget // len(long) < count
    small = binfmt._Budget(0)
    small.names_left = 3
    assert small.short_name(b"abcd\x00\x00\x00\x00") == "abcd" and small.short_name(b"x\x00") is None
    assert small.name(binfmt._Strings(b"\x00x\x00"), 1) is None


def test_relocation_tables_named_by_several_headers_are_applied_once(monkeypatch):
    rela = struct.pack("<QQq", 0x2000, 8, 0x1234) * 2
    strtab = b"\x00sym\x00"
    symbols = bytes(24) + struct.pack("<IBBHQQ", 1, 0x11, 0, 1, 0x1000, 0)
    strtab_at = 64 + len(rela)
    sections = [(0,) * 10, (0, 3, 0, 0, strtab_at, len(strtab), 0, 0, 1, 0),
                (0, 4, 0, 0, 64, len(rela), 0, 0, 8, 24), (0, 4, 0, 0, 64, len(rela), 0, 0, 8, 24),
                (0, 2, 0, 0, strtab_at + len(strtab), len(symbols), 1, 1, 8, 24)]
    data = elf_with_sections(sections, rela + strtab + symbols)
    monkeypatch.setattr(binfmt, "MAX_SYMBOLS", 3)  # the two relocations, then the symbol
    assert [symbol.name for symbol in load_elf(data).symbols] == ["sym"]


# --------------------------------------------------------------------------- candidates that read far ahead


def test_a_group_after_the_file_name_ends_the_scan_without_walking_it(monkeypatch):
    # FileDescriptorProto has no groups: a group tag right after the name was walked through the following
    # kilobytes for every candidate, while each candidate was charged only for its name
    trap = (len_field(1, "a.proto") + b"\x13" + b"\x08\x00" * 500) * 200
    walks: list = []
    real = wire_module._group_end
    monkeypatch.setattr(wire_module, "_group_end", lambda *args: walks.append(args[1]) or real(*args))
    result = locate(image_of(trap), options=LocateOptions(compressed=False))
    assert result.found == () and walks == []
    assert result.stats["rejected_bytes"] >= 200 * len(len_field(1, "a.proto"))
    name = len_field(1, "a.proto")
    # what a failed read went through counts as examined: a length past the end, an unknown field
    assert scan_file_descriptor(name + b"\x12\x7f" + b"x" * 8, 0) == (None, len(name) + 1)
    assert scan_file_descriptor(name + b"\x98\x06\x01", 0) == (None, len(name) + 3)


def test_names_in_a_dense_stream_poll_cancellation_and_charge_the_budget():
    stream = zlib.compress(b".proto" * 500_000, 9)  # 3 MB of names that start no blob
    img = image_of(bytes(16), stream, bytes(16))
    options = LocateOptions(filenames=False)
    asked: list = []
    result = locate(img, options=options, should_cancel=lambda: asked.append(1) or False)
    assert asked  # the name loop polls (it polled only between the 1 MiB windows of its byte search)
    assert result.found == () and any("stopped searching after decoding" in w for w in result.warnings)
    budget = options.scan_work_per_byte * img.size + options.scan_work_base
    assert budget < result.stats["rejected_bytes"] <= budget + MAX_NAME + 8
    with pytest.raises(AnalysisCancelled):
        locate(img, options=options, should_cancel=lambda: True)


def test_remembered_newline_searches_match_a_fresh_search():
    rng = random.Random(61)
    for _ in range(300):
        size = rng.randint(1, 3 * MAX_NAME)
        density = rng.choice((0.0, 0.001, 0.01, 0.2))
        buf = bytes(0x0A if rng.random() < density else rng.choice((0x41, 0x07, 0x2E)) for _ in range(size))
        newlines = locate_module._Newlines(buf)
        fresh = locate_module._Newlines(buf)
        end = 0
        for _ in range(60):
            end = min(size, rng.choice((end + rng.randint(0, 12), end + rng.randint(0, 2 * MAX_NAME),
                                        rng.randint(0, size))))
            floor = max(0, end - rng.choice((0, 5, MAX_NAME + 3, rng.randint(0, size))))
            assert newlines.last_before(floor, end) == buf.rfind(b"\n", floor, end), (floor, end)
            assert list(_name_candidates(buf, end, fresh)) == list(_name_candidates(buf, end)), end
    dense = b".proto" * 2000
    newlines = locate_module._Newlines(dense)
    for pos in range(0, len(dense), 6):
        assert list(_name_candidates(dense, pos + 6, newlines)) == []
    assert newlines.take() <= len(dense) and newlines.take() == 0  # each byte once, not once per name


# --------------------------------------------------------------------------- output that grows with references


@pytest.mark.parametrize("shape", ["packed enum option", "repeated option entries", "shared map entry"])
def test_names_referred_to_many_times_cannot_grow_the_output_past_its_budget(shape):
    long, count = 4000, 5000  # names below MAX_NAME; every reference printed one in full (25 million characters)
    if shape == "packed enum option":
        blob = file("a.proto", enums=[enum("E", [("A" * long, 1)])],
                    extensions=[field("opt", 50000, 14, 3, ".E", extendee=".google.protobuf.FileOptions")],
                    options=len_field(50000, b"\x01" * count))
    elif shape == "repeated option entries":
        blob = file("b.proto", extensions=[field("X" * long, 50000, 5, 3, extendee=".google.protobuf.FileOptions")],
                    options=varint_field(50000, 1) * count)
    else:
        entry = message("EEntry", [field("key", 1, 9), field("value", 2, 11, 1, "." + "A" * long)],
                        options=varint_field(7, 1))
        blob = file("c.proto", messages=[message("M", [field(f"f{i}", i + 1, 11, 3, ".M.EEntry") for i in range(count)],
                                                 nested=[entry]), message("A" * long)])
    [item] = export_plan(analyze_image(image_of(bytes(8), blob, bytes(8))))
    assert len(item.text) <= output_budget(len(blob))
    assert item.text.endswith(TRUNCATED + "\n" + ("}\n" if shape == "shared map entry" else ""))  # (inside M)
    assert any("output was truncated" in w for w in item.warnings)
    if shape == "shared map entry":  # every field is a map of its own (protoc cannot share an entry), with a note
        assert item.text.count("map<string, ") > 1 and "EEntry f" not in item.text
        note = "field 'f1' uses the map entry M.EEntry of an earlier field, which protoc cannot express"
        assert f"// [proto-recover] {note}" in item.text and any(w.startswith(note) for w in item.warnings)


def test_truncated_output_closes_the_blocks_it_opened():
    long = 4000
    options = varint_field(50000, 1) * 400
    blob = file("n.proto", package="n", extensions=[field("X" * long, 50000, 5, 3,
                                                          extendee=".google.protobuf.MessageOptions")],
                messages=[message("A", nested=[message("B", options=options)])])
    tree = decoded(blob)
    rendered = render_file(tree, Registry([tree]))
    lines = rendered.text.rstrip("\n").split("\n")
    assert lines[-3:] == ["    " + TRUNCATED, "  }", "}"] and len(rendered.text) <= output_budget(len(blob))
    assert rendered.text.count("{") == rendered.text.count("}")


def test_options_print_at_most_their_value_cap_and_name_enum_values():
    count = MAX_OPTION_VALUES + 50
    blob = file("o.proto", package="o", enums=[enum("E", [("ZERO", 0), ("ONE", 1)])],
                extensions=[field("opt", 50000, 14, 3, ".o.E", extendee=".google.protobuf.FileOptions")],
                options=len_field(50000, b"\x01\x00\x07" * (count // 3 + 1)))
    tree = decoded(blob)
    rendered = render_file(tree, Registry([tree]))
    assert rendered.text.count("option (opt) = ") == MAX_OPTION_VALUES
    assert rendered.text.count("option (opt) = ONE;") == MAX_OPTION_VALUES // 3 + 1
    assert rendered.text.count("option (opt) = ZERO;") == rendered.text.count("option (opt) = 7;") == \
        MAX_OPTION_VALUES // 3
    assert any(f"has more than {MAX_OPTION_VALUES} values" in w for w in rendered.warnings)


def capped_definitions() -> bytes:
    """``o.Agg`` (a packed ``v``, an ``inner`` Agg, a string ``name``) as a file option and as a feature."""
    return file("o.proto", package="o", deps=["google/protobuf/descriptor.proto"],
                messages=[message("Agg", [field("v", 1, 5, 3), field("inner", 2, 11, 1, ".o.Agg"),
                                          field("name", 3, 9)])],
                extensions=[field("agg", 50000, 11, 1, ".o.Agg", extendee=".google.protobuf.FileOptions"),
                            field("feat", 9995, 11, 1, ".o.Agg", extendee=".google.protobuf.FeatureSet")])


def rendered_with_definitions(user: bytes):
    files = [decoded(user), decoded(capped_definitions())]
    return render_file(files[0], Registry(files))


def cap_note(option: str, path: str = "") -> str:
    where = f" in its field {path}" if path else ""
    return f"option ({option}) has more than {MAX_OPTION_VALUES} values{where}; only the first {MAX_OPTION_VALUES} " \
           "are printed"


def option_line(text: str, prefix: str) -> str:
    [line] = [line for line in text.splitlines() if line.startswith(prefix)]
    return line


PACKED_PAST_THE_CAP = len_field(1, b"\x05" * (2 * MAX_OPTION_VALUES))


@pytest.mark.parametrize("path", ["v", "inner.v"])
def test_packed_fields_inside_a_message_option_note_the_values_left_out(path):
    # the cap on packed values once applied inside message values too, with no note and no warning
    value = PACKED_PAST_THE_CAP if path == "v" else len_field(2, PACKED_PAST_THE_CAP)
    rendered = rendered_with_definitions(file("u.proto", package="u", deps=["o.proto"],
                                              options=len_field(50000, value)))
    assert option_line(rendered.text, "option (o.agg) = ").count("v: 5") == MAX_OPTION_VALUES
    note = cap_note("o.agg", path)
    assert rendered.warnings == (note,) and f"// [proto-recover] {note}\n" in rendered.text


def test_packed_fields_inside_a_feature_extension_note_the_values_left_out():
    flat = file("a.proto", syntax="editions", edition=1000, deps=["o.proto"],
                options=len_field(50, len_field(9995, PACKED_PAST_THE_CAP)))
    rendered = rendered_with_definitions(flat)
    assert rendered.text.count("option features.(o.feat).v = 5;") == MAX_OPTION_VALUES
    assert rendered.warnings == (cap_note("o.feat", "v"),) and f"// [proto-recover] {cap_note('o.feat', 'v')}\n" in \
        rendered.text
    nested = file("a.proto", syntax="editions", edition=1000, deps=["o.proto"],  # not flat: one message value
                  options=len_field(50, len_field(9995, len_field(2, PACKED_PAST_THE_CAP))))
    rendered = rendered_with_definitions(nested)
    assert option_line(rendered.text, "option features.(o.feat) = ").count("v: 5") == MAX_OPTION_VALUES
    assert rendered.warnings == (cap_note("o.feat", "inner.v"),)


def feature_records(records: bytes):
    return rendered_with_definitions(file("a.proto", syntax="editions", edition=1000, deps=["o.proto"],
                                          options=len_field(50, records)))


def assert_notes_once(rendered, *notes: str) -> None:
    """The warnings are exactly ``notes``, each printed once as a comment."""
    assert rendered.warnings == notes
    for note in notes:
        assert rendered.text.count(f"// [proto-recover] {note}\n") == 1


def test_a_feature_extension_spread_over_many_records_prints_at_most_the_cap():
    # the cap once applied per record: 30000 one-value records printed 30000 lines and no note
    rendered = feature_records(len_field(9995, varint_field(1, 5)) * (3 * MAX_OPTION_VALUES))
    assert rendered.text.count("option features.(o.feat).v = 5;") == MAX_OPTION_VALUES
    assert_notes_once(rendered, cap_note("o.feat"))


def test_feature_records_past_the_cap_each_give_one_true_note():
    # three records of 20000 packed values once printed 30000 lines under three identical notes saying that only
    # the first 10000 were printed; now the first record's first 10000 values are printed, which the note on the
    # field (20000 values in it) and the note on the option (60000 values in all) both truly say, once each
    rendered = feature_records(len_field(9995, PACKED_PAST_THE_CAP) * 3)
    assert rendered.text.count("option features.(o.feat).v = 5;") == MAX_OPTION_VALUES
    assert_notes_once(rendered, cap_note("o.feat", "v"), cap_note("o.feat"))
    # a record cut part way by the cap: only the option's note (its own packed field was not cut)
    rendered = feature_records(len_field(9995, len_field(1, b"\x05" * 3)) * (MAX_OPTION_VALUES // 3 + 1))
    assert rendered.text.count("option features.(o.feat).v = 5;") == MAX_OPTION_VALUES
    assert_notes_once(rendered, cap_note("o.feat"))
    # records that are message values (not flat) count one value each
    rendered = feature_records(len_field(9995, len_field(2, varint_field(1, 5))) * (MAX_OPTION_VALUES + 7))
    assert rendered.text.count("option features.(o.feat) = { inner { v: 5 } };") == MAX_OPTION_VALUES
    assert_notes_once(rendered, cap_note("o.feat"))
    # exactly the cap over many records: everything is printed and nothing is noted
    rendered = feature_records(len_field(9995, len_field(1, b"\x05" * 4)) * (MAX_OPTION_VALUES // 4))
    assert rendered.text.count("option features.(o.feat).v = 5;") == MAX_OPTION_VALUES
    assert rendered.warnings == ()


def test_custom_options_spread_over_many_records_print_at_most_the_cap_with_true_notes():
    definitions = [field("opt", 50000, 5, 3, extendee=".google.protobuf.FileOptions")]

    def rendered_options(options: bytes):
        tree = decoded(file("p.proto", package="p", extensions=definitions, options=options))
        return render_file(tree, Registry([tree]))

    rendered = rendered_options(varint_field(50000, 5) * (2 * MAX_OPTION_VALUES))
    assert rendered.text.count("option (opt) = 5;") == MAX_OPTION_VALUES
    assert_notes_once(rendered, cap_note("p.opt"))
    # a record after the cap that holds no value leaves no value out: its mismatch is the only note
    rendered = rendered_options(varint_field(50000, 5) * MAX_OPTION_VALUES + len_field(50000, b"\xff"))
    assert rendered.text.count("option (opt) = 5;") == MAX_OPTION_VALUES
    assert len(rendered.warnings) == 1 and "does not match the option's type" in rendered.warnings[0]
    # message-valued records of a custom option
    rendered = rendered_with_definitions(file("u.proto", package="u", deps=["o.proto"],
                                              options=len_field(50000, len_field(3, "n")) * (MAX_OPTION_VALUES + 1)))
    assert rendered.text.count('option (o.agg) = { name: "n" };') == MAX_OPTION_VALUES
    assert_notes_once(rendered, cap_note("o.agg"))


def test_protoc_provided_options_spread_over_many_records_print_at_most_the_cap():
    # the per-record loops of the options protoc ships (pb.cpp, pb.file.cpp) count per option too
    features = file("a.proto", syntax="editions", edition=1000, deps=["google/protobuf/cpp_features.proto"],
                    options=len_field(50, len_field(1000, varint_field(1, 1)) * (MAX_OPTION_VALUES + 3)))
    tree = decoded(features)
    rendered = render_file(tree, Registry([tree]))
    assert rendered.text.count("option features.(pb.cpp).legacy_closed_enum = true;") == MAX_OPTION_VALUES
    assert_notes_once(rendered, cap_note("pb.cpp"))
    # two values a record: the record the cap falls in is printed in part
    two = len_field(1000, varint_field(1, 1) + varint_field(2, 1)) * (MAX_OPTION_VALUES // 2 + 1)
    tree = decoded(file("a.proto", syntax="editions", edition=1000, deps=["google/protobuf/cpp_features.proto"],
                        options=len_field(50, two)))
    rendered = render_file(tree, Registry([tree]))
    assert rendered.text.count("option features.(pb.cpp).") == MAX_OPTION_VALUES
    assert_notes_once(rendered, cap_note("pb.cpp"))
    # a record after the cap with no printable value leaves no value out: only its own problem is noted
    undefined = len_field(1000, varint_field(1, 1)) * MAX_OPTION_VALUES + len_field(1000, varint_field(2, 99))
    tree = decoded(file("a.proto", syntax="editions", edition=1000, deps=["google/protobuf/cpp_features.proto"],
                        options=len_field(50, undefined)))
    rendered = render_file(tree, Registry([tree]))
    assert rendered.text.count("option features.(pb.cpp).legacy_closed_enum = true;") == MAX_OPTION_VALUES
    assert_notes_once(rendered, "option string_type has the value 99, which pb.CppFeatures.StringType does not define")

    def namespaces(options: bytes):
        tree = decoded(file("a.proto", syntax="editions", edition=1002, deps=["google/protobuf/cpp_options.proto"],
                            options=options))
        return render_file(tree, Registry([tree]))

    rendered = namespaces(len_field(990, len_field(1, "ns")) * (MAX_OPTION_VALUES + 1))
    assert rendered.text.count('option (pb.file.cpp) = { namespace: "ns" };') == MAX_OPTION_VALUES
    assert_notes_once(rendered, cap_note("pb.file.cpp"))
    rendered = namespaces(len_field(990, len_field(1, "ns")) * MAX_OPTION_VALUES + varint_field(990, 1))
    assert rendered.text.count('option (pb.file.cpp) = { namespace: "ns" };') == MAX_OPTION_VALUES
    assert_notes_once(rendered, "option field 990 has an unexpected encoding")


def test_option_values_up_to_the_cap_are_printed_whole_and_each_cut_is_noted_once():
    exact = len_field(1, b"\x05" * MAX_OPTION_VALUES)
    rendered = rendered_with_definitions(file("u.proto", package="u", deps=["o.proto"],
                                              options=len_field(50000, exact)))
    assert option_line(rendered.text, "option (o.agg) = ").count("v: 5") == MAX_OPTION_VALUES
    assert rendered.warnings == ()
    # two packed records of one field, each past the cap: one note
    twice = PACKED_PAST_THE_CAP + len_field(2, PACKED_PAST_THE_CAP + PACKED_PAST_THE_CAP)
    rendered = rendered_with_definitions(file("u.proto", package="u", deps=["o.proto"],
                                              options=len_field(50000, twice)))
    assert option_line(rendered.text, "option (o.agg) = ").count("v: 5") == 3 * MAX_OPTION_VALUES
    assert rendered.warnings == (cap_note("o.agg", "v"), cap_note("o.agg", "inner.v"))
    # a value that does not decode after a cut field is not printed at all: only the mismatch is noted
    broken = PACKED_PAST_THE_CAP + varint_field(3, 1)  # name is a string
    rendered = rendered_with_definitions(file("u.proto", package="u", deps=["o.proto"],
                                              options=len_field(50000, broken)))
    assert "option (o.agg) = {" not in rendered.text
    assert len(rendered.warnings) == 1 and "does not match the option's type" in rendered.warnings[0]
    # a top-level packed option of two records past the cap: its first values, one note
    blob = file("p.proto", package="p", extensions=[field("opt", 50000, 5, 3, extendee=".google.protobuf.FileOptions")],
                options=len_field(50000, b"\x05" * (2 * MAX_OPTION_VALUES)) * 2)
    tree = decoded(blob)
    rendered = render_file(tree, Registry([tree]))
    assert rendered.text.count("option (opt) = 5;") == MAX_OPTION_VALUES and rendered.warnings == (cap_note("p.opt"),)


def test_names_longer_than_the_limit_are_written_short_and_never_matched_whole(monkeypatch):
    size = 4 << 20
    lengths: list = []
    for name in ("sanitize_identifier", "is_identifier"):
        real = getattr(emit_module, name)
        monkeypatch.setattr(emit_module, name, functools.partial(
            lambda real, text: lengths.append(len(text) if isinstance(text, str) else 0) or real(text), real))
    blob = file("x.proto", package="p", messages=[message("M", [field("-" * size, 1, 11, 1, ".Q" + "Q" * size)])])
    tree = decoded(blob)
    rendered = render_file(tree, Registry([tree]))
    assert len(rendered.text) < 20_000 and sum(len(w) for w in rendered.warnings) < 5_000
    assert f"({size} characters)" in rendered.text and "optional .QQQ" in rendered.text
    assert lengths and max(lengths) <= MAX_NAME  # no pattern ran over a name of megabytes
    again = render_file(tree, Registry([tree]))
    assert again.text == rendered.text  # the placeholders are stable (a checksum of the whole name)


# --------------------------------------------------------------------------- work that grows with a product (2)


def test_instance_naming_lists_the_code_once_and_reads_each_object_once(monkeypatch):
    monkeypatch.setattr(cpp, "TICK_EVERY", 100)
    count = 3 * cpp.TICK_EVERY + 5
    blob = file("t.proto", package="p", syntax="proto3", messages=[message(f"M{i}") for i in range(count)])
    base = cpp_table_image(blob, "t.proto", count)
    data = bytearray(base.regions[1].data)
    shared = TABLE_DATA + 72 + 8 * count  # the first object: every entry of the instance array points at it
    struct.pack_into(f"<{count}Q", data, 72, *([shared] * count))
    code = [Region(0x900000 + 0x1000 * index, b"\xc3" * 16, f"code{index}", executable=True) for index in range(64)]
    img = MemoryImage([base.regions[0], Region(TABLE_DATA, bytes(data), ".data", writable=True)] + code)
    built, read, ticks = [], [], []

    class Counting(cpp.CodeRanges):
        def __init__(self, image):
            built.append(1)
            super().__init__(image)

    real = cpp.vtable_of
    monkeypatch.setattr(cpp, "CodeRanges", Counting)
    monkeypatch.setattr(cpp, "vtable_of", lambda *args: read.append(args[1]) or real(*args))
    [table] = cpp.find_tables(img, TABLE_BLOB, len(blob), "t.proto")
    labels = cpp.instance_labels(img, decoded(blob), table, lambda: ticks.append(1))
    assert len(labels) == count and all(label.address == shared for label in labels)
    assert built == [1] and read == [shared] and len(ticks) == 3  # the regions once per call, the object once
    monkeypatch.setattr(recover_module, "cancel_poll", functools.partial(errors_module.cancel_poll, interval=0))
    with pytest.raises(AnalysisCancelled):  # relate hands its poll to the naming loop
        analyze_image(img, should_cancel=lambda: len(read) > 1)


def test_code_ranges_answer_like_a_scan_of_the_regions():
    regions = [Region(0x1000 * index, b"\x00" * 0x100, executable=index % 3 == 0) for index in range(1, 40)]
    img = MemoryImage(regions)
    code = cpp.CodeRanges(img)
    for address in list(range(0, 0x29000, 0x80)) + [0x3000, 0x30FF, 0x3100, -1]:
        assert (address in code) == any(r.start <= address < r.end for r in regions if r.executable), hex(address)
    assert "0x3000" not in code and not cpp.CodeRanges(MemoryImage([Region(0, b"\x00")]))


def test_copies_of_one_name_in_one_stream_get_distinct_paths_with_linear_checks(monkeypatch):
    count = 3000
    blobs = b"".join(file("a.proto", package=f"p{index}", syntax="proto3") + b"\x00" for index in range(count))
    recovery = analyze_image(image_of(bytes(16), zlib.compress(blobs, 9), bytes(16)))
    assert len(recovery.files) == count and {item.found.address for item in recovery.files} == {0x1010}
    made: list = []

    class Counting(recover_module._Paths):
        def __init__(self, reserved):
            super().__init__(reserved)
            made.append(self)

    monkeypatch.setattr(recover_module, "_Paths", Counting)
    paths = [item.path for item in export_plan(recovery, reserved=["_conflicts/1010/a.proto"])]
    assert len(paths) == len({path.lower() for path in paths}) == count
    assert paths[:3] == ["a.proto", "_conflicts/1010_1/a.proto", "_conflicts/1010_2/a.proto"]
    [used] = made
    assert used.checks <= 3 * count  # the k-th copy tried the k - 1 taken directories first: count ** 2 / 2


def reference_visible(reg: Registry, name: str, item) -> set:
    """The reference: the import closure as visible_files computed it before it was remembered and lazy."""
    seen = {name}
    pending = [str(d) for d in item.list("dependency") + item.list("option_dependency")]
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        alias = reg.import_alias(current)
        if alias is not None and alias != current:
            pending.append(alias)
        imported = reg.files.get(current)
        if imported is not None:
            deps = imported.list("dependency")
            pending += [str(deps[i]) for i in imported.list("public_dependency") if 0 <= i < len(deps)]
    return seen


def test_lazy_visibility_matches_the_import_closure():
    rng = random.Random(62)
    for _ in range(200):
        names = [f"d{k}.proto" for k in range(rng.randint(1, 8))] + ["x/d0.proto"]
        paths = names + ["z/d1.proto", "missing.proto"]
        files = []
        for name in names:
            deps = rng.sample(paths, rng.randint(0, 3))
            files.append(decoded(file(name, package="p", deps=deps,
                                      public=[i for i in range(len(deps)) if rng.random() < 0.5])))
        reg = Registry(files, builtins=False)
        for item in files:
            name = item.get("name")
            expected = reference_visible(reg, name, item)
            lazy = reg.visibility(name, item)
            assert {p for p in paths if p in lazy} == {p for p in paths if p in expected}, name
            assert reg.visible_files(name, item) == frozenset(expected)


def test_a_chain_of_public_imports_is_walked_only_when_asked_and_within_a_step_budget(monkeypatch):
    count = 3000
    chain = [decoded(file(f"f{i}.proto", package="p", deps=[f"f{i + 1}.proto"], public=[0]))
             for i in range(count - 1)] + [decoded(file(f"f{count - 1}.proto", package="p"))]
    reg = Registry(chain, builtins=False)
    for item in chain:
        render_file(item, reg)
    assert reg.export_lists == 0  # no option asked, so no file walked its imports (each walked the chain before)
    monkeypatch.setattr(registry_module, "MAX_VISIBILITY_STEPS", 50_000)
    reg = Registry(chain, builtins=False)
    last = f"f{count - 1}.proto"
    reached = sum(last in reg.visibility(item.get("name"), item) for item in chain)
    assert reg.export_lists <= count  # what each file brings into view is listed once
    assert reg.visibility_steps_left == 0 and any("stopped following public imports" in c for c in reg.conflicts)
    assert 2 < reached < count  # the walks that fit in the budget, the last file and its importer
    conflicts = list(reg.conflicts)
    # asking again repeats each file's first walk without charging it: the same files see the last one
    assert sum(last in reg.visibility(item.get("name"), item) for item in chain) == reached
    assert [last in reg.visible_files(item.get("name"), item) for item in chain] == \
        [last in reg.visibility(item.get("name"), item) for item in chain]
    assert reg.visibility_steps_left == 0 and reg.conflicts == conflicts


def public_option_users(count: int = 50) -> list:
    """o.proto defines a file option; ``count`` files set it and see o.proto only through pub.proto's public import."""
    opts = file("o.proto", package="o", syntax="proto2", deps=["google/protobuf/descriptor.proto"],
                extensions=[field("opt", 50000, 5, 1, extendee=".google.protobuf.FileOptions")])
    pub = file("pub.proto", package="o", syntax="proto2", deps=["o.proto"], public=[0])
    users = [file(f"u{index}.proto", package="u", syntax="proto2", deps=["pub.proto"],
                  options=varint_field(50000, 7)) for index in range(count)]
    return [opts, pub] + users


STOPPED = "stopped following public imports"


# each user walks two imports (pub.proto, then o.proto through the public import): the default budget, one that
# fits one pass (150 of the 50 * 2 steps used to run out on the second and third pass) and one that runs out on
# the 31st user (its walk is cut after pub.proto, which still lists o.proto; the next ones see only pub.proto)
@pytest.mark.parametrize("budget, printed", [(None, 50), (150, 50), (61, 31)])
def test_rendering_one_registry_again_prints_the_same_text(monkeypatch, budget, printed):
    # plugin.cached_recovery keeps one Recovery, and its Registry, for every command of a session; each render
    # walked the imports again and charged the budget again, so with 150 steps the option was printed in 50,
    # then 25, then 0 of the files and every later run added a "stopped following" conflict
    if budget is not None:
        monkeypatch.setattr(registry_module, "MAX_VISIBILITY_STEPS", budget)
    files = [decoded(data) for data in public_option_users()]
    reg = Registry(files)
    first = [render_file(item, reg).text for item in files]
    assert sum("option (o.opt) = 7;" in text for text in first[2:]) == printed
    left, conflicts = reg.visibility_steps_left, list(reg.conflicts)
    assert left == (registry_module.MAX_VISIBILITY_STEPS - 100 if budget != 61 else 0)
    assert sum(STOPPED in c for c in conflicts) == (budget == 61)
    for _ in range(3):
        assert [render_file(item, reg).text for item in files] == first
        assert reg.visibility_steps_left == left and reg.conflicts == conflicts
    # a new file can change what an import brings into view: the walks and the budget start over, which charges
    # the same steps again (the "stopped following" conflict is listed once)
    reg.add_file(decoded(file("late.proto", package="late")))
    assert reg.visibility_steps_left == registry_module.MAX_VISIBILITY_STEPS
    assert [render_file(item, reg).text for item in files] == first
    assert reg.visibility_steps_left == left and reg.conflicts == conflicts


def test_each_export_of_the_cached_recovery_writes_the_same_files(monkeypatch):
    # the plugin's "Recover .proto Files" renders the session's cached Recovery again on every run
    monkeypatch.setattr(registry_module, "MAX_VISIBILITY_STEPS", 61)
    blobs = public_option_users()
    recovery = analyze_image(MemoryImage([Region(0x1000, bytes(8) + b"".join(blob + bytes(8) for blob in blobs))]))
    assert len(recovery.files) == len(blobs)
    first = [(item.path, item.text) for item in export_plan(recovery)]
    assert sum("option (o.opt) = 7;" in text for _path, text in first) == 31
    left, conflicts = recovery.registry.visibility_steps_left, list(recovery.registry.conflicts)
    for _ in range(3):
        assert [(item.path, item.text) for item in export_plan(recovery)] == first
        assert recovery.registry.visibility_steps_left == left and recovery.registry.conflicts == conflicts


# --------------------------------------------------------------------------- what the loader leaves out is reported


def test_a_format_that_fails_to_parse_says_it_was_mapped_raw():
    size = 0x10000
    data = pe([(b".dup", size - 0x1000, size - 0x1000, 0x1000)] * 40, size=size)
    binary = load_binary(data)
    assert binary.format == "raw" and binary.symbols == () and binary.sections == ()
    [warning] = binary.warnings
    assert warning.startswith("PE parse failed (the file maps more data than it holds") and "mapped as raw" in warning
    tiny = elf64([(1, 4, 0, 0x400000, 0x400000, 0, 16 << 20, 0x1000)] * 2, phentsize=0)
    assert load_binary(tiny).warnings[0].startswith("ELF parse failed (program header entries of 0 bytes")
    assert load_binary(b"\xcf\xfa\xed\xfe").warnings[0].startswith("Mach-O parse failed")
    assert load_binary(b"no format at all").warnings == ()


def test_header_tables_cut_at_the_header_cap_are_reported(monkeypatch):
    monkeypatch.setattr(binfmt, "MAX_HEADERS", 2)
    binary = load_binary(pe([(b".a", 0x100, 0, 0)] * 4))
    assert binary.format == "pe" and len(binary.sections) == 2
    assert "PE section headers truncated at 2 of 4" in binary.warnings
    elf = load_binary(elf64([(1, 4, 0, 0x400000 + 0x1000 * i, 0, 0x40, 0x40, 0x1000) for i in range(3)]))
    assert elf.format == "elf" and "ELF program headers truncated at 2 of 3" in elf.warnings
    sections = elf64(shoff=64, shnum=3, body=bytes(64 * 3))
    assert "ELF section headers truncated at 2 of 3" in load_binary(sections).warnings
    empty = struct.pack("<II16sQQQQiiII", 0x19, 72, b"__X", 0, 0, 0, 0, 0, 0, 0, 0)
    macho = load_binary(macho64([empty] * 3))
    assert macho.format == "macho" and "Mach-O load commands truncated at 2 of 3" in macho.warnings
    section = struct.pack("<16s16sQQIIIIIIII", b"__const", b"__TEXT", 0x1000, 8, 0, 0, 0, 0, 0, 0, 0, 0)
    claims = struct.pack("<II16sQQQQiiII", 0x19, 72 + 3 * 80, b"__TEXT", 0x1000, 0x1000, 0, 0, 5, 5, 3, 0)
    macho = load_binary(macho64([claims + section * 3]))
    assert len(macho.sections) == 2 and "Mach-O section headers of a segment truncated at 2 of 3" in macho.warnings


def test_symbols_and_names_past_their_budgets_are_reported(monkeypatch):
    assert load_elf(elf_with_symbols(3, 5)).warnings == ()
    monkeypatch.setattr(binfmt, "MAX_SYMBOLS", 7)
    binary = load_elf(elf_with_symbols(3, 5))
    assert len(binary.symbols) == 7
    assert any(w.startswith("at least 8 symbol or relocation entries not read") for w in binary.warnings)
    monkeypatch.setattr(binfmt, "MAX_SYMBOLS", 2_000_000)
    monkeypatch.setattr(binfmt, "MIN_NAME_CHARS", 1000)
    long = b"B" * (binfmt.MAX_STRING - 1)
    count = 50
    symoff = 0x400
    macho = bytearray(macho64([struct.pack("<IIIIII", 0x2, 24, symoff, count, symoff + 16 * count, len(long) + 2)]))
    macho += struct.pack("<IBBHQ", 1, 0x0F, 1, 0, 0x1000) * count + b"\x00" + long + b"\x00"
    binary = load_macho(bytes(macho))
    assert len(binary.symbols) < count
    assert any("the names budget is spent" in w and "later symbols are missing" in w for w in binary.warnings)
    monkeypatch.setattr(binfmt, "MAX_SYMBOLS", 3)
    coff = bytearray(pe([(b".data", 0x100, 0, 0)]))
    struct.pack_into("<II", coff, 0x4C, len(coff), 5)
    coff += struct.pack("<8sIhHBB", b"sym", 0, 1, 0, 2, 0) * 5 + struct.pack("<I", 4)
    binary = load_binary(bytes(coff))
    assert binary.format == "pe" and len(binary.symbols) == 3
    assert any(w.startswith("at least 2 symbol or relocation entries not read") for w in binary.warnings)
    macho = bytearray(macho64([struct.pack("<IIIIII", 0x2, 24, symoff, 5, symoff + 16 * 5, 6)]))
    macho += struct.pack("<IBBHQ", 1, 0x0F, 1, 0, 0x1000) * 5 + b"\x00sym\x00\x00"
    binary = load_macho(bytes(macho))
    assert len(binary.symbols) == 3
    assert any(w.startswith("at least 2 symbol or relocation entries not read") for w in binary.warnings)


def test_cut_zero_fill_and_dropped_overlapping_segments_are_reported(monkeypatch):
    monkeypatch.setattr(binfmt, "MAX_FILL", 0x1000)
    monkeypatch.setattr(binfmt, "MAX_TOTAL_FILL", 0x2800)
    binary = load_binary(pe([(b".bss", 0x1800, 0, 0)] * 3))
    # 0x1800 wanted three times: 0x1000, 0x1000 and 0x800 mapped, 0x2000 left out
    assert any(w.startswith(f"at least {0x2000} bytes of zero fill (.bss) not mapped") for w in binary.warnings)
    assert load_binary(pe([(b".bss", 0x800, 0, 0)])).warnings == ()
    overlapping = elf64([(1, 4, 0, 0x400000, 0, 0x80, 0x80, 0x1000), (1, 4, 0, 0x400040, 0, 0x80, 0x80, 0x1000)])
    binary = load_binary(overlapping)
    assert len(binary.image.regions) == 1 and "1 segments that overlap another were not mapped" in binary.warnings


def test_analyze_file_reports_what_the_loader_left_out(monkeypatch):
    raw = blob_bytes(FIXTURE_FILES[0])
    size = 0x10000
    data = bytearray(pe([(b".dup", size - 0x1000, size - 0x1000, 0x1000)] * 40, size=size))
    data[0x3000:0x3000 + len(raw)] = raw
    recovery = recover_module.analyze_file(bytes(data))
    assert recovery.files and recovery.warnings[0].startswith("PE parse failed")
