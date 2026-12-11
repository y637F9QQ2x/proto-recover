"""Hostile input: crafted files and descriptors must give clean errors with bounded memory and work.

Each case here once crashed the analysis (``ValueError``, ``RecursionError``),
made it allocate gigabytes from a few kilobytes, or made it quadratic.  The
assertions count work (bytes decoded, symbols kept) instead of timing it.
The new fast paths are checked against straightforward reference versions.
"""

from __future__ import annotations

import random
import struct
import zlib

import pytest

from proto_recover.core import binfmt, cpp, locate as locate_module, recover as recover_module, \
    registry as registry_module
from proto_recover.core.binfmt import load_binary, load_elf, load_macho
from proto_recover.core.descriptor import (NAME_LOAD_BASE, NAME_LOAD_PER_BYTE, name_load, parse_descriptor_set,
                                           read_file_descriptor, scan_file_descriptor)
from proto_recover.core.emit import MAX_NAME_CANDIDATES, render_file
from proto_recover.core.errors import LimitError, ParseError
from proto_recover.core.golang import go_types_layout, match_go_types
from proto_recover.core.image import MemoryImage, Region, SectionHint, SymbolHint
from proto_recover.core.locate import LocateOptions, _inflate, locate
from proto_recover.core.message import MAX_DEPTH, decode_message
from proto_recover.core.recover import analyze_image, descriptor_set, export_plan
from proto_recover.core.registry import AGGREGATES, TYPES, Registry
from proto_recover.core.wire import len_field

from protofixtures import (FIXTURE_FILES, blob_bytes, descriptor_set_bytes, enum, field, file, loaded, message, method,
                           service)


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
    result, fed = _inflate(b"\x78\x9c" + junk, 0, False, 1 << 20, 1 << 20)
    assert result is None and fed <= 1024
    stream = zlib.compress(b"x" * 300000, 9)
    result, fed = _inflate(stream + b"tail", 0, False, 1 << 20, 1 << 20)
    assert result == (b"x" * 300000, len(stream)) and fed == len(stream) + 4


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
