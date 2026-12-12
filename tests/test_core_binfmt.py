from __future__ import annotations

import struct

import pytest

from proto_recover.core.binfmt import load_binary, load_elf, load_macho, load_pe, load_raw
from proto_recover.core.errors import ParseError

from protofixtures import binary_bytes, expected, loaded


def test_cpp_elf_fixture():
    binary = loaded("cpp36")
    assert (binary.format, binary.arch, binary.image.ptrsize, binary.image.big_endian) == ("elf", "x86_64", 8, False)
    names = {s.name for s in binary.sections}
    assert {".text", ".rodata", "protodesc_cold", ".data.rel.ro"} <= names
    symbols = {s.name: s.address for s in binary.symbols}
    table = symbols["descriptor_table_fixtures_2fp3_2eproto"]
    protodef = symbols["_ZL47descriptor_table_protodef_fixtures_2fp3_2eproto"]
    # position-independent: the table's descriptor pointer only exists after the RELATIVE relocation
    assert binary.image.read_pointer(table + 8) == protodef
    assert any(r.executable for r in binary.image.regions) and any(r.writable for r in binary.image.regions)


def test_pe_fixture():
    binary = loaded("mingw")
    assert (binary.format, binary.arch, binary.image.ptrsize) == ("pe", "x86_64", 8)
    assert {".text", ".rdata", ".data"} <= {s.name for s in binary.sections}
    assert binary.image.regions[0].name == "headers" and binary.image.regions[0].start == 0x140000000
    assert "descriptor_table_ten1_2eproto" in {s.name for s in binary.symbols}


def test_macho_object_fixture():
    binary = loaded("macho")
    assert (binary.format, binary.arch) == ("macho", "aarch64")
    assert "__TEXT,__const" in {s.name for s in binary.sections}
    assert any(s.name == "_descriptor_table_protodef_fixtures_2fp2_2eproto" for s in binary.symbols)


def test_go_fixture_maps_bss_too():
    binary = loaded("go")
    assert binary.format == "elf" and ".noptrbss" in {s.name for s in binary.sections}
    bss = next(s for s in binary.sections if s.name == ".noptrbss")
    assert binary.image.read(bss.start, bss.end - bss.start) == bytes(bss.end - bss.start)  # zero-filled memory
    info = expected("go")
    assert len(info["files"]) == 7


def test_raw_fallback():
    assert load_binary(b"hello").format == "raw"
    raw = load_raw(b"\x00\x01")
    assert raw.image.regions[0].start == 0 and raw.sections == () and raw.symbols == ()
    assert load_binary(b"\x7fELF\x02\x01" + b"\x00" * 10).format == "raw"
    assert load_binary(b"MZ" + b"\x00" * 100).format == "raw"
    assert load_binary(b"\xcf\xfa\xed\xfe" + b"\x00" * 8).format == "raw"


def test_direct_loaders_reject_other_formats():
    with pytest.raises(ParseError):
        load_elf(b"MZ")
    with pytest.raises(ParseError):
        load_pe(b"\x7fELF")
    with pytest.raises(ParseError):
        load_macho(b"\x00\x00\x00\x00")


def elf32_big_endian() -> bytes:
    """A minimal 32-bit big-endian ELF executable with one PT_LOAD segment, sections and a symbol."""
    data = bytearray(0x400)
    payload = b"\x0a\x07x.proto\x12\x01p"
    struct.pack_into(">4sBBBB8xHHIIIIIHHHHHH", data, 0, b"\x7fELF", 1, 2, 1, 0, 2, 8, 1, 0x10000, 0x34, 0x200, 0,
                     52, 32, 1, 40, 5, 1)
    struct.pack_into(">IIIIIIII", data, 0x34, 1, 0x100, 0x10100, 0x10100, len(payload), 0x2000, 5, 0x1000)
    data[0x100:0x100 + len(payload)] = payload
    shstr = b"\x00.shstrtab\x00.rodata\x00.symtab\x00.strtab\x00"
    data[0x140:0x140 + len(shstr)] = shstr
    strtab = b"\x00blob\x00"
    data[0x180:0x180 + len(strtab)] = strtab
    struct.pack_into(">IIIBBH", data, 0x1A0 + 16, 1, 0x10100, len(payload), 0x11, 0, 2)
    sections = [(0, 0, 0, 0, 0, 0, 0, 0), (1, 3, 0, 0, 0x140, len(shstr), 0, 0), (11, 1, 2, 0x10100, 0x100,
                                                                                    len(payload), 0, 0),
                (19, 2, 0, 0, 0x1A0, 32, 4, 0), (27, 3, 0, 0, 0x180, len(strtab), 0, 0)]
    for index, (name, typ, flags, addr, off, size, link, info) in enumerate(sections):
        struct.pack_into(">IIIIIIIIII", data, 0x200 + 40 * index, name, typ, flags, addr, off, size, link, info, 1, 0)
    return bytes(data)


def test_elf32_big_endian():
    binary = load_binary(elf32_big_endian())
    assert (binary.format, binary.arch, binary.image.ptrsize, binary.image.big_endian) == ("elf", "mips", 4, True)
    assert binary.image.read(0x10100, 2) == b"\x0a\x07"
    assert binary.image.region_at(0x10100).readable and binary.image.region_at(0x10100).executable
    assert len(binary.image.regions[0].data) == 0x2000
    assert [s.name for s in binary.sections] == [".rodata"]
    assert [(s.name, s.address) for s in binary.symbols] == [("blob", 0x10100)]


def elf64_relocatable() -> bytes:
    """A 64-bit little-endian relocatable object: sections are laid out one after another."""
    data = bytearray(0x400)
    struct.pack_into("<4sBBBB8xHHIQQQIHHHHHH", data, 0, b"\x7fELF", 2, 1, 1, 0, 1, 62, 1, 0, 0, 0x100, 0, 64, 0, 0,
                     64, 6, 1)
    shstr = b"\x00.shstrtab\x00.rodata\x00.bss\x00.symtab\x00.strtab\x00"
    data[0x80:0x80 + len(shstr)] = shstr
    data[0xC0:0xC4] = b"ABCD"
    strtab = b"\x00sym\x00"
    data[0xD0:0xD5] = strtab
    struct.pack_into("<IBBHQQ", data, 0x40 + 24, 1, 0x11, 0, 2, 2, 2)
    sections = [(0, 0, 0, 0, 0, 0, 0), (1, 3, 0, 0x80, len(shstr), 0, 0), (11, 1, 2, 0xC0, 4, 0, 0),
                (19, 8, 3, 0, 16, 0, 0), (24, 2, 0, 0x40, 48, 5, 0), (32, 3, 0, 0xD0, len(strtab), 0, 0)]
    for index, (name, typ, flags, off, size, link, info) in enumerate(sections):
        struct.pack_into("<IIQQQQIIQQ", data, 0x100 + 64 * index, name, typ, flags, 0, off, size, link, info, 1, 24)
    return bytes(data)


def test_elf_relocatable_object_layout():
    binary = load_binary(elf64_relocatable())
    rodata = next(s for s in binary.sections if s.name == ".rodata")
    bss = next(s for s in binary.sections if s.name == ".bss")
    assert rodata.start == 0x10000 and binary.image.read(rodata.start, 4) == b"ABCD"
    assert bss.start == 0x10010 and binary.image.read(bss.start, 16) == bytes(16)
    assert binary.image.region_at(bss.start).writable
    assert [(s.name, s.address) for s in binary.symbols] == [("sym", 0x10002)]


def pe32() -> bytes:
    data = bytearray(0x400)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x14C, 1, 0, 0x300, 3, 0xE0, 0x102)
    struct.pack_into("<H", data, 0x98, 0x10B)
    struct.pack_into("<I", data, 0x98 + 28, 0x400000)
    struct.pack_into("<I", data, 0x98 + 60, 0x200)
    struct.pack_into("<8sIIIIIIHHI", data, 0x98 + 0xE0, b"/4\x00\x00\x00\x00\x00\x00", 0x20, 0x1000, 0x10, 0x200,
                     0, 0, 0, 0, 0xC0000040)
    data[0x200:0x210] = b"0123456789abcdef"
    struct.pack_into("<8sIhHBB", data, 0x300, b"\x00\x00\x00\x00\x0e\x00\x00\x00", 4, 1, 0, 2, 1)
    struct.pack_into("<8sIhHBB", data, 0x300 + 36, b"short\x00\x00\x00", 0, 1, 0, 2, 0)
    strings = bytearray(b"\x00\x00\x00\x00.longname\x00blobsym\x00")
    struct.pack_into("<I", strings, 0, len(strings))
    data[0x300 + 54:0x300 + 54 + len(strings)] = strings
    return bytes(data)


def test_pe32_long_section_names_and_coff_symbols():
    binary = load_binary(pe32())
    assert (binary.format, binary.arch, binary.image.ptrsize) == ("pe", "x86", 4)
    section = next(s for s in binary.sections if s.start == 0x401000)
    assert section.name == ".longname" and section.end == 0x401020
    region = binary.image.region_at(0x401000)
    assert region.writable and not region.executable and binary.image.read(0x401010, 16) == bytes(16)
    assert [(s.name, s.address) for s in binary.symbols] == [("blobsym", 0x401004), ("short", 0x401000)]


def test_pe_errors():
    bad = bytearray(pe32())
    bad[0x80:0x84] = b"XX\x00\x00"
    with pytest.raises(ParseError, match="no PE signature"):
        load_pe(bytes(bad))
    bad = bytearray(pe32())
    struct.pack_into("<H", bad, 0x98, 0x999)
    with pytest.raises(ParseError, match="optional header"):
        load_pe(bytes(bad))


def macho(cpu: int = 0x01000007, big: bool = False, bits64: bool = True) -> bytes:
    e = ">" if big else "<"
    magic = 0xFEEDFACF if bits64 else 0xFEEDFACE
    header = struct.pack(e + "IiiIIII", magic, cpu, 3, 2, 2, 0, 0) + (b"\x00" * 4 if bits64 else b"")
    if bits64:
        section = struct.pack(e + "16s16sQQIIIIIIII", b"__const", b"__TEXT", 0x1000, 8, 0x200, 0, 0, 0, 0, 0, 0, 0)
        segment = struct.pack(e + "II16sQQQQiiII", 0x19, 72 + 80, b"__TEXT", 0x1000, 0x2000, 0x200, 16, 5, 5, 1, 0)
    else:
        section = struct.pack(e + "16s16sIIIIIIIII", b"__const", b"__TEXT", 0x1000, 8, 0x200, 0, 0, 0, 0, 0, 0)
        segment = struct.pack(e + "II16sIIIIiiII", 0x1, 56 + 68, b"__TEXT", 0x1000, 0x2000, 0x200, 16, 5, 5, 1, 0)
    nlist = struct.pack(e + ("IBBHQ" if bits64 else "IBBHI"), 1, 0x0F, 1, 0, 0x1004)
    debug = struct.pack(e + ("IBBHQ" if bits64 else "IBBHI"), 1, 0x24, 1, 0, 0x1000)
    symtab = struct.pack(e + "IIIIII", 0x2, 24, 0x300, 2, 0x340, 8)
    data = bytearray(0x400)
    commands = header + segment + section + symtab
    data[:len(commands)] = commands
    data[0x200:0x210] = b"ABCDEFGHIJKLMNOP"
    data[0x300:0x300 + len(nlist + debug)] = nlist + debug
    data[0x340:0x348] = b"\x00_sym\x00\x00\x00"
    return bytes(data)


@pytest.mark.parametrize("big, bits64", [(False, True), (True, True), (False, False)])
def test_macho_variants(big, bits64):
    binary = load_binary(macho(big=big, bits64=bits64))
    assert binary.format == "macho" and binary.arch == "x86_64" and binary.image.big_endian == big
    assert binary.image.ptrsize == (8 if bits64 else 4)
    assert binary.image.read(0x1000, 4) == b"ABCD" and len(binary.image.regions[0].data) == 0x2000
    assert [(s.name, s.start) for s in binary.sections] == [("__TEXT,__const", 0x1000)]
    assert [(s.name, s.address) for s in binary.symbols] == [("_sym", 0x1004)]


def test_universal_binary_picks_a_slice():
    first = macho(cpu=0x01000007)
    second = macho(cpu=0x0100000C)
    fat = bytearray(struct.pack(">II", 0xCAFEBABE, 2) + struct.pack(">IIIII", 0x01000007, 3, 0x1000, len(first), 12)
                    + struct.pack(">IIIII", 0x0100000C, 0, 0x2000, len(second), 12))
    fat += bytes(0x1000 - len(fat)) + first + bytes(0x2000 - 0x1000 - len(first)) + second
    assert load_macho(bytes(fat)).arch == "x86_64"
    assert load_macho(bytes(fat), arch="aarch64").arch == "aarch64"
    assert load_binary(bytes(fat)).arch == "x86_64"
    wide = struct.pack(">II", 0xCAFEBABF, 1) + struct.pack(">IIQQII", 0x0100000C, 0, 0x100, len(second), 12, 0)
    wide += bytes(0x100 - len(wide)) + second
    assert load_macho(wide).arch == "aarch64"
    with pytest.raises(ParseError, match="empty universal"):
        load_macho(struct.pack(">II", 0xCAFEBABE, 0))


def test_malformed_macho_commands():
    data = bytearray(macho())
    struct.pack_into("<II", data, 32, 0x19, 4)
    with pytest.raises(ParseError, match="malformed load command"):
        load_macho(bytes(data))


def test_truncated_headers_raise_parse_errors():
    data = binary_bytes("cpp36")
    with pytest.raises(ParseError):
        load_elf(data[:60])
    with pytest.raises(ParseError):
        load_pe(pe32()[:0x90])
