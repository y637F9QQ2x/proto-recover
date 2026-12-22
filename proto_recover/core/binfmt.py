"""Mapping ELF, PE and Mach-O files into a :class:`MemoryImage` (for scripting without Binary Ninja).

Inside Binary Ninja the view supplies the mapped segments; this loader exists
so that the analysis also works on a file.  It maps loadable segments at their
link-time addresses, applies ELF ``RELATIVE`` relocations with explicit
addends (position-independent executables keep pointers there), lists the
sections and reads the symbol tables (ELF, PE/COFF and Mach-O).  Anything
else is mapped as one raw region at address 0.

Tables and string tables are read in place (no copy of a table for each
header that names it), and the names read from one file are capped in all
(:data:`MIN_NAME_CHARS`, or :data:`MAX_MAPPING_FACTOR` characters per byte
of the file): thousands of headers can name one table whose symbols all
point at one long name.
"""

from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, List, Optional, Set, Tuple, Union

from .errors import ParseError
from .image import MemoryImage, Region, SectionHint, SymbolHint

__all__ = ["LoadedBinary", "load_binary", "load_elf", "load_macho", "load_pe", "load_raw"]

#: Largest zero fill added for memory a segment reserves beyond its file data (.bss).
MAX_FILL = 16 << 20
#: Most zero fill added for one file in all.
MAX_TOTAL_FILL = 64 << 20
#: File data is mapped at most this many times over (segments of real files barely overlap).
MAX_MAPPING_FACTOR = 4
MAX_HEADERS = 4096
#: Most symbols (and relocations) read from one file, over all of its tables.
MAX_SYMBOLS = 2_000_000
#: Longest symbol or section name read from a string table.
MAX_STRING = 8192
#: Characters of symbol and section names read from one file at least; a larger file may read
#: :data:`MAX_MAPPING_FACTOR` characters per byte of it.  Past that no more symbols are read.
MIN_NAME_CHARS = 1 << 24
_SEGMENT = Tuple[int, bytearray, str, int]
_ELF_MACHINES = MappingProxyType({3: "x86", 8: "mips", 20: "ppc", 21: "ppc64", 40: "armv7", 62: "x86_64",
                                  183: "aarch64", 243: "riscv"})
#: The RELATIVE relocation type per ELF machine.
_ELF_RELATIVE = MappingProxyType({3: 8, 20: 22, 21: 22, 40: 23, 62: 8, 183: 1027, 243: 3})
_PE_MACHINES = MappingProxyType({0x14C: "x86", 0x8664: "x86_64", 0x1C4: "armv7", 0xAA64: "aarch64"})
_MACHO_CPUS = MappingProxyType({7: "x86", 0x01000007: "x86_64", 12: "armv7", 0x0100000C: "aarch64",
                                18: "ppc", 0x01000012: "ppc64"})


@dataclass(frozen=True)
class LoadedBinary:
    image: MemoryImage
    sections: Tuple[SectionHint, ...]
    symbols: Tuple[SymbolHint, ...]
    format: str
    arch: str = ""
    #: What the loader left out or cut (a failed parse, headers, symbols, names or zero fill past a cap).
    warnings: Tuple[str, ...] = ()


def _unpack(fmt: str, data: bytes, offset: int) -> tuple:
    if offset < 0:
        raise ParseError(f"negative header offset ({fmt})", offset)
    try:
        return struct.unpack_from(fmt, data, offset)
    except (struct.error, OverflowError):
        raise ParseError(f"truncated header ({fmt})", offset) from None


def _span(data: bytes, offset: int, size: int) -> Tuple[int, int]:
    """``(start, end)`` of the part of the file range ``offset``, ``size`` inside the file (nothing is copied)."""
    if offset < 0 or size < 0 or offset > len(data):
        raise ParseError("file range is outside the file", offset)
    return offset, min(len(data), offset + size)


def _chunk(data: bytes, offset: int, size: int) -> bytes:
    start, end = _span(data, offset, size)
    return data[start:end]


class _Strings:
    """A string table: a range of the file, read in place (``data[start:end]`` is never copied)."""

    __slots__ = ("data", "start", "end")

    def __init__(self, data: bytes, offset: int = 0, size: Optional[int] = None) -> None:
        self.data = data
        self.start, self.end = _span(data, offset, len(data) - offset if size is None else size)


def _cstr(table: Union[bytes, _Strings], offset: int) -> str:
    """The NUL-terminated string at ``offset`` of a string table (at most :data:`MAX_STRING` bytes of it)."""
    if not isinstance(table, _Strings):
        table = _Strings(table)
    if not 0 <= offset < table.end - table.start:
        return ""
    pos = table.start + offset
    stop = min(table.end, pos + MAX_STRING)
    end = table.data.find(b"\x00", pos, stop)
    return table.data[pos:end if end >= 0 else stop].decode("utf-8", "replace")


class _Budget:
    """What one file may map: its data :data:`MAX_MAPPING_FACTOR` times over and :data:`MAX_TOTAL_FILL` of zeros.

    Header counts and sizes come from the file, so without these caps a small
    crafted file could make the loader allocate many gigabytes (thousands of
    segments that each map the whole file or reserve a large ``.bss``).
    """

    def __init__(self, size: int) -> None:
        self.data_left = max(MAX_MAPPING_FACTOR * size, 1 << 20)
        self.fill_left = MAX_TOTAL_FILL
        self.symbols_left = MAX_SYMBOLS
        #: Characters of names that may still be read (see :meth:`name`).
        self.names_left = max(MAX_MAPPING_FACTOR * size, MIN_NAME_CHARS)
        self.names_total = self.names_left
        #: Notes on data left out, in the order they were first given (each once).
        self.notes: List[str] = []
        self.symbols_dropped = 0
        self.fill_dropped = 0
        self.names_spent = False

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)

    def headers(self, what: str, count: int) -> int:
        """How many of ``count`` headers of kind ``what`` are read (:data:`MAX_HEADERS`; a cut is noted)."""
        if count > MAX_HEADERS:
            self.note(f"{what} truncated at {MAX_HEADERS} of {count}")
        return min(count, MAX_HEADERS)

    def warnings(self) -> Tuple[str, ...]:
        """The notes, and the totals of what the symbol, name and fill caps left out."""
        out = list(self.notes)
        if self.symbols_dropped:
            out.append(f"at least {self.symbols_dropped} symbol or relocation entries not read: the budget of "
                       f"{MAX_SYMBOLS} entries is spent")
        if self.names_spent:
            out.append(f"stopped reading symbol and section names after {self.names_total} characters (the names "
                       "budget is spent); later symbols are missing")
        if self.fill_dropped:
            out.append(f"at least {self.fill_dropped} bytes of zero fill (.bss) not mapped: the fill is capped at "
                       f"{MAX_FILL} bytes per segment and {MAX_TOTAL_FILL} per file")
        return tuple(out)

    def body(self, data: bytes, offset: int, size: int, memsize: int) -> bytearray:
        """``size`` file bytes at ``offset``, zero-filled up to ``memsize`` (the fill is capped, not refused)."""
        chunk = _chunk(data, offset, size) if size > 0 else b""
        if len(chunk) > self.data_left:
            raise ParseError("the file maps more data than it holds", offset)
        self.data_left -= len(chunk)
        wanted = max(0, memsize - len(chunk))
        fill = min(wanted, MAX_FILL, self.fill_left)
        self.fill_left -= fill
        self.fill_dropped += wanted - fill
        body = bytearray(chunk)
        body += bytes(fill)
        return body

    def symbols(self, wanted: int) -> int:
        """How many of ``wanted`` table entries may still be read."""
        allowed = max(0, min(wanted, self.symbols_left))
        self.symbols_left -= allowed
        self.symbols_dropped += max(0, wanted - allowed)
        return allowed

    def name(self, table: _Strings, offset: int) -> Optional[str]:
        """:func:`_cstr`, charged to the names budget: ``None`` once a name does not fit (stop reading then)."""
        if self.names_left <= 0:
            self.names_spent = True
            return None
        text = _cstr(table, offset)
        if len(text) > self.names_left:
            self.names_left = 0
            self.names_spent = True
            return None
        self.names_left -= len(text)
        return text

    def short_name(self, raw: bytes) -> Optional[str]:
        """A name stored in a header field (eight bytes at most), charged like :meth:`name`."""
        if self.names_left <= 0:
            self.names_spent = True
            return None
        text = raw.rstrip(b"\x00").decode("utf-8", "replace")
        self.names_left -= len(text)
        return text


def _kept(segments: List[_SEGMENT], budget: Optional[_Budget] = None) -> List[_SEGMENT]:
    """The segments :class:`MemoryImage` keeps: sorted by address, overlaps and empty ones dropped.

    A dropped overlapping segment is noted in ``budget``.
    """
    kept: List[_SEGMENT] = []
    dropped = 0
    for segment in sorted((s for s in segments if s[1]), key=lambda s: s[0]):
        if kept and segment[0] < kept[-1][0] + len(kept[-1][1]):
            dropped += 1
            continue
        kept.append(segment)
    if dropped and budget is not None:
        budget.note(f"{dropped} segments that overlap another were not mapped")
    return kept


def load_raw(data: bytes) -> LoadedBinary:
    return LoadedBinary(MemoryImage([Region(0, bytes(data), "raw")]), (), (), "raw")


def load_binary(data: bytes) -> LoadedBinary:
    """Map ``data`` by its format; files that are not ELF, PE or Mach-O (or are malformed) map raw.

    A malformed file that maps raw says so in :attr:`LoadedBinary.warnings`.
    """
    kind = ""
    try:
        if data[:4] == b"\x7fELF":
            kind = "ELF"
            return load_elf(data)
        if data[:2] == b"MZ":
            kind = "PE"
            return load_pe(data)
        if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce",
                        b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
            kind = "Mach-O"
            return load_macho(data)
    except ParseError as exc:
        raw = load_raw(data)
        return LoadedBinary(raw.image, raw.sections, raw.symbols, raw.format, raw.arch,
                            (f"{kind} parse failed ({exc}); mapped as raw bytes, without its sections and symbols",))
    return load_raw(data)


# --------------------------------------------------------------------------- ELF


def load_elf(data: bytes) -> LoadedBinary:
    if len(data) < 52 or data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] not in (1, 2):
        raise ParseError("not an ELF file", 0)
    is64, big = data[4] == 2, data[5] == 2
    e = ">" if big else "<"
    if is64:
        (e_type, machine, _version, _entry, phoff, shoff, _flags, _ehsize, phentsize, phnum, shentsize, shnum,
         shstrndx) = _unpack(e + "HHIQQQIHHHHHH", data, 16)
    else:
        (e_type, machine, _version, _entry, phoff, shoff, _flags, _ehsize, phentsize, phnum, shentsize, shnum,
         shstrndx) = _unpack(e + "HHIIIIIHHHHHH", data, 16)
    ptrsize = 8 if is64 else 4
    if phnum and phentsize < (56 if is64 else 32):
        raise ParseError(f"program header entries of {phentsize} bytes are too small", 16)
    budget = _Budget(len(data))
    segments: List[_SEGMENT] = []
    for index in range(budget.headers("ELF program headers", phnum)):
        offset = phoff + index * phentsize
        if is64:
            p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, _align = _unpack(e + "IIQQQQQQ", data,
                                                                                             offset)
        else:
            p_type, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_flags, _align = _unpack(e + "IIIIIIII", data,
                                                                                             offset)
        if p_type != 1 or p_memsz == 0:
            continue
        body = budget.body(data, p_offset, min(p_filesz, p_memsz), p_memsz)
        segments.append((p_vaddr, body, f"segment {index}", p_flags))
    sections = _elf_sections(data, e, is64, shoff, shentsize, shnum, shstrndx, budget)
    if not segments:  # a relocatable object: lay the allocated sections out one after another
        sections, segments = _layout_object(data, sections, budget)
    segments = _kept(segments, budget)
    _elf_relocate(data, e, is64, machine, sections, segments, ptrsize, budget)
    regions = [Region(start, bytes(body), name, bool(flags & 4), bool(flags & 2), bool(flags & 1))
               for start, body, name, flags in segments]
    hints = tuple(SectionHint(s["name"], s["addr"], s["addr"] + s["size"]) for s in sections
                  if s["flags"] & 2 and s["size"])
    symbols = _elf_symbols(data, e, is64, sections, e_type == 1, budget)
    return LoadedBinary(MemoryImage(regions, ptrsize=ptrsize, big_endian=big), hints, symbols, "elf",
                        _ELF_MACHINES.get(machine, f"elf-{machine}"), budget.warnings())


def _elf_sections(data: bytes, e: str, is64: bool, shoff: int, shentsize: int, shnum: int,
                  shstrndx: int, budget: _Budget) -> List[Dict[str, int]]:
    sections: List[Dict] = []
    if not shoff:
        return sections
    if shnum and shentsize < (64 if is64 else 40):
        raise ParseError(f"section header entries of {shentsize} bytes are too small", shoff)
    for index in range(budget.headers("ELF section headers", shnum)):
        offset = shoff + index * shentsize
        if is64:
            name, s_type, flags, addr, off, size, link, info, _align, entsize = _unpack(e + "IIQQQQIIQQ", data, offset)
        else:
            name, s_type, flags, addr, off, size, link, info, _align, entsize = _unpack(e + "IIIIIIIIII", data, offset)
        sections.append({"name_offset": name, "type": s_type, "flags": flags, "addr": addr, "offset": off,
                         "size": size, "link": link, "info": info, "entsize": entsize, "index": index})
    names = _Strings(b"")
    if 0 < shstrndx < len(sections):
        table = sections[shstrndx]
        names = _Strings(data, table["offset"], table["size"])
    for section in sections:
        section["name"] = budget.name(names, section["name_offset"]) or ""  # type: ignore[assignment]
    return sections


def _layout_object(data: bytes, sections: List[Dict], budget: _Budget) -> Tuple[List[Dict], List[_SEGMENT]]:
    segments = []
    cursor = 0x10000
    for section in sections:
        if not section["flags"] & 2 or not section["size"]:
            continue
        cursor = (cursor + 15) & ~15
        section["addr"] = cursor
        if section["type"] == 8:  # SHT_NOBITS
            body = budget.body(data, 0, 0, section["size"])
        else:
            body = budget.body(data, section["offset"], section["size"], 0)
        flags = 4 | (2 if section["flags"] & 1 else 0) | (1 if section["flags"] & 4 else 0)
        segments.append((cursor, body, section["name"], flags))
        cursor += len(body)
    return sections, segments


def _write(segments: List[_SEGMENT], starts: List[int], addr: int, value: bytes) -> None:
    index = bisect.bisect_right(starts, addr) - 1
    if index >= 0:
        start, body, _name, _flags = segments[index]
        if addr + len(value) <= start + len(body):
            body[addr - start:addr - start + len(value)] = value


def _elf_relocate(data: bytes, e: str, is64: bool, machine: int, sections: List[Dict],
                  segments: List[_SEGMENT], ptrsize: int, budget: _Budget) -> None:
    """Apply ``RELATIVE`` relocations to ``segments`` (sorted and non-overlapping, see :func:`_kept`)."""
    relative = _ELF_RELATIVE.get(machine)
    if relative is None:
        return
    entry = struct.Struct(e + ("QQq" if is64 else "IIi"))
    pack = (e + ("Q" if is64 else "I"))
    starts = [segment[0] for segment in segments]
    done: Set[Tuple[int, int]] = set()  # tables applied already (another header naming one changes nothing)
    for section in sections:
        if section["type"] != 4 or not section["size"]:  # SHT_RELA
            continue
        start, end = _span(data, section["offset"], section["size"])
        if (start, end) in done:
            continue
        done.add((start, end))
        for index in range(budget.symbols((end - start) // entry.size)):
            r_offset, r_info, addend = entry.unpack_from(data, start + index * entry.size)
            if (r_info & 0xFFFFFFFF if is64 else r_info & 0xFF) == relative:
                _write(segments, starts, r_offset, struct.pack(pack, addend & ((1 << (8 * ptrsize)) - 1)))


def _elf_symbols(data: bytes, e: str, is64: bool, sections: List[Dict], relocatable: bool,
                 budget: _Budget) -> Tuple[SymbolHint, ...]:
    symbols: List[SymbolHint] = []
    entry = struct.Struct(e + ("IBBHQQ" if is64 else "IIIBBH"))
    for section in sections:
        if section["type"] not in (2, 11) or not 0 <= section["link"] < len(sections):
            continue
        start, end = _span(data, section["offset"], section["size"])
        strtab_section = sections[section["link"]]
        strings = _Strings(data, strtab_section["offset"], strtab_section["size"])
        for index in range(1, 1 + budget.symbols((end - start) // entry.size - 1)):
            fields = entry.unpack_from(data, start + index * entry.size)
            if is64:
                name, _info, _other, shndx, value, size = fields
            else:
                name, value, size, _info, _other, shndx = fields
            if shndx == 0 or shndx >= 0xFF00 or not name:
                continue
            if relocatable and shndx < len(sections):
                value += sections[shndx]["addr"]
            text = budget.name(strings, name)
            if text is None:
                return tuple(symbols)  # the names budget is spent
            if text:
                symbols.append(SymbolHint(text, value, size))
    return tuple(symbols)


# --------------------------------------------------------------------------- PE


def load_pe(data: bytes) -> LoadedBinary:
    if data[:2] != b"MZ":
        raise ParseError("not a PE file", 0)
    (pe_offset,) = _unpack("<I", data, 0x3C)
    if _chunk(data, pe_offset, 4) != b"PE\x00\x00":
        raise ParseError("no PE signature", pe_offset)
    machine, nsections, _stamp, symtab, nsymbols, optsize, _characteristics = _unpack("<HHIIIHH", data, pe_offset + 4)
    optional = pe_offset + 24
    (magic,) = _unpack("<H", data, optional)
    if magic == 0x20B:
        (image_base,) = _unpack("<Q", data, optional + 24)
        ptrsize = 8
    elif magic == 0x10B:
        (image_base,) = _unpack("<I", data, optional + 28)
        ptrsize = 4
    else:
        raise ParseError("unknown PE optional header", optional)
    (header_size,) = _unpack("<I", data, optional + 60)
    strings = _Strings(b"")
    if symtab and nsymbols:
        string_offset = symtab + nsymbols * 18
        if string_offset + 4 <= len(data):
            (string_size,) = _unpack("<I", data, string_offset)
            strings = _Strings(data, string_offset, max(0, min(string_size, len(data) - string_offset)))
    budget = _Budget(len(data))
    regions = [Region(image_base, bytes(budget.body(data, 0, min(header_size, len(data)), 0)), "headers")]
    hints = []
    table = optional + optsize
    section_starts = {}
    for index in range(budget.headers("PE section headers", nsections)):
        raw_name, vsize, va, raw_size, raw_ptr, _r, _l, _nr, _nl, flags = _unpack("<8sIIIIIIHHI", data,
                                                                                 table + index * 40)
        name = raw_name.rstrip(b"\x00").decode("utf-8", "replace")
        digits = name[1:]
        if name.startswith("/") and digits.isascii() and digits.isdigit():  # "/123": a long name in the strings
            name = budget.name(strings, int(digits)) or name
        size = vsize or raw_size
        body = bytes(budget.body(data, raw_ptr, min(raw_size, size) if raw_ptr else 0, size))
        start = image_base + va
        section_starts[index + 1] = start
        regions.append(Region(start, body, name, bool(flags & 0x40000000), bool(flags & 0x80000000),
                              bool(flags & 0x20000000)))
        hints.append(SectionHint(name, start, start + size))
    symbols = _coff_symbols(data, symtab, nsymbols, strings, section_starts, budget)
    return LoadedBinary(MemoryImage(regions, ptrsize=ptrsize), tuple(hints), symbols, "pe",
                        _PE_MACHINES.get(machine, f"pe-{machine:#x}"), budget.warnings())


def _coff_symbols(data: bytes, symtab: int, count: int, strings: _Strings, section_starts: Dict[int, int],
                  budget: _Budget) -> Tuple[SymbolHint, ...]:
    symbols: List[SymbolHint] = []
    index = 0
    if symtab and count > MAX_SYMBOLS:
        budget.symbols_dropped += count - MAX_SYMBOLS
    while symtab and index < min(count, MAX_SYMBOLS):
        offset = symtab + index * 18
        if offset + 18 > len(data):
            break
        raw_name, value, section, _type, _storage, aux = struct.unpack_from("<8sIhHBB", data, offset)
        if raw_name[:4] == b"\x00\x00\x00\x00":
            name = budget.name(strings, struct.unpack_from("<I", raw_name, 4)[0])
        else:
            name = budget.short_name(raw_name)
        if name is None:
            break  # the names budget is spent
        if section > 0 and section in section_starts and name:
            symbols.append(SymbolHint(name, section_starts[section] + value))
        index += 1 + aux
    return tuple(symbols)


# --------------------------------------------------------------------------- Mach-O


_FAT_MAGICS = (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")


def load_macho(data: bytes, arch: Optional[str] = None) -> LoadedBinary:
    """Map a thin Mach-O file, or one slice of a universal file (``arch``, else the first slice)."""
    magic = data[:4]
    if magic in _FAT_MAGICS:
        wide = magic == b"\xca\xfe\xba\xbf"
        (count,) = _unpack(">I", data, 4)
        slices = []
        for index in range(min(count, 64)):
            if wide:
                cpu, _sub, offset, size, _align, _reserved = _unpack(">IIQQII", data, 8 + index * 32)
            else:
                cpu, _sub, offset, size, _align = _unpack(">IIIII", data, 8 + index * 20)
            slices.append((_MACHO_CPUS.get(cpu, ""), offset, size))
        chosen = next((s for s in slices if arch is not None and s[0] == arch), slices[0] if slices else None)
        if chosen is None:
            raise ParseError("empty universal binary", 0)
        inner = _chunk(data, chosen[1], chosen[2])
        if inner[:4] in _FAT_MAGICS:  # a slice is a thin file; another universal header would recurse forever
            raise ParseError("a universal binary inside a universal binary", chosen[1])
        return load_macho(inner)
    if magic in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        e = "<"
    elif magic in (b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"):
        e = ">"
    else:
        raise ParseError("not a Mach-O file", 0)
    is64 = magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
    _magic, cpu, _sub, _filetype, ncmds, _sizeofcmds, _flags = _unpack(e + "IiiIIII", data, 0)
    offset = 32 if is64 else 28
    budget = _Budget(len(data))
    regions: List[Region] = []
    hints: List[SectionHint] = []
    symbols: Optional[Tuple[SymbolHint, ...]] = None
    for _index in range(budget.headers("Mach-O load commands", ncmds)):
        cmd, size = _unpack(e + "II", data, offset)
        if size < 8:
            raise ParseError("malformed load command", offset)
        if cmd in (0x1, 0x19):
            self_regions, self_hints = _macho_segment(data, e, offset, size, cmd == 0x19, budget)
            regions += self_regions
            hints += self_hints
        elif cmd == 0x2 and symbols is None:  # a file has one symbol table
            symbols = _macho_symbols(data, e, offset, is64, budget)
        offset += size
    return LoadedBinary(MemoryImage(regions, ptrsize=8 if is64 else 4, big_endian=e == ">"), tuple(hints),
                        symbols or (), "macho", _MACHO_CPUS.get(cpu & 0xFFFFFFFF, f"macho-{cpu:#x}"),
                        budget.warnings())


def _macho_segment(data: bytes, e: str, offset: int, command_size: int, is64: bool,
                   budget: _Budget) -> Tuple[List[Region], List[SectionHint]]:
    if is64:
        (_c, _s, segname, vmaddr, vmsize, fileoff, filesize, _maxprot, initprot, nsects,
         _flags) = _unpack(e + "II16sQQQQiiII", data, offset)
        section_fmt, section_size, header = e + "16s16sQQIIIIIIII", 80, 72
    else:
        (_c, _s, segname, vmaddr, vmsize, fileoff, filesize, _maxprot, initprot, nsects,
         _flags) = _unpack(e + "II16sIIIIiiII", data, offset)
        section_fmt, section_size, header = e + "16s16sIIIIIIII", 68, 56
    segment = segname.rstrip(b"\x00").decode("utf-8", "replace")
    hints = []
    # the section headers follow the segment command inside it
    for index in range(budget.headers("Mach-O section headers of a segment",
                                      min(nsects, max(0, command_size - header) // section_size))):
        fields = _unpack(section_fmt, data, offset + header + index * section_size)
        sectname = fields[0].rstrip(b"\x00").decode("utf-8", "replace")
        owner = fields[1].rstrip(b"\x00").decode("utf-8", "replace") or segment
        hints.append(SectionHint(f"{owner},{sectname}", fields[2], fields[2] + fields[3]))
    regions = []
    if vmsize:
        # an inaccessible segment (__PAGEZERO) maps no zero fill
        memsize = vmsize if initprot & 1 else min(filesize, vmsize)
        body = bytes(budget.body(data, fileoff, min(filesize, vmsize), memsize))
        regions.append(Region(vmaddr, body, segment, bool(initprot & 1), bool(initprot & 2), bool(initprot & 4)))
    return regions, hints


def _macho_symbols(data: bytes, e: str, offset: int, is64: bool, budget: _Budget) -> Tuple[SymbolHint, ...]:
    _cmd, _size, symoff, nsyms, stroff, strsize = _unpack(e + "IIIIII", data, offset)
    strings = _Strings(data, stroff, strsize)
    entry = struct.Struct(e + ("IBBHQ" if is64 else "IBBHI"))
    if nsyms > MAX_SYMBOLS:
        budget.symbols_dropped += nsyms - MAX_SYMBOLS
    start, end = _span(data, symoff, min(nsyms, MAX_SYMBOLS) * entry.size)
    symbols = []
    for index in range((end - start) // entry.size):
        strx, n_type, _sect, _desc, value = entry.unpack_from(data, start + index * entry.size)
        if n_type & 0xE0 or (n_type & 0x0E) != 0x0E:
            continue  # debugging entries and symbols that are not defined in a section
        name = budget.name(strings, strx)
        if name is None:
            break  # the names budget is spent
        if name:
            symbols.append(SymbolHint(name, value))
    return tuple(symbols)
