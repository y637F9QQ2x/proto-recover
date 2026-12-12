"""Fake Binary Ninja views built from the fixture binaries (as a loader would map them)."""

from __future__ import annotations

import binaryninja as bn

from protofixtures import loaded


def view_from_image(image, *, filename: str = "/samples/synthetic") -> bn.BinaryView:
    """A fake view of a synthetic :class:`MemoryImage`: one segment per region, zeros between them."""
    lo = min(r.start for r in image.regions)
    hi = max(r.end for r in image.regions)
    data = bytearray(hi - lo)
    segments = []
    for region in image.regions:
        data[region.start - lo:region.end - lo] = region.data
        flags = bn.SegmentFlag.SegmentReadable
        if region.writable:
            flags |= bn.SegmentFlag.SegmentWritable
        if region.executable:
            flags |= bn.SegmentFlag.SegmentExecutable
        segments.append(bn.Segment(region.start, len(region.data), flags))
    arch = bn.Architecture("x86_64" if image.ptrsize == 8 else "x86", image.ptrsize, bn.Endianness.LittleEndian)
    return bn.BinaryView(bytes(data), start=lo, arch=arch, segments=segments, filename=filename)


def view_from_fixture(key: str, *, symbols: bool = True, sections: bool = True, platform: bool = True,
                      filename: str = "") -> bn.BinaryView:
    binary = loaded(key)
    image = binary.image
    lo = min(r.start for r in image.regions)
    hi = max(r.end for r in image.regions)
    data = bytearray(hi - lo)
    segments = []
    for region in image.regions:
        data[region.start - lo:region.end - lo] = region.data
        flags = 0
        if region.readable:
            flags |= bn.SegmentFlag.SegmentReadable
        if region.writable:
            flags |= bn.SegmentFlag.SegmentWritable
        if region.executable:
            flags |= bn.SegmentFlag.SegmentExecutable
        segments.append(bn.Segment(region.start, len(region.data), flags))
    arch = bn.Architecture("x86_64" if image.ptrsize == 8 else "x86", image.ptrsize,
                           bn.Endianness.BigEndian if image.big_endian else bn.Endianness.LittleEndian)
    view = bn.BinaryView(bytes(data), start=lo, arch=arch,
                         platform=bn.Platform(f"test-{arch.name}", arch) if platform else None, segments=segments,
                         sections=[bn.Section(s.name, s.start, s.end - s.start) for s in binary.sections]
                         if sections else [], filename=filename or f"/samples/{key}")
    if symbols:
        for symbol in binary.symbols:
            view.define_auto_symbol(bn.CoreSymbol(bn.SymbolType.DataSymbol, symbol.address, symbol.name))
    return view
