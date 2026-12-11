from __future__ import annotations

import pytest

from proto_recover.core.image import MemoryImage, Region


def test_regions_are_sorted_and_overlaps_dropped():
    img = MemoryImage([Region(0x3000, b"c" * 16), Region(0x1000, b"a" * 16), Region(0x1008, b"x" * 4),
                       Region(0x2000, b"")])
    assert [r.start for r in img.regions] == [0x1000, 0x3000]
    assert img.size == 32 and img.region_at(0x100f).start == 0x1000 and img.region_at(0x1010) is None
    assert img.region_at(0xfff) is None and img.contains(0x3000) and not img.contains(0x3010)


def test_reads_stay_inside_one_region():
    img = MemoryImage([Region(0x1000, bytes(range(16))), Region(0x1010, b"\xff" * 4)])
    assert img.read(0x1002, 3) == b"\x02\x03\x04"
    assert img.read(0x100e, 4) is None and img.read(0x2000, 1) is None and img.read(0x1000, -1) is None
    assert img.read_uint(0x1000, 4) == 0x03020100
    assert img.read_int(0x1010, 2) == -1 and img.read_int(0x1001, 1) == 1
    assert img.read_uint(0x5000, 4) is None and img.read_int(0x5000, 4) is None


def test_big_endian_and_32_bit_pointers():
    img = MemoryImage([Region(0, b"\x00\x00\x10\x00\x00\x00\x00\x00")], ptrsize=4, big_endian=True)
    assert img.read_pointer(0) == 0x1000 and img.pack_pointer(0x1000) == b"\x00\x00\x10\x00"
    with pytest.raises(ValueError):
        MemoryImage([], ptrsize=2)


def test_cstrings():
    img = MemoryImage([Region(0x10, b"abc\x00def")])
    assert img.read_cstring(0x10) == b"abc" and img.read_cstring(0x14, limit=10) is None
    assert img.read_cstring(0x10, limit=2) is None and img.read_cstring(0x99) is None


def test_find_pointers_is_aligned_and_limited():
    data = b"\x00\x10\x00\x00\x00\x00\x00\x00" + b"\x00" + b"\x00\x10\x00\x00\x00\x00\x00\x00" + b"\x00" * 7 + \
        b"\x00\x10\x00\x00\x00\x00\x00\x00"
    img = MemoryImage([Region(0x100, data)])
    assert list(img.find_pointers(0x1000)) == [0x100, 0x118]
    assert list(img.find_pointers(0x1000, limit=1)) == [0x100]
    assert list(img.find_pointers(1 << 64)) == [] and list(img.find_pointers(-1)) == []
    assert list(img.find_pointers(0x1000, regions=[])) == []
