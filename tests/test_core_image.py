from __future__ import annotations

import random

import pytest

from proto_recover.core import image as image_module
from proto_recover.core.hints import runtime_hints
from proto_recover.core.image import MemoryImage, Region, find
from proto_recover.core.recover import _is_go, analyze_image

from protofixtures import BINARIES, loaded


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


# --------------------------------------------------------------------------- windowed search


@pytest.mark.parametrize("window", range(1, 17))
def test_windowed_find_gives_what_one_search_gives(monkeypatch, window):
    monkeypatch.setattr(image_module, "SEARCH_WINDOW", window)
    rng = random.Random(window)
    for _ in range(20):
        data = bytes(rng.choice(b"ab\x00") for _ in range(rng.randint(0, 32)))
        needle = bytes(rng.choice(b"ab\x00") for _ in range(rng.randint(1, 8)))
        for start in range(len(data) + 2):
            for end in (None,) + tuple(range(len(data) + 3)):
                expected = data.find(needle, start, len(data) if end is None else end)
                assert find(data, needle, start, end) == expected, (data, needle, start, end)


class Recorder:
    """Bytes whose ``find`` calls are recorded as ``(start, end)``."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.spans: list = []

    def __len__(self) -> int:
        return len(self.data)

    def find(self, needle: bytes, start: int, end: int) -> int:
        self.spans.append((start, end))
        return self.data.find(needle, start, end)


def test_no_single_search_spans_more_than_a_window(monkeypatch):
    monkeypatch.setattr(image_module, "SEARCH_WINDOW", 5)
    for needle in (b"n", b"needle", b"x" * 9):
        data = Recorder(b"y" * 97 + needle + b"y" * 50)
        assert find(data, needle) == 97
        assert len(data.spans) > 10 and all(end - start <= 5 + len(needle) - 1 for start, end in data.spans)
    ticks = []
    assert find(Recorder(b"x" * 50), b"zz", tick=lambda: ticks.append(1)) == -1
    assert len(ticks) == 9  # between the ten windows
    assert image_module.SEARCH_WINDOW == 5 and find(b"abc", b"c", 0, 99) == 2


@pytest.mark.parametrize("key", sorted(BINARIES))
def test_a_tiny_search_window_finds_the_same_in_every_fixture(monkeypatch, key):
    binary = loaded(key)

    def outcome():
        recovery = analyze_image(binary.image, binary.sections, binary.symbols)
        return ([(f.name, f.found.address, f.found.method, f.cpp_tables, f.go_types) for f in recovery.files],
                runtime_hints(binary.image), _is_go(binary.image, binary.sections), _is_go(binary.image, ()))

    default = outcome()
    monkeypatch.setattr(image_module, "SEARCH_WINDOW", 7)
    assert outcome() == default
