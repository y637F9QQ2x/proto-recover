"""A sparse, read-only memory image: the mapped regions of a binary at their addresses."""

from __future__ import annotations

import bisect
import sys
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, Iterator, List, NamedTuple, Optional, Sequence, Tuple

__all__ = ["SEARCH_WINDOW", "MemoryImage", "Region", "SectionHint", "SymbolHint", "find"]

_INDEX_CHUNK = 1 << 18
#: Start positions one C-level search covers at most (a search over a whole large region holds the GIL for
#: about half a second per 32 MiB, which freezes the user interface).
SEARCH_WINDOW = 1 << 20


def find(data, needle: bytes, start: int = 0, end: Optional[int] = None, *,
         tick: Optional[Callable[[], None]] = None) -> int:
    """``data.find(needle, start, end)`` for ``start, end >= 0``, in windows of :data:`SEARCH_WINDOW` start positions.

    Each window overlaps the next by ``len(needle) - 1`` bytes, so a match
    that straddles a window edge is found and the answer is the same as one
    search over the whole range.  ``tick`` is called between windows (a
    cancellation poll that may raise).
    """
    stop = len(data) if end is None else min(end, len(data))
    overlap = max(0, len(needle) - 1)
    pos = start
    while pos < stop:
        limit = min(stop, pos + SEARCH_WINDOW)
        hit = data.find(needle, pos, min(stop, limit + overlap))
        if hit >= 0:
            return hit
        pos = limit
        if tick is not None and pos < stop:
            tick()
    return -1


@dataclass(frozen=True)
class Region:
    """``data`` mapped at ``start`` (a segment of a binary or of a Binary Ninja view)."""

    start: int
    data: bytes
    name: str = ""
    readable: bool = True
    writable: bool = False
    executable: bool = False

    @property
    def end(self) -> int:
        return self.start + len(self.data)


class SectionHint(NamedTuple):
    """A named address range (ELF/PE/Mach-O section) used to prioritize the search."""

    name: str
    start: int
    end: int


class SymbolHint(NamedTuple):
    """A symbol from the binary or the view (``size`` 0 when unknown)."""

    name: str
    address: int
    size: int = 0


class MemoryImage:
    """Regions sorted by address; overlapping regions keep the first one given.

    ``ptrsize`` and ``big_endian`` describe pointers stored in the image.
    """

    def __init__(self, regions: Iterable[Region], *, ptrsize: int = 8, big_endian: bool = False) -> None:
        if ptrsize not in (4, 8):
            raise ValueError("pointer size must be 4 or 8")
        kept: List[Region] = []
        for region in sorted((r for r in regions if r.data), key=lambda r: r.start):
            if kept and region.start < kept[-1].end:
                continue
            kept.append(region)
        self.regions: Tuple[Region, ...] = tuple(kept)
        self._starts = [r.start for r in self.regions]
        self.ptrsize = ptrsize
        self.big_endian = big_endian

    @property
    def size(self) -> int:
        return sum(len(r.data) for r in self.regions)

    def region_at(self, addr: int) -> Optional[Region]:
        index = bisect.bisect_right(self._starts, addr) - 1
        if index >= 0 and addr < self.regions[index].end:
            return self.regions[index]
        return None

    def contains(self, addr: int) -> bool:
        return self.region_at(addr) is not None

    def read(self, addr: int, size: int) -> Optional[bytes]:
        """``size`` bytes at ``addr`` from one region (``None`` when not all of them are mapped)."""
        region = self.region_at(addr)
        if region is None or size < 0 or addr + size > region.end:
            return None
        offset = addr - region.start
        return region.data[offset:offset + size]

    def read_uint(self, addr: int, size: int) -> Optional[int]:
        data = self.read(addr, size)
        if data is None:
            return None
        return int.from_bytes(data, "big" if self.big_endian else "little")

    def read_int(self, addr: int, size: int) -> Optional[int]:
        value = self.read_uint(addr, size)
        if value is None:
            return None
        return value - (1 << (8 * size)) if value >> (8 * size - 1) else value

    def read_pointer(self, addr: int) -> Optional[int]:
        return self.read_uint(addr, self.ptrsize)

    def read_cstring(self, addr: int, limit: int = 4096) -> Optional[bytes]:
        """The NUL-terminated bytes at ``addr`` (``None`` when unmapped or longer than ``limit``)."""
        region = self.region_at(addr)
        if region is None:
            return None
        offset = addr - region.start
        stop = region.data.find(b"\x00", offset, offset + limit + 1)
        if stop < 0:
            return None
        return region.data[offset:stop]

    def pack_pointer(self, value: int) -> bytes:
        return value.to_bytes(self.ptrsize, "big" if self.big_endian else "little")

    def find_pointers(self, target: int, *, limit: int = 4096,
                      regions: Optional[Sequence[Region]] = None) -> Iterator[int]:
        """Pointer-aligned addresses that hold ``target`` (at most ``limit``)."""
        if not 0 <= target < (1 << (8 * self.ptrsize)):
            return
        needle = self.pack_pointer(target)
        found = 0
        for region in (regions if regions is not None else self.regions):
            data = region.data
            pos = find(data, needle)
            while pos >= 0:
                if (region.start + pos) % self.ptrsize == 0:
                    yield region.start + pos
                    found += 1
                    if found >= limit:
                        return
                pos = find(data, needle, pos + 1)

    def pointer_index(self, targets: Iterable[int], *, limit: int = 4096,
                      tick: Optional[Callable[[], None]] = None) -> Dict[int, List[int]]:
        """``target -> what find_pointers(target, limit=limit) lists``, for many targets in one pass over the image.

        Scanning the image once per target costs the image size times the
        number of targets (thousands of descriptors in a large binary); this
        reads every pointer-aligned word once and looks it up instead.  A
        chunk of words that holds no wanted pointer is skipped by one set
        test; a chunk that does is walked once, whatever the number of
        targets it holds, and a target with ``limit`` hits is no longer
        looked for.  ``tick`` is called before each chunk (a cancellation
        poll that may raise).
        """
        p = self.ptrsize
        wanted: Dict[int, int] = {}  # the word as this machine reads it -> target
        for target in targets:
            if 0 <= target < (1 << (8 * p)):
                wanted[int.from_bytes(self.pack_pointer(target), sys.byteorder)] = target
        index: Dict[int, List[int]] = {target: [] for target in wanted.values()}
        open_words = set(wanted) if limit > 0 else set()  # the words of targets still short of the limit
        if not open_words:
            return index
        code = "Q" if p == 8 else "I"
        for region in self.regions:
            skip = (-region.start) % p
            count = max(0, (len(region.data) - skip) // p)
            words = memoryview(region.data)[skip:skip + count * p].cast(code)
            for base in range(0, count, _INDEX_CHUNK):
                if not open_words:
                    return index
                if tick is not None:
                    tick()
                chunk = words[base:base + _INDEX_CHUNK].tolist()
                if open_words.isdisjoint(chunk):
                    continue
                first = region.start + skip + base * p
                for pos in [i for i, word in enumerate(chunk) if word in open_words]:
                    word = chunk[pos]
                    if word in open_words:
                        hits = index[wanted[word]]
                        hits.append(first + pos * p)
                        if len(hits) >= limit:
                            open_words.discard(word)
        return index
