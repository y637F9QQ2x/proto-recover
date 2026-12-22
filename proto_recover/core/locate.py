"""Finding serialized ``FileDescriptorProto`` blobs in a memory image.

Search order (a blob found by an earlier step is not searched again):

1. ``protodesc_cold`` sections.  Current protobuf C++ code (3.x with
   ``PROTOBUF_SECTION_VARIABLE``, later with ``ABSL_ATTRIBUTE_SECTION_VARIABLE``)
   puts every ``descriptor_table_protodef_*`` array into this section in
   GCC/Clang ELF builds that are not for Apple platforms.
2. Symbols: ``descriptor_table_protodef_*`` (C++), ``*file_*_rawDesc`` (Go
   protobuf, the blob or a slice header pointing at it) and
   ``*fileDescriptor_*`` (golang/protobuf v1, a gzip stream).
3. ``.proto`` file name strings anywhere: a blob starts with field 1 (the file
   name), so the search backs up from the name to the ``0x0A`` tag in front of
   its length.  This finds Mach-O and MSVC builds, older C++ builds, Go
   ``rawDesc`` bytes or string constants and Python ``AddSerializedFile``
   arguments (a Python marshal length prefix in front of the blob makes it
   exact).
4. Compressed streams: gzip streams that hold one descriptor (golang/protobuf
   v1 ``fileDescriptor_*`` variables) and zlib streams whose contents name
   ``.proto`` files (PyInstaller archives of compiled ``*_pb2`` modules).
"""

from __future__ import annotations

import bisect
import dataclasses
import hashlib
import heapq
import time
import zlib
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

from .descriptor import MAX_BLOB, MAX_NAME, FileBlob, read_file_descriptor, scan_file_descriptor
from .errors import POLL_INTERVAL, AnalysisCancelled, ParseError
from .image import MemoryImage, Region, SectionHint, SymbolHint, find
from .message import Message
from .wire import read_varint

__all__ = [
    "DEDICATED_SECTIONS", "METHOD_FILENAME", "METHOD_GZIP", "METHOD_LABELS", "METHOD_MANUAL", "METHOD_MARSHAL",
    "METHOD_SECTION", "METHOD_SYMBOL", "METHOD_ZLIB", "METHODS", "Found", "LocateOptions", "LocateResult", "decode_at", "inflate",
    "locate", "symbol_kind", "unique_files",
]

METHOD_SECTION = "section"
METHOD_SYMBOL = "symbol"
METHOD_MARSHAL = "marshal"
METHOD_FILENAME = "filename"
METHOD_GZIP = "gzip"
METHOD_ZLIB = "zlib"
METHOD_MANUAL = "manual"
#: Every method, most trustworthy first (the first copy of a file found this way is the one reported).
METHODS = (METHOD_SECTION, METHOD_SYMBOL, METHOD_MARSHAL, METHOD_FILENAME, METHOD_GZIP, METHOD_ZLIB, METHOD_MANUAL)
METHOD_LABELS: Mapping[str, str] = MappingProxyType({
    METHOD_SECTION: "protodesc_cold section",
    METHOD_SYMBOL: "symbol",
    METHOD_MARSHAL: "Python marshal bytes",
    METHOD_FILENAME: ".proto name scan",
    METHOD_GZIP: "gzip stream",
    METHOD_ZLIB: "zlib stream",
    METHOD_MANUAL: "decoded at a chosen address",
})
DEDICATED_SECTIONS = frozenset({"protodesc_cold", ".protodesc_cold"})
_GZIP_MAGIC = b"\x1f\x8b\x08"
_ZLIB_HEADERS = (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda")
_FIRST_CHUNK = 1 << 10
_LAST_CHUNK = 1 << 20

Progress = Optional[Callable[[str], None]]
Cancel = Optional[Callable[[], bool]]


@dataclass(frozen=True)
class Found:
    """One blob.

    ``address`` is where the blob starts, or for a blob inside a compressed
    stream where the stream starts (``stream_size`` compressed bytes; the
    blob is ``inner_offset`` bytes into the decompressed data).  ``data`` is
    the serialized ``FileDescriptorProto`` (``size`` bytes).
    """

    address: int
    size: int
    data: bytes = field(repr=False)
    file: Message = field(repr=False)
    method: str
    region: str = ""
    exact: bool = False
    stream_size: int = 0
    inner_offset: int = 0
    symbol: str = ""
    warnings: Tuple[str, ...] = ()

    @property
    def name(self) -> str:
        return self.file.get("name", "")

    @property
    def compressed(self) -> bool:
        return self.method in (METHOD_GZIP, METHOD_ZLIB)

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    @property
    def span(self) -> Tuple[int, int]:
        """The address range the blob (or its compressed stream) occupies."""
        return self.address, self.address + (self.stream_size if self.compressed else self.size)


@dataclass(frozen=True)
class LocateOptions:
    sections: bool = True
    symbols: bool = True
    filenames: bool = True
    compressed: bool = True
    #: Stop after this many blobs.
    max_blobs: int = 20000
    #: Compressed streams tried at most (most candidates are not streams at all and fail at once).
    max_streams: int = 200000
    #: Largest decompressed stream, and the total decompressed across all streams (streams that turn out to
    #: decompress to too much or to no descriptor count too).
    max_stream_output: int = 32 << 20
    max_total_output: int = 256 << 20
    #: Decoded messages kept across all descriptors (copies of identical bytes share one decoded tree).  Real
    #: descriptors take about 30 bytes per message; a crafted one can take two, and every message kept costs
    #: a few hundred bytes of memory.
    max_total_messages: int = 4_000_000
    #: Largest compressed stream read.
    max_stream_input: int = 16 << 20
    #: Bytes that candidates which turn out not to be descriptors may make the search decode, per byte of the
    #: image plus a base allowance.  A rejected candidate normally costs a few bytes; crafted data in which
    #: every one of thousands of candidates reads far ahead before it fails would otherwise take hours
    #: (decoding runs at roughly a megabyte per second for dense small messages).  Real binaries reject a few
    #: dozen bytes in all.
    scan_work_per_byte: int = 2
    scan_work_base: int = 1 << 20
    #: Compressed bytes the stream search may feed to the decompressor, per byte of the image plus a base.
    stream_work_per_byte: int = 8
    stream_work_base: int = 256 << 20


@dataclass(frozen=True)
class LocateResult:
    found: Tuple[Found, ...]
    warnings: Tuple[str, ...]
    stats: Mapping[str, int]
    #: The search stopped at a limit (a blob, message, decoding or stream budget), so there may be more.
    truncated: bool = False


def symbol_kind(name: str) -> Optional[str]:
    """``cpp``, ``go`` or ``go-legacy`` for the symbol names generated code gives descriptor data."""
    if "descriptor_table_protodef_" in name:  # plain, Mach-O "_"-prefixed, or a mangled local (_ZL49...)
        return "cpp"
    tail = name.rsplit("/", 1)[-1]
    member = tail.split(".", 1)[-1] if "." in tail else tail
    if member.startswith("file_") and member.endswith("_rawDesc"):
        return "go"
    if member.startswith("fileDescriptor_"):
        return "go-legacy"
    return None


def inflate(data, pos: int, *, gzip: bool, limit: int, max_input: int = 16 << 20) -> Optional[Tuple[bytes, int]]:
    """Decompress the gzip (``gzip``) or zlib stream at ``data[pos]``.

    Returns ``(output, compressed size)``, or ``None`` when the bytes are not a
    complete, valid stream or it would decompress to more than ``limit`` bytes.
    """
    return _inflate(data, pos, gzip, limit, max_input)[0]


def _inflate(data, pos: int, gzip: bool, limit: int,
             max_input: int) -> Tuple[Optional[Tuple[bytes, int]], int, int]:
    """:func:`inflate`, how many compressed bytes it fed to the decompressor and how many it produced.

    Fed and produced bytes are the work done, also for a stream that is
    rejected (at most ``limit + 1`` bytes are produced).  The input goes in
    growing chunks, so a candidate that is not a stream (nearly all of them)
    stops after the first small chunk.
    """
    decompressor = zlib.decompressobj(31 if gzip else 15)
    view = memoryview(data)
    end = min(len(data), pos + max(0, max_input))
    output = bytearray()
    fed = pos
    step = _FIRST_CHUNK
    while fed < end:
        chunk = view[fed:min(end, fed + step)]
        fed += len(chunk)
        try:
            output += decompressor.decompress(chunk, limit + 1 - len(output))
        except zlib.error:
            return None, fed - pos, len(output)
        if len(output) > limit:
            return None, fed - pos, len(output)  # it decompresses to too much
        if decompressor.eof:
            return (bytes(output), fed - pos - len(decompressor.unused_data)), fed - pos, len(output)
        step = min(step * 2, _LAST_CHUNK)
    return None, fed - pos, len(output)  # truncated, or longer than max_input


def _occurrences(data, magic: bytes, gzip: bool,
                 tick: Optional[Callable[[], None]] = None) -> Iterator[Tuple[int, bool]]:
    """``(offset, gzip)`` of every occurrence of a stream header ``magic`` in ``data``, in order."""
    pos = find(data, magic, tick=tick)
    while pos >= 0:
        yield pos, gzip
        pos = find(data, magic, pos + 1, tick=tick)


def _message_count(root: Message) -> int:
    """How many :class:`Message` objects the decoded tree ``root`` holds (``root`` included; no recursion)."""
    count = 0
    stack: List[object] = [root]
    while stack:
        item = stack.pop()
        if isinstance(item, Message):
            count += 1
            stack.extend(item.values.values())
        elif isinstance(item, list):
            stack.extend(item)
    return count


class _Covered:
    """Address ranges already claimed by a blob (sorted, non-overlapping: overlapping ranges are merged)."""

    def __init__(self) -> None:
        self.starts: List[int] = []
        self.ends: List[int] = []

    def add(self, start: int, end: int) -> None:
        index = bisect.bisect_right(self.starts, start) - 1
        if index >= 0 and self.ends[index] >= start:  # the range before reaches the new one: extend it
            start = self.starts[index]
            end = max(end, self.ends[index])
        else:
            index += 1
        last = index
        while last < len(self.starts) and self.starts[last] <= end:  # absorb the ranges the new one reaches
            end = max(end, self.ends[last])
            last += 1
        self.starts[index:last] = [start]
        self.ends[index:last] = [end]

    def __contains__(self, addr: int) -> bool:
        index = bisect.bisect_right(self.starts, addr) - 1
        return index >= 0 and addr < self.ends[index]


class _Newlines:
    """The last ``0x0A`` byte before a position of one buffer, for name ends that come in increasing order.

    Each lookup searches only the bytes the previous lookups did not cover
    (a buffer dense with ``.proto`` names would otherwise have the same few
    kilobytes before each name searched again), and ``scanned`` counts the
    bytes searched since :meth:`take` last read it: the work a name that
    starts no blob is charged for.
    """

    __slots__ = ("buf", "low", "high", "last", "scanned")

    def __init__(self, buf) -> None:
        self.buf = buf
        self.low = self.high = 0  # [low, high) was searched; ``last`` is its last 0x0A byte (or -1)
        self.last = -1
        self.scanned = 0

    def _rfind(self, start: int, end: int) -> int:
        tag = self.buf.rfind(b"\n", start, end)
        self.scanned += end - (tag if tag >= 0 else start)  # rfind reads from the end back to its hit
        return tag

    def last_before(self, floor: int, end: int) -> int:
        """``buf.rfind(b"\\n", floor, end)``."""
        if end <= floor:
            return -1
        if self.low <= floor <= self.high <= end:  # extends what was searched: only the new bytes are read
            tag = self._rfind(self.high, end)
            if tag >= 0:
                self.last = tag
            else:  # none among the new bytes: the last one searched before, if it is past the floor
                tag = self.last if self.last >= floor else -1
            self.high = end
            return tag
        tag = self._rfind(floor, end)
        self.low, self.high, self.last = floor, end, tag
        return tag

    def take(self) -> int:
        """The bytes searched since the last call."""
        scanned, self.scanned = self.scanned, 0
        return scanned


def _name_candidates(buf, name_end: int, newlines: Optional[_Newlines] = None) -> Iterable[int]:
    """Tag positions that could start a blob whose file name ends at ``name_end``.

    The tag ``0x0A`` is followed by the name length and the name; a name holds
    no control characters, so once a ``0x0A`` byte turns out not to be the tag,
    only the two positions before it can still be (the length takes one or
    two bytes).  This covers a 10-byte name, whose length byte is ``0x0A``
    too.  ``newlines`` (one per buffer, asked in increasing ``name_end``
    order) remembers what earlier names searched.
    """
    floor = max(0, name_end - MAX_NAME - 3)
    end = max(floor, name_end - 8)
    tag = newlines.last_before(floor, end) if newlines is not None else buf.rfind(b"\n", floor, end)
    if tag < 0:
        return
    for candidate in (tag, tag - 1, tag - 2):
        if candidate < floor or buf[candidate] != 0x0A:
            continue
        try:
            length, body = read_varint(buf, candidate + 1, name_end)
        except ParseError:
            continue
        if length >= 7 and body + length == name_end:
            yield candidate


def _marshal_length(buf, tag: int) -> Optional[int]:
    """The length of a Python marshal bytes object that starts right before ``tag`` (``s`` type code)."""
    if tag < 5 or buf[tag - 5] not in (0x73, 0xF3):
        return None
    length = int.from_bytes(bytes(buf[tag - 4:tag]), "little")
    return length if 0 < length <= min(len(buf) - tag, MAX_BLOB) else None


Charge = Callable[[int, int], None]


def _attempt(buf, start: int, charge: Charge, length: Optional[int] = None,
             strict: bool = False) -> Optional[FileBlob]:
    """The blob at ``start``, or ``None`` after charging what the failed attempt decoded (``(start, end)``)."""
    try:
        blob, examined = scan_file_descriptor(buf, start, length=length, strict=strict)
    except ParseError:  # the start or length does not fit the buffer
        return None
    if blob is None:
        charge(start, examined)
    return blob


def _read_named_blob(buf, tag: int, charge: Charge) -> Optional[Tuple[FileBlob, bool]]:
    """The blob at ``tag`` (``(blob, marshal)``), using a marshal length prefix when one fits."""
    length = _marshal_length(buf, tag)
    if length is not None:
        blob = _attempt(buf, tag, charge, length, True)
        if blob is not None:
            return blob, True
    blob = _attempt(buf, tag, charge)
    return (blob, False) if blob is not None else None


def decode_at(image: MemoryImage, address: int, *, length: Optional[int] = None) -> Found:
    """Decode the blob at ``address`` (the "decode at address" command); raises :class:`ParseError`."""
    region = image.region_at(address)
    if region is None:
        raise ParseError("the address is not mapped", address)
    offset = address - region.start
    blob = read_file_descriptor(region.data, offset, length=length)
    return Found(address, blob.size, bytes(region.data[blob.start:blob.end]), blob.file, METHOD_MANUAL,
                 region.name, blob.exact, warnings=blob.warnings)


class _Search:
    def __init__(self, image: MemoryImage, options: LocateOptions, progress: Progress, cancel: Cancel) -> None:
        self.image = image
        self.options = options
        self.progress = progress
        self.cancel = cancel
        self.found: List[Found] = []
        self.covered = _Covered()
        self.warnings: List[str] = []
        self.stats: Dict[str, int] = {"name_hits": 0, "streams_tried": 0, "streams_inflated": 0,
                                      "inflated_bytes": 0, "decompressed_bytes": 0, "rejected_bytes": 0,
                                      "stream_input_bytes": 0}
        self.full = False
        #: A limit stopped part of the search (every :meth:`warn` is about one).
        self.truncated = False
        self.scan_work_left = options.scan_work_per_byte * image.size + options.scan_work_base
        self.stream_work_left = options.stream_work_per_byte * image.size + options.stream_work_base
        self.messages_left = options.max_total_messages
        self.tried_symbols: Set[Tuple[int, bool]] = set()
        #: ``(start, end)`` of every compressed stream tried: the same bytes under the same input limit.
        self.tried_streams: Set[Tuple[int, int]] = set()
        #: The decoded tree kept for each distinct blob (SHA-256 of its bytes): copies share it.
        self.by_digest: Dict[bytes, Message] = {}
        self._ticks = 0
        self._next_poll = time.monotonic() + POLL_INTERVAL

    # -- bookkeeping
    def tick(self, every: int = 1) -> None:
        """Ask the cancel callback every ``every`` calls, and whenever :data:`POLL_INTERVAL` seconds passed."""
        self._ticks += 1
        if self.cancel is None:
            return
        now = time.monotonic()
        if self._ticks % every == 0 or now >= self._next_poll:
            self._next_poll = now + POLL_INTERVAL
            if self.cancel():
                raise AnalysisCancelled("search cancelled")

    def poll(self) -> None:
        """The time-based part of :meth:`tick` (between the windows of a long byte search)."""
        if self.cancel is None:
            return
        now = time.monotonic()
        if now >= self._next_poll:
            self._next_poll = now + POLL_INTERVAL
            if self.cancel():
                raise AnalysisCancelled("search cancelled")

    def say(self, text: str) -> None:
        if self.progress is not None:
            self.progress(text)

    def warn(self, text: str) -> None:
        """Note a limit that stopped part of the search (once per text)."""
        self.truncated = True
        if text not in self.warnings:
            self.warnings.append(text)

    @property
    def exhausted(self) -> bool:
        """Whether rejected candidates used up the decoding budget (the candidate searches stop then)."""
        return self.scan_work_left < 0

    def charge(self, start: int, examined: int) -> None:
        """Count the bytes a candidate that was not a descriptor made the search decode."""
        was_exhausted = self.exhausted
        cost = max(1, examined - start)
        self.stats["rejected_bytes"] += cost
        self.scan_work_left -= cost
        if self.exhausted and not was_exhausted:
            self.warn(f"stopped searching after decoding {self.stats['rejected_bytes']} bytes of candidates that were "
                      "not descriptors (the data looks crafted to slow the search down)")

    def add(self, found: Found, *, cover: bool = True) -> bool:
        if len(self.found) >= self.options.max_blobs:
            self.full = True
            self.warn(f"stopped after {self.options.max_blobs} descriptors")
            return False
        digest = hashlib.sha256(found.data).digest()
        kept = self.by_digest.get(digest)
        if kept is not None and kept.get("name") == found.name:
            found = dataclasses.replace(found, file=kept)  # a copy of bytes already kept: share the decoded tree
        else:
            count = _message_count(found.file)
            if count > self.messages_left:
                self.full = True
                self.warn(f"stopped keeping descriptors after {self.options.max_total_messages - self.messages_left} "
                          "decoded messages")
                return False
            self.messages_left -= count
            self.by_digest[digest] = found.file
        self.found.append(found)
        if cover:
            start, end = found.span
            self.covered.add(start, end)
        return True

    def add_blob(self, region: Region, blob: FileBlob, method: str, where: str, symbol: str = "") -> None:
        self.add(Found(region.start + blob.start, blob.size, bytes(region.data[blob.start:blob.end]), blob.file,
                       method, where or region.name, blob.exact, symbol=symbol, warnings=blob.warnings))

    # -- 1. dedicated sections
    def scan_section(self, hint: SectionHint) -> None:
        for region in self.image.regions:
            lo, hi = max(hint.start, region.start), min(hint.end, region.end)
            if lo >= hi:
                continue
            self.say(f"Reading section {hint.name}")
            data = region.data
            pos, stop = lo - region.start, hi - region.start
            while pos < stop and not self.full and not self.exhausted:
                tag = find(data, b"\n", pos, stop, tick=self.poll)
                if tag < 0:
                    break
                self.tick(256)
                if region.start + tag in self.covered:
                    pos = tag + 1
                    continue
                blob, examined = scan_file_descriptor(data, tag, stop)
                if blob is None:
                    self.charge(tag, examined)
                    pos = tag + 1
                    continue
                self.add_blob(region, blob, METHOD_SECTION, hint.name)
                pos = blob.end

    # -- 2. symbols
    def try_symbol(self, symbol: SymbolHint) -> None:
        kind = symbol_kind(symbol.name)
        if kind is None or symbol.address in self.covered or self.exhausted:
            return
        key = (symbol.address, kind == "go-legacy")  # aliases of one address are tried once per way of reading
        if key in self.tried_symbols:
            return
        self.tried_symbols.add(key)
        region = self.image.region_at(symbol.address)
        if region is None:
            return
        offset = symbol.address - region.start
        if kind == "go-legacy":
            self._symbol_stream(region, offset, symbol)
            return
        blob = _attempt(region.data, offset, self.charge)
        if blob is not None:
            self.add_blob(region, blob, METHOD_SYMBOL, "", symbol.name)
            return
        target = self._slice(symbol.address)
        if target is not None:
            data_region, data_offset, length = target
            blob = _attempt(data_region.data, data_offset, self.charge, length)
            if blob is not None:
                self.add_blob(data_region, blob, METHOD_SYMBOL, "", symbol.name)

    def _slice(self, address: int) -> Optional[Tuple[Region, int, int]]:
        """A Go slice header ``(data, len, cap)`` at ``address`` pointing at mapped bytes."""
        p = self.image.ptrsize
        pointer = self.image.read_pointer(address)
        length = self.image.read_uint(address + p, p)
        capacity = self.image.read_uint(address + 2 * p, p)
        if pointer is None or length is None or capacity is None or not 0 < length <= capacity:
            return None
        region = self.image.region_at(pointer)
        if region is None or pointer + length > region.end or pointer in self.covered:
            return None
        return region, pointer - region.start, length

    def _symbol_stream(self, region: Region, offset: int, symbol: SymbolHint) -> None:
        targets = [(region, offset, len(region.data) - offset)]
        header = self._slice(symbol.address)
        if header is not None:
            targets.append(header)
        for data_region, data_offset, length in targets:
            if data_region.data[data_offset:data_offset + 3] != _GZIP_MAGIC:
                continue
            if self._stream(data_region, data_offset, gzip=True, symbol=symbol.name, limit_input=length):
                return

    # -- 3. file names
    def scan_names(self, region: Region) -> None:
        """Back up from every ``.proto`` name to a blob that starts with it.

        The search back from a name that starts no blob is charged like a
        rejected candidate (at least one byte per name), so data dense with
        such names uses up the decoding budget instead of the user's time.
        """
        data = region.data
        newlines = _Newlines(data)
        pos = find(data, b".proto", tick=self.poll)
        while pos >= 0 and not self.full and not self.exhausted:
            self.stats["name_hits"] += 1
            self.tick(512)
            name_end = pos + 6
            if region.start + pos not in self.covered:
                hit = False
                for tag in _name_candidates(data, name_end, newlines):
                    if region.start + tag in self.covered:
                        continue
                    result = _read_named_blob(data, tag, self.charge)
                    if result is not None:
                        blob, marshal = result
                        self.add_blob(region, blob, METHOD_MARSHAL if marshal else METHOD_FILENAME, "")
                        hit = True
                        break
                scanned = newlines.take()
                if not hit:
                    self.charge(0, scanned)
            pos = find(data, b".proto", pos + 1, tick=self.poll)

    # -- 4. compressed streams
    def _stream_budget_ok(self) -> bool:
        """Whether another compressed stream may be tried (the stream count, output and input budgets)."""
        if self.stats["streams_tried"] >= self.options.max_streams:
            self.warn(f"stopped after trying {self.options.max_streams} compressed streams")
            return False
        if self.stats["decompressed_bytes"] >= self.options.max_total_output:
            self.warn(f"stopped decompressing streams after {self.options.max_total_output >> 20} MiB of output")
            return False
        if self.stream_work_left <= 0:
            self.warn(f"stopped decompressing streams after reading {self.stats['stream_input_bytes']} "
                      "compressed bytes")
            return False
        return True

    def scan_streams(self, region: Region) -> None:
        data = region.data
        headers = [_occurrences(data, _GZIP_MAGIC, True, self.poll)] + \
            [_occurrences(data, h, False, self.poll) for h in _ZLIB_HEADERS]
        for pos, gzip in heapq.merge(*headers):  # in address order, without listing them all first
            if self.full or not self._stream_budget_ok():
                return
            if region.start + pos in self.covered:
                continue
            self._stream(region, pos, gzip=gzip)

    def _stream(self, region: Region, pos: int, *, gzip: bool, symbol: str = "",
                limit_input: Optional[int] = None) -> bool:
        if not self._stream_budget_ok():  # the symbol search comes here directly
            return False
        max_input = min(self.options.max_stream_input, limit_input or self.options.max_stream_input)
        key = (region.start + pos, region.start + min(len(region.data), pos + max_input))
        if key in self.tried_streams:  # the same bytes under the same input limit were tried already
            return False
        self.tried_streams.add(key)
        self.tick(64)
        self.stats["streams_tried"] += 1
        result, fed, produced = _inflate(region.data, pos, gzip, self.options.max_stream_output, max_input)
        self.stats["stream_input_bytes"] += fed
        self.stats["decompressed_bytes"] += produced
        self.stream_work_left -= fed
        if result is None:
            return False
        output, consumed = result
        self.stats["streams_inflated"] += 1
        self.stats["inflated_bytes"] += len(output)
        address = region.start + pos
        method = METHOD_GZIP if gzip else METHOD_ZLIB
        if gzip and output[:1] == b"\n":
            try:
                blob = read_file_descriptor(output, 0, length=len(output), strict=True)
            except ParseError:
                blob = None
            if blob is not None and blob.name.endswith(".proto"):
                return self.add(Found(address, blob.size, bytes(output), blob.file, method, region.name, True,
                                      stream_size=consumed, symbol=symbol, warnings=blob.warnings))
        added = False
        newlines = _Newlines(output)
        pos_name = find(output, b".proto", tick=self.poll)
        inner = _Covered()
        while pos_name >= 0 and not self.full and not self.exhausted:
            self.tick(512)  # a stream of megabytes can hold millions of names
            name_end = pos_name + 6
            if pos_name not in inner:
                hit = False
                for tag in _name_candidates(output, name_end, newlines):
                    found = _read_named_blob(output, tag, self.charge)
                    if found is None:
                        continue
                    blob, _marshal = found
                    inner.add(blob.start, blob.end)
                    added = self.add(Found(address, blob.size, bytes(output[blob.start:blob.end]), blob.file, method,
                                           region.name, blob.exact, stream_size=consumed, inner_offset=blob.start,
                                           symbol=symbol, warnings=blob.warnings), cover=False) or added
                    hit = True
                    break
                scanned = newlines.take()
                if not hit:
                    self.charge(0, scanned)  # as in scan_names
            pos_name = find(output, b".proto", pos_name + 1, tick=self.poll)
        if added:
            self.covered.add(address, address + consumed)
        return added


def locate(image: MemoryImage, sections: Sequence[SectionHint] = (), symbols: Sequence[SymbolHint] = (),
           options: LocateOptions = LocateOptions(), *, progress: Progress = None,
           should_cancel: Cancel = None) -> LocateResult:
    """Every descriptor blob in ``image`` (see the module documentation for the search order)."""
    search = _Search(image, options, progress, should_cancel)
    if options.sections:
        for hint in sections:
            if hint.name in DEDICATED_SECTIONS:
                search.scan_section(hint)
    if options.symbols:
        for symbol in symbols:
            search.tick(256)
            search.try_symbol(symbol)
    if options.filenames:
        for region in image.regions:
            if region.readable:
                search.say(f"Searching for .proto names at {region.start:#x}")
                search.scan_names(region)
    if options.compressed:
        for region in image.regions:
            if region.readable:
                search.say(f"Searching compressed streams at {region.start:#x}")
                search.scan_streams(region)
    found = sorted(search.found, key=lambda f: (f.address, f.inner_offset))
    stats = dict(search.stats)
    stats["blobs"] = len(found)
    return LocateResult(tuple(found), tuple(search.warnings), stats,
                        search.truncated or search.full or search.exhausted)


def unique_files(found: Iterable[Found]) -> List[Tuple[Found, List[Found]]]:
    """``(representative, copies)`` per distinct blob (same name and bytes), best method first."""
    groups: Dict[Tuple[str, str], List[Found]] = {}
    for item in found:
        groups.setdefault((item.name, item.digest), []).append(item)
    order = {method: index for index, method in enumerate(METHODS)}
    result = []
    for copies in groups.values():
        copies.sort(key=lambda f: (order.get(f.method, len(order)), f.address, f.inner_offset))
        result.append((copies[0], copies))
    result.sort(key=lambda pair: (pair[0].name, pair[0].address))
    return result
