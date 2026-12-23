"""Binary Ninja glue: turn a view into core inputs and write what was recovered back as labels."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple

import binaryninja as bn

from .core import binfmt
from .core.cpp import LAYOUT_3_15
from .core.errors import AnalysisCancelled
from .core.image import MemoryImage, Region, SectionHint, SymbolHint
from .core.locate import symbol_kind
from .core.recover import Recovery, RecoveredFile
from .core.report import (COMMENT_PREFIX, METADATA_FORMAT, METADATA_VERSION, blob_comment, metadata_summary, plain,
                          strip_comment)

__all__ = [
    "LEGACY_METADATA_KEY", "LOGGER_NAME", "METADATA_KEY", "TYPE_SOURCE", "ApplyOptions", "ApplySummary",
    "apply_recovery", "data_refs", "image_and_notes_from_view", "image_from_view", "log", "merge_comment",
    "migrate_state", "remove_comments", "section_hints", "show_message", "show_report", "stored_state",
    "symbol_hints", "ui_enabled", "view_arch",
]

LOGGER_NAME = "Protobuf Descriptor Recovery"
#: Where the versioned summary of the last labeling run is stored (``bv.query_metadata``).
METADATA_KEY = "proto_recover.state"
#: Where earlier builds stored that summary, without a format or version; it is carried over to
#: :data:`METADATA_KEY` (see :func:`migrate_state`).
LEGACY_METADATA_KEY = "proto_recover"
#: Hard cap on the bytes read from a view into the memory image.
MAX_IMAGE_BYTES = 1 << 31
MAX_DATA_REFS = 256
#: Bytes of address space whose symbols one ``get_symbols(start, length)`` call lists.
SYMBOL_WINDOW = 1 << 24
#: Symbol windows over all segments (64 GiB of address space); past it the unranged list is used.
MAX_SYMBOL_WINDOWS = 4096
MAX_LOGGED_ERRORS = 20
#: Most [proto-recover] lines one labeling run writes at one address (every descriptor inside one compressed
#: stream is commented at the stream's address); the rest are counted in one closing line.
MAX_COMMENT_LINES = 32
#: Addresses whose comments are written between two cancellation polls.
_FLUSH_POLL = 1024
TABLE_TYPE = "protobuf_DescriptorTable"
EFACE_TYPE = "go_eface"
#: The members every protobuf C++ DescriptorTable has had since 3.15 (later members differ by version),
#: and the Go interface value goTypes holds.
TYPE_SOURCE = f"""struct {TABLE_TYPE} {{
    bool is_initialized;
    bool is_eager;
    int32_t size;
    char* descriptor;
    char* filename;
    void* once;
    struct {TABLE_TYPE}** deps;
    int32_t num_deps;
    int32_t num_messages;
    void* schemas;
    void** default_instances;
    uint32_t* offsets;
}};

struct {EFACE_TYPE} {{
    void* type;
    void* data;
}};
"""

Progress = Optional[Callable[[str], None]]
Cancelled = Optional[Callable[[], bool]]


# --------------------------------------------------------------------------- logging / UI


def log(level: str, message: str) -> None:
    writer = {"debug": bn.log_debug, "info": bn.log_info, "warn": bn.log_warn, "error": bn.log_error}[level]
    writer(message, LOGGER_NAME)


def ui_enabled() -> bool:
    check = getattr(bn, "core_ui_enabled", None)
    try:
        return bool(check()) if callable(check) else False
    except Exception:  # a UI probe must never break a command
        return False


def show_message(title: str, text: str, *, error: bool = False, warning: bool = False) -> None:
    if error:
        icon = bn.MessageBoxIcon.ErrorIcon
    elif warning:
        icon = bn.MessageBoxIcon.WarningIcon
    else:
        icon = bn.MessageBoxIcon.InformationIcon
    bn.show_message_box(title, text, bn.MessageBoxButtonSet.OKButtonSet, icon)


def show_report(bv, title: str, markdown: str, plaintext: str) -> None:
    shower = getattr(bv, "show_markdown_report", None) if bv is not None else None
    if callable(shower):
        shower(title, markdown, plaintext)
    else:
        bn.show_markdown_report(title, markdown, plaintext)


# --------------------------------------------------------------------------- view -> core inputs


def view_arch(bv) -> Tuple[int, bool]:
    """``(pointer size, big endian)`` of the view (8 / little endian when unknown)."""
    size = getattr(bv, "address_size", None)
    if size not in (4, 8):
        size = getattr(getattr(bv, "arch", None), "address_size", None)
    if size not in (4, 8):
        size = 8
    return int(size), getattr(bv, "endianness", None) == bn.Endianness.BigEndian


def image_from_view(bv, max_bytes: int = MAX_IMAGE_BYTES) -> MemoryImage:
    """Every readable segment of ``bv`` (the whole view when it has none) as a :class:`MemoryImage`.

    Only the part of a segment the file backs is read; the rest (``.bss``)
    becomes zeros, capped as the file loader caps them
    (:data:`~.core.binfmt.MAX_FILL` per segment, :data:`~.core.binfmt.MAX_TOTAL_FILL`
    in all), so a tiny file that reserves gigabytes does not make the
    analysis allocate and search them.  :func:`image_and_notes_from_view`
    also returns what was left out.
    """
    return image_and_notes_from_view(bv, max_bytes)[0]


def image_and_notes_from_view(bv, max_bytes: int = MAX_IMAGE_BYTES) -> Tuple[MemoryImage, List[str]]:
    """:func:`image_from_view` and the notes on what it left out (segments not read, zero fill not mapped).

    The notes are logged as warnings too; the caller puts them in front of
    the analysis warnings, as :func:`~.core.recover.analyze_file` does with
    its loader notes, so the report says what the search could not see.
    """
    ptrsize, big_endian = view_arch(bv)
    regions: List[Region] = []
    notes: List[str] = []
    total = 0
    fill_left = binfmt.MAX_TOTAL_FILL
    fill_dropped = 0
    spans = [(s.start, s.end, getattr(s, "data_length", s.end - s.start), bool(getattr(s, "readable", True)),
              bool(getattr(s, "writable", False)), bool(getattr(s, "executable", False)))
             for s in (getattr(bv, "segments", None) or [])]
    if not spans:
        spans = [(bv.start, bv.end, bv.end - bv.start, True, True, False)]
    for start, end, data_length, readable, writable, executable in spans:
        length = end - start
        if length <= 0 or not readable:
            continue
        backed = max(0, min(length, int(data_length)))
        fill = min(length - backed, binfmt.MAX_FILL, fill_left)
        if total + backed + fill > max_bytes:
            note = f"the view is larger than {max_bytes:#x} bytes; the segment at {start:#x} is not searched"
            log("warn", note)
            notes.append(note)
            continue
        data = bytes(bv.read(start, backed) or b"") if backed else b""
        if len(data) < backed:
            fill = 0  # the view could not read all of the backed bytes: zeros would stand where data is
        fill_dropped += length - backed - fill
        fill_left -= fill
        total += len(data) + fill
        regions.append(Region(start, data + bytes(fill), "", readable, writable, executable))
    if fill_dropped:
        note = (f"at least {fill_dropped} bytes of zero fill (.bss) not mapped: the fill is capped at "
                f"{binfmt.MAX_FILL} bytes per segment and {binfmt.MAX_TOTAL_FILL} per view")
        log("warn", note)
        notes.append(note)
    return MemoryImage(regions, ptrsize=ptrsize, big_endian=big_endian), notes


def section_hints(bv) -> List[SectionHint]:
    return [SectionHint(str(name), section.start, section.end)
            for name, section in sorted((getattr(bv, "sections", None) or {}).items())]


def _symbol_windows(bv) -> Optional[List[Tuple[int, int]]]:
    """``(start, length)`` windows of at most :data:`SYMBOL_WINDOW` bytes over the view's segments, in address order.

    ``None`` when the segments need more than :data:`MAX_SYMBOL_WINDOWS`
    windows (a crafted header can declare a segment of 2^56 bytes): the
    windows are counted before any is built.
    """
    windows: List[Tuple[int, int]] = []
    spans = sorted((int(s.start), int(s.end)) for s in (getattr(bv, "segments", None) or []))
    if sum(-(-(end - start) // SYMBOL_WINDOW) for start, end in spans if end > start) > MAX_SYMBOL_WINDOWS:
        return None
    for start, end in spans:
        pos = start
        while pos < end:
            length = min(SYMBOL_WINDOW, end - pos)
            windows.append((pos, length))
            pos += length
    return windows


def _all_symbols(bv, getter, cancelled: Cancelled) -> Iterator[Any]:
    """Every symbol of the view, listed one segment window at a time with a cancellation poll per window.

    One unranged ``get_symbols()`` builds the list of every symbol of a large
    program (millions) before the first poll; ranged calls keep each list
    small.  A symbol listed by two windows is given once.  Without segments,
    or when the ranged call is not supported (``TypeError``), the unranged
    list is used; also when the segments span more than
    :data:`MAX_SYMBOL_WINDOWS` windows (logged at warn level).
    """
    windows = _symbol_windows(bv)
    if cancelled is not None and cancelled():
        raise AnalysisCancelled("cancelled while listing symbols")
    if windows is None:
        log("warn", f"the segments span more than {MAX_SYMBOL_WINDOWS} windows of {SYMBOL_WINDOW} bytes; "
                    "listing every symbol at once")
    if windows:
        seen: Set[Tuple[int, str]] = set()
        try:
            for start, length in windows:
                if cancelled is not None and cancelled():
                    raise AnalysisCancelled("cancelled while listing symbols")
                for symbol in getter(start, length) or ():
                    key = (int(symbol.address), str(getattr(symbol, "raw_name", None) or getattr(symbol, "name", "")))
                    if key not in seen:
                        seen.add(key)
                        yield symbol
            return
        except TypeError:
            if seen:
                raise  # not an unsupported call: the windows already worked
    yield from getter() or ()


def symbol_hints(bv, cancelled: Cancelled = None) -> List[SymbolHint]:
    """Symbols that name descriptor data (``descriptor_table_protodef_*``, ``*_rawDesc``, ``fileDescriptor_*``).

    Symbols are listed per segment window (:data:`SYMBOL_WINDOW` bytes) and
    ``cancelled`` is asked before each window and every 4096 symbols (a
    large program has millions).
    """
    getter = getattr(bv, "get_symbols", None)
    if not callable(getter):
        return []
    hints = []
    try:
        for index, symbol in enumerate(_all_symbols(bv, getter, cancelled)):
            if index % 4096 == 0 and cancelled is not None and cancelled():
                raise AnalysisCancelled("cancelled while listing symbols")
            name = str(getattr(symbol, "raw_name", None) or getattr(symbol, "name", ""))
            if symbol_kind(name) is not None:
                hints.append(SymbolHint(name, int(symbol.address)))
    except AnalysisCancelled:
        raise
    except Exception as exc:  # an API difference must not break the analysis
        log("debug", f"could not list symbols: {exc}")
        return []
    return hints


def data_refs(bv) -> Callable[[int], List[int]]:
    """``address -> addresses of data that point at it`` (Binary Ninja's data references)."""
    def refs(address: int) -> List[int]:
        getter = getattr(bv, "get_data_refs", None)
        if not callable(getter):
            return []
        try:
            return list(getter(address, None, MAX_DATA_REFS))
        except Exception:  # analysis without references
            return []
    return refs


# --------------------------------------------------------------------------- results -> view


@dataclass(frozen=True)
class ApplyOptions:
    blobs: bool = True
    tables: bool = True


@dataclass
class ApplySummary:
    blobs_typed: int = 0
    symbols_named: int = 0
    names_kept: int = 0
    comments: int = 0
    tables: int = 0
    instances: int = 0
    vtables: int = 0
    go_tables: int = 0
    types_defined: int = 0
    errors: int = 0
    cancelled: bool = False
    reverted: bool = False

    def rows(self, options: Optional[ApplyOptions] = None) -> List[Tuple[str, str]]:
        on = options or ApplyOptions()
        rows: List[Tuple[str, str]] = []
        if on.blobs:
            rows += [("Descriptor blobs typed", str(self.blobs_typed)), ("Comments added or updated", str(self.comments))]
        if on.tables:
            rows += [("C++ descriptor tables typed", str(self.tables)),
                     ("C++ default instances named", str(self.instances)),
                     ("C++ vtables named", str(self.vtables)),
                     ("Go goTypes tables typed", str(self.go_tables))]
        rows += [("Symbols defined", str(self.symbols_named)),
                 ("Existing names kept", str(self.names_kept)),
                 (f"Errors (see the log; the first {MAX_LOGGED_ERRORS} are listed)", str(self.errors))]
        return rows


class _UndoState:
    reverted = False


@contextmanager
def _undo_group(bv) -> Iterator[_UndoState]:
    """One undo step; an exception inside reverts every change made in it (where the API allows)."""
    state = _UndoState()
    transaction = getattr(bv, "undoable_transaction", None)
    if callable(transaction):
        try:
            with transaction():
                yield state
        except Exception:
            state.reverted = True
            raise
        return
    begin = getattr(bv, "begin_undo_actions", None)
    token = begin() if callable(begin) else None
    try:
        yield state
    except Exception:
        revert = getattr(bv, "revert_undo_actions", None)
        if callable(revert):
            revert(token)
            state.reverted = True
        else:
            _commit(bv, token)
        raise
    _commit(bv, token)


def _commit(bv, token) -> None:
    commit = getattr(bv, "commit_undo_actions", None)
    if callable(commit):
        commit(token)


def merge_comment(existing: Optional[str], line: str) -> str:
    """Replace earlier ``[proto-recover]`` lines of ``existing`` with ``line``; keep everything else."""
    kept = strip_comment(existing)
    return f"{kept}\n{line}" if kept else line


class _Comment:
    """What one labeling run writes at one address: the comment found there and the lines to add."""

    __slots__ = ("existing", "base", "lines", "seen", "more")

    def __init__(self, existing: str) -> None:
        self.existing = existing
        self.base = strip_comment(existing)  # the comment without earlier [proto-recover] lines
        self.lines: List[str] = []
        self.seen: Set[str] = set()
        self.more = 0  # distinct lines past MAX_COMMENT_LINES

    def text(self) -> str:
        lines = list(self.lines)
        if self.more:
            lines.append(plain(f"{COMMENT_PREFIX} and {self.more} more descriptors or entries at this address "
                               "(see the report)"))
        return "\n".join(([self.base] if self.base else []) + lines)


class _Writer:
    """Applies labels and counts what happened; one failing label never stops the others."""

    def __init__(self, bv, summary: ApplySummary, cancelled: Cancelled) -> None:
        self.bv = bv
        self.summary = summary
        self.cancelled = cancelled
        self.named: Dict[str, object] = {}
        #: Per address commented in this run, what is written there once labeling is done (descriptors
        #: inside one compressed stream share the stream's address, so lines are collected, not rewritten).
        self._comments: Dict[int, _Comment] = {}
        #: Default instances and vtables labeled in this run (tables can list the same instances).
        self.instances_done: Set[int] = set()
        self.vtables_done: Set[int] = set()
        #: Descriptor addresses typed and named in this run (descriptors inside one compressed stream share
        #: the stream's address: it is typed and named once and counted once).
        self.typed_done: Set[int] = set()
        self.named_done: Set[int] = set()

    def check(self) -> None:
        if self.cancelled is not None and self.cancelled():
            raise AnalysisCancelled("cancelled while applying")

    def error(self, text: str) -> None:
        self.summary.errors += 1
        if self.summary.errors <= MAX_LOGGED_ERRORS:
            log("warn", text)
        elif self.summary.errors == MAX_LOGGED_ERRORS + 1:
            log("warn", f"more errors follow; only the first {MAX_LOGGED_ERRORS} are logged")

    def symbol(self, address: int, name: str) -> None:
        name = plain(name)  # names come from the binary: no control characters, no megabytes
        try:
            existing = self.bv.get_symbol_at(address)
            if existing is not None:
                if existing.name != name:
                    self.summary.names_kept += 1
                return
            self.bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, address, name))
            self.summary.symbols_named += 1
        except Exception as exc:
            self.error(f"could not name {address:#x} {name!r}: {exc}")

    def comment(self, address: int, line: str) -> None:
        """Add ``line`` to the [proto-recover] lines this run writes at ``address`` (earlier runs' lines go).

        The comment is read once per address and written by :meth:`flush_comments`;
        past :data:`MAX_COMMENT_LINES` lines at one address the others are counted.
        """
        line = plain(line)  # one line: a newline from the binary would start a line Remove Comments keeps
        record = self._comments.get(address)
        if record is None:
            try:
                existing = self.bv.get_comment_at(address) or ""
            except Exception as exc:
                self.error(f"could not comment {address:#x}: {exc}")
                return
            record = self._comments[address] = _Comment(existing)
        if line in record.seen:
            return
        record.seen.add(line)
        if len(record.lines) < MAX_COMMENT_LINES:
            record.lines.append(line)
        else:
            record.more += 1

    def flush_comments(self) -> None:
        """Write the comments collected by :meth:`comment`: each address once, and only where the text changes."""
        for index, (address, record) in enumerate(self._comments.items()):
            if index % _FLUSH_POLL == 0:
                self.check()
            merged = record.text()
            if merged == record.existing:
                continue
            try:
                self.bv.set_comment_at(address, merged)
                self.summary.comments += 1
            except Exception as exc:
                self.error(f"could not comment {address:#x}: {exc}")
        self._comments = {}

    def data_var(self, address: int, type_obj, what: str) -> bool:
        if type_obj is None:
            return False
        try:
            existing = self.bv.get_data_var_at(address)
            if existing is not None and not getattr(existing, "auto_discovered", True) and \
                    str(existing.type) != str(type_obj):
                return False  # the user typed this data differently
            self.bv.define_user_data_var(address, type_obj)
            return True
        except Exception as exc:
            self.error(f"could not type {what} at {address:#x}: {exc}")
            return False

    def named_type(self, name: str):
        if name not in self.named:
            try:
                self.named[name] = self.bv.parse_type_string(f"struct {name}")[0]
            except Exception:
                self.named[name] = None
        return self.named[name]

    def define_types(self) -> None:
        try:
            parsed = self.bv.parse_types_from_string(TYPE_SOURCE)
            for name, type_obj in dict(getattr(parsed, "types", None) or {}).items():
                self.bv.define_user_type(name, type_obj)
                self.summary.types_defined += 1
        except Exception as exc:
            self.error(f"could not define the descriptor table types: {exc}")


def _apply_blob(writer: _Writer, item: RecoveredFile) -> None:
    for copy in item.copies:
        writer.check()
        if copy.address not in writer.typed_done:  # another descriptor of the same stream typed it already
            writer.typed_done.add(copy.address)
            if copy.compressed:
                ok = writer.data_var(copy.address, bn.Type.array(bn.Type.int(1, False), copy.stream_size),
                                     "the compressed descriptor")
            else:
                ok = writer.data_var(copy.address, bn.Type.array(bn.Type.char(), copy.size), "the descriptor")
            if ok:
                writer.summary.blobs_typed += 1
        if copy.address not in writer.named_done:  # (the name this run gave it is no existing name kept)
            writer.named_done.add(copy.address)
            writer.symbol(copy.address, item.label if copy is item.found else f"{item.label}.copy_{copy.address:x}")
        writer.comment(copy.address, blob_comment(item))


def _apply_tables(writer: _Writer, item: RecoveredFile, ptrsize: int) -> None:
    for table in item.cpp_tables:
        writer.check()
        legacy = table.table.layout != LAYOUT_3_15
        # the struct type describes the current member order: an older table is named and commented, not typed
        if not legacy and writer.data_var(table.table.address, writer.named_type(TABLE_TYPE), "the descriptor table"):
            writer.summary.tables += 1
        writer.symbol(table.table.address, table.symbol)
        writer.comment(table.table.address, f"{COMMENT_PREFIX} DescriptorTable of {item.name} "
                                            f"({table.table.num_messages} messages"
                                            + (f", protobuf {table.table.layout} to 3.14 layout)" if legacy else ")"))
        for count, instance in enumerate(table.instances):
            if count and count % _FLUSH_POLL == 0:  # a table can list millions of instances
                writer.check()
            if instance.address in writer.instances_done:  # another table lists the same instance
                continue
            writer.instances_done.add(instance.address)
            ns, _sep, cls = instance.cpp_class.rpartition("::")
            name = f"{ns}::_{cls}_default_instance_" if ns else f"_{cls}_default_instance_"
            writer.symbol(instance.address, name)
            writer.comment(instance.address, f"{COMMENT_PREFIX} default instance of {instance.message} "
                                             f"(C++ {instance.cpp_class})")
            writer.summary.instances += 1
            if instance.rtti and instance.vtable is not None and instance.vtable not in writer.vtables_done:
                writer.vtables_done.add(instance.vtable)
                writer.symbol(instance.vtable - 2 * ptrsize, f"vtable for {instance.cpp_class}")
                writer.summary.vtables += 1
    match = item.go_types
    if match is not None:
        writer.check()
        eface = writer.named_type(EFACE_TYPE)
        array_type = bn.Type.array(eface, len(match.entries)) if eface is not None else None
        if writer.data_var(match.array, array_type, "the goTypes array"):
            writer.summary.go_tables += 1
        writer.symbol(match.header, item.go_types_label)
        writer.symbol(match.array, f"{item.go_types_label}_array")
        writer.comment(match.header, f"{COMMENT_PREFIX} goTypes of {item.name} ({len(match.entries)} types)")
        for index, (entry, _rtype, _data) in enumerate(match.entries):
            if index and index % _FLUSH_POLL == 0:
                writer.check()
            writer.comment(match.array + 2 * ptrsize * index, f"{COMMENT_PREFIX} goTypes[{index}]: {entry.name} "
                                                             f"({entry.kind})")


# --------------------------------------------------------------------------- stored summary (view metadata)


def _query_metadata(bv, key: str) -> Any:
    """``bv.query_metadata(key)``, or ``None`` when the view has no such entry or cannot say."""
    getter = getattr(bv, "query_metadata", None)
    if not callable(getter):
        return None
    try:
        return getter(key)
    except Exception:  # KeyError when the entry is absent; any other failure counts as absent too
        return None


def _current_state(value: Any) -> bool:
    """Whether ``value`` is a summary this version can read (its format, version 1 to the current one)."""
    if not isinstance(value, dict) or value.get("format") != METADATA_FORMAT:
        return False
    version = value.get("version")
    return isinstance(version, int) and not isinstance(version, bool) and 1 <= version <= METADATA_VERSION


def _legacy_state(value: Any) -> Optional[Dict[str, Any]]:
    """An entry of :data:`LEGACY_METADATA_KEY` as a current summary (``None`` if it is not one the plugin wrote)."""
    if not isinstance(value, dict) or "format" in value or "version" in value:
        return None
    files = value.get("files")
    if not isinstance(files, int) or isinstance(files, bool) or not isinstance(value.get("descriptors"), list):
        return None
    return {"format": METADATA_FORMAT, "version": METADATA_VERSION, **value}


def stored_state(bv) -> Optional[Dict[str, Any]]:
    """The summary the last labeling run stored, or ``None`` (nothing stored, unreadable, or a newer format).

    A summary that earlier builds stored under :data:`LEGACY_METADATA_KEY` is
    returned in the current form when :data:`METADATA_KEY` holds nothing; the
    view is not changed (:func:`migrate_state` moves it).
    """
    value = _query_metadata(bv, METADATA_KEY)
    if _current_state(value):
        return value
    if value is None:
        return _legacy_state(_query_metadata(bv, LEGACY_METADATA_KEY))
    return None


def migrate_state(bv) -> bool:
    """Carry a summary stored under :data:`LEGACY_METADATA_KEY` over to :data:`METADATA_KEY`, then drop the old entry.

    An entry already under the current key is newer and is kept as it is; a
    legacy entry that does not look like one the plugin wrote is left alone.
    Returns whether an entry was carried over or dropped.  Failures are
    logged, never raised: the summary is a convenience for scripts.
    """
    legacy = _legacy_state(_query_metadata(bv, LEGACY_METADATA_KEY))
    if legacy is None:
        return False
    try:
        if _query_metadata(bv, METADATA_KEY) is None:
            bv.store_metadata(METADATA_KEY, legacy)
        bv.remove_metadata(LEGACY_METADATA_KEY)
    except Exception as exc:
        log("debug", f"could not move the stored summary to {METADATA_KEY}: {exc}")
        return False
    log("info", f"moved the summary stored under {LEGACY_METADATA_KEY!r} to {METADATA_KEY!r}")
    return True


def apply_recovery(bv, recovery: Recovery, options: ApplyOptions = ApplyOptions(), *, progress: Progress = None,
                   cancelled: Cancelled = None, store: bool = True) -> ApplySummary:
    """Type, name and comment the descriptors (and their tables) in one undo step.

    Existing symbols are kept (only unnamed addresses get names), data the
    user typed differently is left alone and only ``[proto-recover]``
    comment lines are replaced.  Cancelling reverts every change of the run
    where the API allows.  ``store`` keeps a summary of ``recovery`` in the
    view's metadata (off for a single descriptor decoded by hand), after
    carrying a summary of an earlier build over (:func:`migrate_state`).
    """
    summary = ApplySummary()
    writer = _Writer(bv, summary, cancelled)
    ptrsize, _big = view_arch(bv)
    state = _UndoState()
    try:
        with _undo_group(bv) as state:
            try:
                if options.tables and any(f.cpp_tables or f.go_types for f in recovery.files):
                    writer.define_types()
                for index, item in enumerate(recovery.files):
                    if progress is not None and index % 32 == 0:
                        progress(f"Labeling descriptors ({index}/{len(recovery.files)})")
                    if options.blobs:
                        _apply_blob(writer, item)
                    if options.tables:
                        _apply_tables(writer, item, ptrsize)
                writer.flush_comments()  # in the same undo step: cancelling here reverts the run too
            except AnalysisCancelled:
                summary.cancelled = True
                raise
    except AnalysisCancelled:
        summary.reverted = state.reverted
        log("warn", "cancelled while labeling; every change of this run was undone" if summary.reverted else
            "cancelled while labeling; the changes made so far are kept (use Undo to revert them)")
        return summary
    if store:
        migrate_state(bv)
        try:
            bv.store_metadata(METADATA_KEY, metadata_summary(recovery))
        except Exception as exc:
            log("debug", f"could not store metadata: {exc}")
    return summary


def remove_comments(bv, *, progress: Progress = None, cancelled: Cancelled = None) -> int:
    """Remove every ``[proto-recover]`` comment line (view and function comments) in one undo step.

    ``cancelled`` is asked before the comments are listed and every
    :data:`_FLUSH_POLL` addresses (cancelling reverts the run where the API
    allows); ``progress`` hears how far the address comments are.
    """
    count = 0
    with _undo_group(bv):
        if cancelled is not None and cancelled():
            raise AnalysisCancelled("cancelled while removing comments")
        comments = dict(getattr(bv, "address_comments", None) or {})
        for index, (addr, text) in enumerate(comments.items()):
            if index and index % _FLUSH_POLL == 0:
                if cancelled is not None and cancelled():
                    raise AnalysisCancelled("cancelled while removing comments")
                if progress is not None:
                    progress(f"Removing comments ({index}/{len(comments)} addresses)")
            if COMMENT_PREFIX in (text or ""):
                stripped = strip_comment(text)
                if stripped != text:
                    bv.set_comment_at(addr, stripped)
                    count += 1
        functions = list(getattr(bv, "functions", None) or [])
        for index, func in enumerate(functions):
            if index % 2048 == 0:
                if cancelled is not None and cancelled():
                    raise AnalysisCancelled("cancelled while removing comments")
                if progress is not None and index:
                    progress(f"Removing comments ({index}/{len(functions)} functions)")
            for addr, text in dict(getattr(func, "comments", None) or {}).items():
                if COMMENT_PREFIX in (text or ""):
                    stripped = strip_comment(text)
                    if stripped != text:
                        func.set_comment_at(addr, stripped)
                        count += 1
    return count
