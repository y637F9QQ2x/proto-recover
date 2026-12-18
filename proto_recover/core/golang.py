"""Go protobuf: the names protoc-gen-go uses and the ``goTypes`` table that pairs descriptors with Go types.

protoc-gen-go (google.golang.org/protobuf) emits, per ``.proto`` file,
``file_<path>_rawDesc`` (the descriptor; a ``[]byte`` variable in older
versions, a string constant since v1.36) and ``file_<path>_goTypes``, a
``[]any`` whose elements are typed zero values: ``(Enum)(0)`` for each enum,
``(*Message)(nil)`` for each message, ``nil`` for map entry messages, then
one element per enum or message of another file that the declarations use.
The declarations come in protobuf-go's "flattened" order: the top-level ones
first, then, walking the messages in pre-order, each message's nested ones.
golang/protobuf v1 instead registered a gzipped descriptor in
``fileDescriptor_<first 8 bytes of the SHA-256 of the path>``.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

from .descriptor import is_map_entry
from .errors import cancel_poll
from .image import MemoryImage, Region, find
from .message import Message, raw_text

__all__ = [
    "MAX_GO_TYPES_ELEMENTS", "GoTypeEntry", "GoTypesBudget", "GoTypesMatch", "go_import_path", "go_sanitized",
    "go_types_layout", "go_types_var", "legacy_var", "match_go_types", "raw_desc_var",
]

#: Most goTypes array elements the searches of one analysis check (crafted data can offer thousands of
#: candidate arrays for a layout of thousands of elements: the product would take hours).
MAX_GO_TYPES_ELEMENTS = 1 << 21
#: Elements an array check covers between two cancellation polls.
_TICK_ELEMENTS = 4096

_KEYWORDS = frozenset({"break", "case", "chan", "const", "continue", "default", "defer", "else", "fallthrough", "for",
                       "func", "go", "goto", "if", "import", "interface", "map", "package", "range", "return",
                       "select", "struct", "switch", "type", "var"})
#: Go ``reflect.Kind`` values of the types goTypes holds: a named int32 (enum) and a pointer (*Message).
_KIND_INT32 = 5
_KIND_POINTER = 22

ENUM = "enum"
MESSAGE = "message"
MAP_ENTRY = "map entry"
DEPENDENCY_ENUM = "dependency enum"
DEPENDENCY_MESSAGE = "dependency message"


def go_sanitized(text: str) -> str:
    """protoc-gen-go's identifier sanitizing: non letters/digits become ``_``; ``_`` is prefixed when needed."""
    clean = "".join(c if c.isalpha() or c.isdecimal() else "_" for c in text)
    if clean in _KEYWORDS or not clean or not clean[0].isalpha():
        clean = "_" + clean
    return clean


def raw_desc_var(name: str) -> str:
    return f"file_{go_sanitized(name)}_rawDesc"


def go_types_var(name: str) -> str:
    return f"file_{go_sanitized(name)}_goTypes"


def legacy_var(name: str) -> str:
    return "fileDescriptor_" + hashlib.sha256(name.encode("utf-8")).hexdigest()[:16]


def go_import_path(file: Message) -> str:
    """The Go import path of ``option go_package`` (empty when the option is absent or not valid UTF-8)."""
    options = file.get("options")
    value = options.get("go_package", "") if isinstance(options, Message) else ""
    if not isinstance(value, str) or raw_text(value) is not None:  # no Go import path holds such bytes
        return ""
    return value.split(";", 1)[0]


@dataclass(frozen=True)
class GoTypeEntry:
    kind: str
    name: str


def _join(scope: str, name: str) -> str:
    return f"{scope}.{name}" if scope else name


def _flattened(file: Message) -> Tuple[List[Tuple[str, Message]], List[Tuple[str, Message]], List[Tuple[str, Message]]]:
    """``(enums, messages, extensions)`` with full names in protobuf-go's flattened order."""
    package = str(file.get("package", ""))
    enums = [(_join(package, str(e.get("name", ""))), e) for e in file.messages("enum_type")]
    messages = [(_join(package, str(m.get("name", ""))), m) for m in file.messages("message_type")]
    extensions = [(_join(package, str(x.get("name", ""))), x) for x in file.messages("extension")]

    def walk(items: List[Tuple[str, Message]]) -> None:
        for full, message in items:
            enums.extend((_join(full, str(e.get("name", ""))), e) for e in message.messages("enum_type"))
            nested = [(_join(full, str(n.get("name", ""))), n) for n in message.messages("nested_type")]
            messages.extend(nested)
            extensions.extend((_join(full, str(x.get("name", ""))), x) for x in message.messages("extension"))
            walk(nested)

    walk(list(messages))
    return enums, messages, extensions


def go_types_layout(file: Message) -> Tuple[GoTypeEntry, ...]:
    """The goTypes elements protoc-gen-go generates for ``file``, in order."""
    enums, messages, extensions = _flattened(file)
    entries = [GoTypeEntry(ENUM, full) for full, _e in enums]
    entries += [GoTypeEntry(MAP_ENTRY if is_map_entry(m) else MESSAGE, full) for full, m in messages]
    seen: Set[str] = {e.name for e in entries}

    def use(type_name: object, enum: bool) -> None:
        if not isinstance(type_name, str) or not type_name:
            return
        target = type_name.lstrip(".")
        if target not in seen:
            seen.add(target)
            entries.append(GoTypeEntry(DEPENDENCY_ENUM if enum else DEPENDENCY_MESSAGE, target))

    def use_field(field: Message) -> None:
        if (field.get("options") or Message("FieldOptions")).get("weak"):
            return
        if field.get("type") in (11, 10, 14) or (field.get("type") is None and field.has("type_name")):
            use(field.get("type_name"), field.get("type") == 14)

    for _full, message in messages:
        for field in message.messages("field"):
            use_field(field)
    for _full, extension in extensions:
        use(extension.get("extendee"), False)
    for _full, extension in extensions:
        use_field(extension)
    for service in file.messages("service"):
        for method in service.messages("method"):
            use(method.get("input_type"), False)
    for service in file.messages("service"):
        for method in service.messages("method"):
            use(method.get("output_type"), False)
    return tuple(entries)


class GoTypesBudget:
    """The goTypes array elements the searches of one analysis may still check.

    One budget is shared by every :func:`match_go_types` call of an analysis.
    ``capped`` tells that a search stopped because the budget ran out.
    """

    __slots__ = ("capped", "left", "total")

    def __init__(self, total: Optional[int] = None) -> None:
        self.total = MAX_GO_TYPES_ELEMENTS if total is None else max(0, total)
        self.left = self.total
        self.capped = False

    @property
    def used(self) -> int:
        return self.total - self.left


@dataclass(frozen=True)
class GoTypesMatch:
    """The goTypes slice of one file: its header (the variable), backing array and ``(entry, type, data)``."""

    header: int
    array: int
    entries: Tuple[Tuple[GoTypeEntry, int, int], ...]
    kinds_checked: bool


def _readonly_data(region: Optional[Region]) -> bool:
    return region is not None and not region.writable and not region.executable


def _kind(image: MemoryImage, rtype: int) -> Optional[int]:
    value = image.read_uint(rtype + 2 * image.ptrsize + 7, 1)
    return None if value is None else value & 0x1F


#: What an element's check depends on: nothing (map entry), a named int32 (enum) or a pointer (message).
_NIL, _ENUM, _POINTER = 0, 1, 2
#: The single slice that fits a shape, ``(header, array, Go kinds as expected)``, or ``None`` (none or several).
_Fits = Optional[Tuple[int, int, bool]]


def _shape(layout: Sequence[GoTypeEntry]) -> Tuple[int, ...]:
    return tuple(_NIL if e.kind == MAP_ENTRY else _ENUM if e.kind in (ENUM, DEPENDENCY_ENUM) else _POINTER
                 for e in layout)


def _check(image: MemoryImage, array: int, shape: Sequence[int], tick: Optional[Callable[[], None]] = None,
           budget: Optional[GoTypesBudget] = None) -> Optional[Tuple[List[Tuple[int, int]], bool]]:
    """``((type, data) per element, Go kinds as expected)`` when the array at ``array`` fits ``shape``.

    ``budget`` is charged one per element examined; when it runs out the
    check fails and the budget is marked capped.  ``tick`` (a cancellation
    poll that may raise) is called every :data:`_TICK_ELEMENTS` elements.
    """
    p = image.ptrsize
    size = 2 * p * len(shape)
    region = image.region_at(array)
    if region is None or array + size > region.end:
        return None
    offset = array - region.start
    data = memoryview(region.data)[offset:offset + size]  # no copy: crafted data offers thousands of arrays
    room = len(shape) if budget is None else min(len(shape), budget.left)
    pairs = []
    kinds = True
    order = "big" if image.big_endian else "little"
    examined = 0
    try:
        for index, element in enumerate(shape):
            if index >= room:
                if budget is not None:
                    budget.capped = True
                return None
            examined = index + 1
            if tick is not None and index and not index % _TICK_ELEMENTS:
                tick()
            rtype = int.from_bytes(data[2 * p * index:2 * p * index + p], order)
            value = int.from_bytes(data[2 * p * index + p:2 * p * (index + 1)], order)
            if element == _NIL:
                if rtype or value:
                    return None
            else:
                if not rtype or not _readonly_data(image.region_at(rtype)):
                    return None
                enum = element == _ENUM
                if enum != bool(value) or (value and not image.contains(value)):
                    return None
                kind = _kind(image, rtype)
                kinds = kinds and kind == (_KIND_INT32 if enum else _KIND_POINTER)
            pairs.append((rtype, value))
        return pairs, kinds
    finally:
        if budget is not None:
            budget.left -= examined


def _fits(image: MemoryImage, shape: Tuple[int, ...], tick: Optional[Callable[[], None]] = None,
          budget: Optional[GoTypesBudget] = None) -> _Fits:
    """The one ``(header, array, kinds)`` of a slice ``(pointer, n, n)`` in writable memory whose array fits ``shape``.

    Every header is a candidate of its own, but the array check runs once
    per distinct array (crafted data can point thousands of headers at one
    array) and no per-element data is kept.  Candidates whose type
    descriptors have the expected Go kinds (verified) win over the others;
    ``None`` when no candidate fits or the answer is ambiguous (the search
    stops at a second verified candidate, which settles that).  ``tick`` is
    called for every candidate header and between search windows.  Once
    ``budget`` runs out the search stops and the answer is ``None`` too.
    """
    if budget is not None and budget.capped:
        return None
    p = image.ptrsize
    needle = image.pack_pointer(len(shape)) * 2
    verdicts: Dict[int, Optional[bool]] = {}  # array -> None (does not fit) or its kinds flag
    verified: Optional[Tuple[int, int]] = None
    verified_count = 0
    unverified: Optional[Tuple[int, int]] = None
    unverified_count = 0
    for region in image.regions:
        if not region.writable:
            continue
        pos = find(region.data, needle, p, tick=tick)
        while pos >= 0:
            if tick is not None:
                tick()
            header = region.start + pos - p
            if header % p == 0:
                array = image.read_pointer(header)
                if array and image.contains(array):
                    if array not in verdicts:
                        checked = _check(image, array, shape, tick, budget)
                        if budget is not None and budget.capped:
                            return None
                        verdicts[array] = None if checked is None else checked[1]
                    kinds = verdicts[array]
                    if kinds is True:
                        verified_count += 1
                        if verified_count > 1:
                            return None  # two verified slices: ambiguous whatever else fits
                        verified = (header, array)
                    elif kinds is False:
                        unverified_count += 1
                        if unverified is None:
                            unverified = (header, array)
            pos = find(region.data, needle, pos + 1, tick=tick)
    if verified is not None:
        return verified[0], verified[1], True
    if unverified_count == 1 and unverified is not None:
        return unverified[0], unverified[1], False
    return None


def match_go_types(image: MemoryImage, layout: Sequence[GoTypeEntry],
                   cache: Optional[Dict[Tuple[int, ...], _Fits]] = None, *,
                   should_cancel: Optional[Callable[[], bool]] = None,
                   budget: Optional[GoTypesBudget] = None) -> Optional[GoTypesMatch]:
    """Find the goTypes slice for ``layout`` through its ``(pointer, len, cap)`` header.

    Every candidate header must point at a backing array whose elements fit
    the layout (nil or non-nil data per element kind, type pointers into
    read-only data).  Returns the single fitting slice (preferring one whose
    type descriptors also have the expected Go kinds), else ``None``.
    ``cache`` (an empty dict to start with, then passed to every call on the
    same image) keeps what fits each table shape: the many files of a large
    program that have tables of the same shape are then checked once.
    ``budget`` (shared by the calls of one analysis; a fresh one of
    :data:`MAX_GO_TYPES_ELEMENTS` when not given) bounds the array elements
    the search checks: past it the answer is ``None`` and ``budget.capped``
    is set.  ``should_cancel`` is asked during the search (per candidate,
    between windows and within long arrays) and stops it with
    :class:`~.errors.AnalysisCancelled`.
    """
    if not layout or not any(e.kind != MAP_ENTRY for e in layout):
        return None
    shape = _shape(layout)
    if cache is None:
        cache = {}
    if shape not in cache:
        cache[shape] = _fits(image, shape, cancel_poll(should_cancel),
                             budget if budget is not None else GoTypesBudget())
    winner = cache[shape]
    if winner is None:
        return None
    header, array, kinds = winner
    checked = _check(image, array, shape)
    if checked is None:  # the image does not change, so this does not happen
        return None
    pairs, _kinds = checked
    entries = tuple((entry, rtype, value) for entry, (rtype, value) in zip(layout, pairs))
    return GoTypesMatch(header, array, entries, kinds)
