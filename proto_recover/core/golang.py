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

Files with the same table shape (often one message each) have tables that
fit each other's layout.  Such a tie is settled by the Go type names: each
element's type descriptor (``abi.Type``) names its type through ``str``, an
``int32`` offset from ``moduledata.types`` at ``4 * ptrsize + 8``, to a name
record (a flags byte, the length as a varint since Go 1.17 or two bytes big
endian before, then the bytes).  A message's pointer type and an enum's named
type both store ``*<go package name>.<GoName>``.  Where ``moduledata.types``
starts is found once per analysis from the name record of a table that
matched without a tie (or, for layouts with two or more own messages and
enums, from the tied candidates themselves).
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
    "MAX_BASE_SEARCHES", "MAX_GO_TYPES_ELEMENTS", "MAX_TIED", "GoTypeEntry", "GoTypesBudget", "GoTypesMatch",
    "GoTypesState", "go_camel_case", "go_import_path", "go_package_name", "go_sanitized", "go_type_names",
    "go_types_layout", "go_types_var", "legacy_var", "match_go_types", "match_go_types_explained", "raw_desc_var",
]

#: Most goTypes array elements the searches of one analysis check (crafted data can offer thousands of
#: candidate arrays for a layout of thousands of elements: the product would take hours).
MAX_GO_TYPES_ELEMENTS = 1 << 21
#: Elements an array check covers between two cancellation polls.
_TICK_ELEMENTS = 4096
#: Distinct backing arrays that fit one table shape kept to choose from by their Go type names; past these the
#: shape stays ambiguous.
MAX_TIED = 256
#: Searches of the image for a Go type name record (to find ``moduledata.types``) one analysis makes at most.
MAX_BASE_SEARCHES = 32
#: Places one name record search keeps.
_MAX_NAME_HITS = 8
#: Longest Go type name compared.
_MAX_NAME = 1024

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


def go_package_name(file: Message) -> str:
    """The Go package name protoc-gen-go gives ``file`` (``""`` without ``option go_package``).

    That is the name after ``;`` in the option, else the last element of the
    import path, sanitized.
    """
    options = file.get("options")
    value = options.get("go_package", "") if isinstance(options, Message) else ""
    if not isinstance(value, str) or raw_text(value) is not None:
        return ""
    path, _sep, name = value.partition(";")
    if name:
        return go_sanitized(name)
    base = path.rstrip("/").rsplit("/", 1)[-1]
    return go_sanitized(base) if base else ""


def go_camel_case(name: str) -> str:
    """protoc-gen-go's ``GoCamelCase`` of a name relative to its package (``Outer.inner_msg`` -> ``Outer_InnerMsg``)."""
    out = []
    i = 0
    while i < len(name):
        c = name[i]
        following = name[i + 1] if i + 1 < len(name) else ""
        if c == "." and following.isascii() and following.islower():
            pass  # "." before a lower case letter is dropped
        elif c == ".":
            out.append("_")
        elif c == "_" and (i == 0 or name[i - 1] == "."):
            out.append("X")
        elif c == "_" and following.isascii() and following.islower():
            pass  # "_" before a lower case letter starts a word
        elif c.isascii() and c.isdigit():
            out.append(c)
        else:
            out.append(c.upper() if c.isascii() and c.islower() else c)
            while i + 1 < len(name) and name[i + 1].isascii() and name[i + 1].islower():
                i += 1
                out.append(name[i])
        i += 1
    return "".join(out)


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


def go_type_names(file: Message, layout: Sequence["GoTypeEntry"]) -> Tuple[Optional[str], ...]:
    """The Go type name (``<package name>.<GoName>``) of each element of ``layout`` that ``file`` declares.

    Map entries and other files' types (whose Go package is not known here)
    give ``None``; so does every element when ``file`` has no ``go_package``.
    """
    package = go_package_name(file)
    proto_package = str(file.get("package", ""))
    prefix = proto_package + "." if proto_package else ""
    names: List[Optional[str]] = []
    for entry in layout:
        if not package or entry.kind not in (ENUM, MESSAGE) or not entry.name.startswith(prefix):
            names.append(None)
            continue
        names.append(f"{package}.{go_camel_case(entry.name[len(prefix):])}")
    return tuple(names)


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
    #: Several tables fit the layout and the Go type names of this one's elements chose it.
    chosen_by_names: bool = False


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


class _Search:
    """What fits one table shape: verified arrays (with their first header), how many headers each has, the rest."""

    __slots__ = ("capped", "headers", "overflow", "unverified", "unverified_count", "verified")

    def __init__(self) -> None:
        self.verified: List[Tuple[int, int]] = []  # (first header, array), one per distinct array
        self.headers: Dict[int, int] = {}  # verified array -> headers that point at it
        self.overflow = False  # more than MAX_TIED verified arrays
        self.unverified: Optional[Tuple[int, int]] = None
        self.unverified_count = 0
        self.capped = False

    def winner(self) -> _Fits:
        """The one fitting slice (see :func:`_fits`), or ``None``."""
        if self.capped:
            return None
        if self.verified:
            if len(self.verified) == 1 and not self.overflow and self.headers[self.verified[0][1]] == 1:
                return self.verified[0][0], self.verified[0][1], True
            return None
        if self.unverified_count == 1 and self.unverified is not None:
            return self.unverified[0], self.unverified[1], False
        return None

    def fitting(self) -> int:
        """How many slices fit (verified ones when there are any)."""
        if self.verified:
            return sum(self.headers.values())
        return self.unverified_count


def _search(image: MemoryImage, shape: Tuple[int, ...], tick: Optional[Callable[[], None]] = None,
            budget: Optional[GoTypesBudget] = None) -> _Search:
    """Every slice ``(pointer, n, n)`` in writable memory whose array fits ``shape`` (see :func:`_fits`).

    Up to :data:`MAX_TIED` verified arrays are kept, so a tie can be settled
    by the Go type names; past that the search stops.
    """
    found = _Search()
    if budget is not None and budget.capped:
        found.capped = True
        return found
    p = image.ptrsize
    needle = image.pack_pointer(len(shape)) * 2
    verdicts: Dict[int, Optional[bool]] = {}  # array -> None (does not fit) or its kinds flag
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
                            found.capped = True
                            return found
                        verdicts[array] = None if checked is None else checked[1]
                    kinds = verdicts[array]
                    if kinds is True:
                        if array in found.headers:
                            found.headers[array] += 1
                        elif len(found.verified) >= MAX_TIED:
                            found.overflow = True
                            return found
                        else:
                            found.verified.append((header, array))
                            found.headers[array] = 1
                    elif kinds is False:
                        found.unverified_count += 1
                        if found.unverified is None:
                            found.unverified = (header, array)
            pos = find(region.data, needle, pos + 1, tick=tick)
    return found


def _fits(image: MemoryImage, shape: Tuple[int, ...], tick: Optional[Callable[[], None]] = None,
          budget: Optional[GoTypesBudget] = None) -> _Fits:
    """The one ``(header, array, kinds)`` of a slice ``(pointer, n, n)`` in writable memory whose array fits ``shape``.

    Every header is a candidate of its own, but the array check runs once
    per distinct array (crafted data can point thousands of headers at one
    array) and no per-element data is kept.  Candidates whose type
    descriptors have the expected Go kinds (verified) win over the others;
    ``None`` when no candidate fits or the answer is ambiguous.  ``tick`` is
    called for every candidate header and between search windows.  Once
    ``budget`` runs out the search stops and the answer is ``None`` too.
    """
    return _search(image, shape, tick, budget).winner()


class GoTypesState:
    """What the goTypes matches of one analysis share besides the cache: each shape's candidates and the types base.

    ``types_base`` is where ``moduledata.types`` starts once found (the Go
    type names are read relative to it); ``anchors`` are tables that matched
    without a tie, from which it is found.
    """

    def __init__(self) -> None:
        self.searches: Dict[Tuple[int, ...], _Search] = {}
        self.types_base: Optional[int] = None
        self.base_searches_left = MAX_BASE_SEARCHES
        self.anchors: List[Tuple[Tuple[int, ...], Tuple[Optional[str], ...]]] = []  # (type pointers, names)


def _names_at(image: MemoryImage, address: int) -> List[bytes]:
    """The bytes of the Go name record at ``address`` read both ways: varint length (Go 1.17 and later) and two
    bytes big endian (before); the caller compares each."""
    region = image.region_at(address)
    if region is None:
        return []
    offset = address - region.start
    data = region.data
    out = []
    # Go 1.17 and later: flags, varint length, bytes
    length = 0
    shift = 0
    pos = offset + 1
    while pos < len(data) and shift <= 14:
        byte = data[pos]
        length |= (byte & 0x7F) << shift
        pos += 1
        shift += 7
        if not byte & 0x80:
            if length <= _MAX_NAME and pos + length <= len(data):
                out.append(bytes(data[pos:pos + length]))
            break
    # before Go 1.17: flags, two bytes big endian, bytes
    if offset + 3 <= len(data):
        length = int.from_bytes(data[offset + 1:offset + 3], "big")
        if length <= _MAX_NAME and offset + 3 + length <= len(data):
            out.append(bytes(data[offset + 3:offset + 3 + length]))
    return out


def _type_name_matches(image: MemoryImage, base: int, rtype: int, expected: bytes) -> bool:
    """Whether the type descriptor at ``rtype`` names ``expected`` (``*pkg.Name``) relative to ``base``."""
    off = image.read_int(rtype + 4 * image.ptrsize + 8, 4)
    if off is None:
        return False
    return expected in _names_at(image, base + off)


def _charge(budget: GoTypesBudget, count: int) -> bool:
    """Charge ``count`` name checks; ``False`` (and the budget capped) when they do not fit."""
    if count > budget.left:
        budget.left = 0
        budget.capped = True
        return False
    budget.left -= count
    return True


def _expected(names: Sequence[Optional[str]]) -> List[Tuple[int, bytes]]:
    return [(index, ("*" + name).encode("utf-8")) for index, name in enumerate(names) if name]


def _all_match(image: MemoryImage, base: int, rtypes: Sequence[int], wanted: Sequence[Tuple[int, bytes]]) -> bool:
    return all(_type_name_matches(image, base, rtypes[index], name) for index, name in wanted)


def _records(image: MemoryImage, name: bytes, state: GoTypesState,
             tick: Optional[Callable[[], None]]) -> Optional[List[int]]:
    """Addresses of name records that hold ``name`` (at most :data:`_MAX_NAME_HITS`).

    ``None`` when the analysis has no searches left (:data:`MAX_BASE_SEARCHES`).
    """
    if state.base_searches_left <= 0:
        return None
    state.base_searches_left -= 1
    hits: List[int] = []
    for region in image.regions:
        pos = find(region.data, name, tick=tick)
        while pos >= 0 and len(hits) < _MAX_NAME_HITS:
            for start in (pos - 2, pos - 3):  # one length byte (varint), or two (either encoding)
                if start >= 0 and name in _names_at(image, region.start + start):
                    hits.append(region.start + start)
            pos = find(region.data, name, pos + 1, tick=tick)
    return hits[:_MAX_NAME_HITS]


def _bases(image: MemoryImage, rtypes: Sequence[int], wanted: Sequence[Tuple[int, bytes]], records: Sequence[int],
           budget: GoTypesBudget) -> Set[int]:
    """The ``moduledata.types`` values, one per record of the first wanted name, under which all wanted names match."""
    first, _name = wanted[0]
    off = image.read_int(rtypes[first] + 4 * image.ptrsize + 8, 4)
    bases = set()
    if off is None:
        return bases
    for record in records:
        if not _charge(budget, len(wanted)):
            return set()
        if _all_match(image, record - off, rtypes, wanted):
            bases.add(record - off)
    return bases


def _one_base(bases: Set[int]) -> Optional[int]:
    """The base ``bases`` agree on, or ``None``.

    A name record of the older encoding whose length is under 256 also
    reads as a newer record one byte later (``00 <length>``); the two bases
    then differ by one and read every name the same, so the lower is taken.
    """
    if bases and max(bases) - min(bases) <= 1:
        return min(bases)
    return None


def _rtypes(image: MemoryImage, array: int, count: int) -> List[int]:
    p = image.ptrsize
    return [image.read_pointer(array + 2 * p * index) or 0 for index in range(count)]


def _types_base(image: MemoryImage, state: GoTypesState, tick: Optional[Callable[[], None]],
                budget: GoTypesBudget) -> Optional[int]:
    """Where ``moduledata.types`` starts, from the anchors (tables matched without a tie), once found."""
    while state.types_base is None and state.anchors and not budget.capped:
        rtypes, names = state.anchors.pop(0)
        wanted = _expected(names)
        records = _records(image, wanted[0][1], state, tick)
        if records is None:
            break
        state.types_base = _one_base(_bases(image, rtypes, wanted, records, budget))
    return state.types_base


def _choose(image: MemoryImage, search: _Search, names: Sequence[Optional[str]], count: int, state: GoTypesState,
            tick: Optional[Callable[[], None]], budget: GoTypesBudget) -> Tuple[Optional[Tuple[int, int]], bool]:
    """The one tied candidate whose element type names are ``names`` (or ``None``), and whether the goTypes
    element budget stopped the name checks before they could settle the tie.

    Every element with a name must match; exactly one candidate may.  A
    candidate whose array has several headers cannot be chosen (the
    variable is not known).
    """
    wanted = _expected(names)
    if not wanted or search.overflow or len(search.verified) < 2:
        return None, False
    candidates = [(header, array, _rtypes(image, array, count)) for header, array in search.verified]
    base = _types_base(image, state, tick, budget)
    chosen: List[Tuple[int, int]] = []
    if base is not None:
        for header, array, rtypes in candidates:
            if not _charge(budget, len(wanted)):
                return None, True
            if _all_match(image, base, rtypes, wanted):
                chosen.append((header, array))
    elif budget.capped:  # the base was not found because the budget ran out
        return None, True
    elif len(wanted) >= 2:  # each candidate offers its own base; with two names a wrong one fails
        records = _records(image, wanted[0][1], state, tick)
        if records is None:
            return None, False
        found_bases: Set[int] = set()
        for header, array, rtypes in candidates:
            bases = _bases(image, rtypes, wanted, records, budget)
            if budget.capped:
                return None, True
            if bases:
                chosen.append((header, array))
                found_bases |= bases
        if len(chosen) == 1:
            state.types_base = _one_base(found_bases)
    if len(chosen) != 1 or search.headers[chosen[0][1]] != 1:
        return None, False
    return chosen[0], False


def match_go_types(image: MemoryImage, layout: Sequence[GoTypeEntry],
                   cache: Optional[Dict[Tuple[int, ...], _Fits]] = None, *,
                   should_cancel: Optional[Callable[[], bool]] = None,
                   budget: Optional[GoTypesBudget] = None, names: Optional[Sequence[Optional[str]]] = None,
                   state: Optional[GoTypesState] = None) -> Optional[GoTypesMatch]:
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
    :class:`~.errors.AnalysisCancelled`.  With ``names``
    (:func:`go_type_names`) and ``state`` (one :class:`GoTypesState` shared
    like the cache), a tie between several verified tables is settled by the
    Go type names of their elements.
    """
    return match_go_types_explained(image, layout, cache, should_cancel=should_cancel, budget=budget, names=names,
                                    state=state)[0]


def match_go_types_explained(image: MemoryImage, layout: Sequence[GoTypeEntry],
                             cache: Optional[Dict[Tuple[int, ...], _Fits]] = None, *,
                             should_cancel: Optional[Callable[[], bool]] = None,
                             budget: Optional[GoTypesBudget] = None, names: Optional[Sequence[Optional[str]]] = None,
                             state: Optional[GoTypesState] = None) -> Tuple[Optional[GoTypesMatch], str]:
    """:func:`match_go_types` and, when it finds nothing for a layout with types, why (``""`` otherwise).

    The reason is ``"no table fits"``, ``"ambiguous: N tables fit"`` (``at
    least N`` when the search stopped at :data:`MAX_TIED`), or that the
    element budget was spent (before the search, or before the Go type names
    could settle a tie).
    """
    if not layout or not any(e.kind != MAP_ENTRY for e in layout):
        return None, ""
    shape = _shape(layout)
    if cache is None:
        cache = {}
    if state is None:
        state = GoTypesState()
    if budget is None:
        budget = GoTypesBudget()
    tick = cancel_poll(should_cancel)
    search = state.searches.get(shape)
    if search is None and shape not in cache:
        search = state.searches[shape] = _search(image, shape, tick, budget)
        cache[shape] = search.winner()
    winner = cache[shape]
    chosen = False
    if winner is None and search is not None and names is not None:
        picked, spent = _choose(image, search, names, len(shape), state, tick, budget)
        if picked is not None:
            winner = (picked[0], picked[1], True)
            chosen = True
        elif spent:
            return None, "not settled: the goTypes element budget was spent"
    if winner is None:
        return None, _miss(search)
    header, array, kinds = winner
    checked = _check(image, array, shape)
    if checked is None:  # the image does not change, so this does not happen
        return None, "no table fits"
    pairs, _kinds = checked
    entries = tuple((entry, rtype, value) for entry, (rtype, value) in zip(layout, pairs))
    if not chosen and kinds and names is not None and any(names) and len(state.anchors) < MAX_BASE_SEARCHES:
        state.anchors.append((tuple(rtype for rtype, _value in pairs), tuple(names)))
    return GoTypesMatch(header, array, entries, kinds, chosen), ""


def _miss(search: Optional[_Search]) -> str:
    if search is None:  # the shape was decided by a cache filled without this state: no candidates to count
        return "no single table fits"
    if search.capped:
        return "not searched: the goTypes element budget was spent"
    fitting = search.fitting()
    if fitting > 1 or search.overflow:
        return f"ambiguous: {'at least ' if search.overflow else ''}{fitting} tables fit"
    return "no table fits"
