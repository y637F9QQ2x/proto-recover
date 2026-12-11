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
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .descriptor import is_map_entry
from .image import MemoryImage, Region
from .message import Message

__all__ = [
    "GoTypeEntry", "GoTypesMatch", "go_import_path", "go_sanitized", "go_types_layout", "go_types_var",
    "legacy_var", "match_go_types", "raw_desc_var",
]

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
    """The Go import path of ``option go_package`` (empty when the option is absent)."""
    options = file.get("options")
    value = options.get("go_package", "") if isinstance(options, Message) else ""
    return str(value).split(";", 1)[0]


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
_Fits = Dict[Tuple[int, int], Tuple[List[Tuple[int, int]], bool]]


def _shape(layout: Sequence[GoTypeEntry]) -> Tuple[int, ...]:
    return tuple(_NIL if e.kind == MAP_ENTRY else _ENUM if e.kind in (ENUM, DEPENDENCY_ENUM) else _POINTER
                 for e in layout)


def _check(image: MemoryImage, array: int, shape: Sequence[int]) -> Optional[Tuple[List[Tuple[int, int]], bool]]:
    """``((type, data) per element, Go kinds as expected)`` when the array at ``array`` fits ``shape``."""
    p = image.ptrsize
    data = image.read(array, 2 * p * len(shape))
    if data is None:
        return None
    pairs = []
    kinds = True
    order = "big" if image.big_endian else "little"
    for index, element in enumerate(shape):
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


def _fits(image: MemoryImage, shape: Tuple[int, ...]) -> _Fits:
    """Every ``(header, array)`` of a slice ``(pointer, n, n)`` in writable memory whose array fits ``shape``."""
    p = image.ptrsize
    needle = image.pack_pointer(len(shape)) * 2
    fits: _Fits = {}
    for region in image.regions:
        if not region.writable:
            continue
        pos = region.data.find(needle, p)
        while pos >= 0:
            header = region.start + pos - p
            if header % p == 0:
                array = image.read_pointer(header)
                if array and image.contains(array):
                    checked = _check(image, array, shape)
                    if checked is not None:
                        fits[(header, array)] = checked
            pos = region.data.find(needle, pos + 1)
    return fits


def match_go_types(image: MemoryImage, layout: Sequence[GoTypeEntry],
                   cache: Optional[Dict[Tuple[int, ...], _Fits]] = None) -> Optional[GoTypesMatch]:
    """Find the goTypes slice for ``layout`` through its ``(pointer, len, cap)`` header.

    Every candidate header must point at a backing array whose elements fit
    the layout (nil or non-nil data per element kind, type pointers into
    read-only data).  Returns the single fitting slice (preferring one whose
    type descriptors also have the expected Go kinds), else ``None``.
    ``cache`` (an empty dict to start with, then passed to every call on the
    same image) keeps what fits each table shape: the many files of a large
    program that have tables of the same shape are then checked once.
    """
    if not layout or not any(e.kind != MAP_ENTRY for e in layout):
        return None
    shape = _shape(layout)
    if cache is None:
        cache = {}
    if shape not in cache:
        cache[shape] = _fits(image, shape)
    candidates = cache[shape]
    if not candidates:
        return None
    verified = {key: value for key, value in candidates.items() if value[1]}
    pool = verified or candidates
    if len(pool) != 1:
        return None
    (header, array), (pairs, kinds) = next(iter(pool.items()))
    entries = tuple((entry, rtype, value) for entry, (rtype, value) in zip(layout, pairs))
    return GoTypesMatch(header, array, entries, kinds)
