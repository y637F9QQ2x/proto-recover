"""C++ protobuf: the names protoc's C++ generator uses and the tables it emits next to a descriptor.

For every ``.proto`` file the generated ``.pb.cc`` defines

* ``descriptor_table_protodef_<id>``: the serialized descriptor;
* ``descriptor_table_<id>``: a ``DescriptorTable``.  From protobuf 3.15 to 36
  its first twelve members are the same (``bool is_initialized; bool
  is_eager; int size; const char* descriptor; const char* filename; once;
  deps; int num_deps; int num_messages; schemas; default instances;
  offsets``).  Protobuf 3.12 to 3.14 order them ``bool is_initialized; bool
  is_eager; const char* descriptor; const char* filename; int size; once;
  init_default_instances; deps; int num_sccs; int num_deps; schemas;
  default instances; offsets; file_level_metadata; int num_messages``
  (:data:`LAYOUT_3_12`).  Older releases (``bool* is_initialized`` first)
  are not recognized;
* one default instance per message, in the order of the generator's
  flattened message list (nested messages before their parent, map entry
  messages included).  Protobuf 36 calls the array ``file_message_globals``
  and the objects ``<Class>_globals_``; with the default build options the
  default instance still starts each object.

``<id>`` is the file name with every byte of its UTF-8 encoding that is not an
ASCII letter or digit replaced by ``_`` and its hex code (``foo/bar.proto`` ->
``foo_2fbar_2eproto``, ``é`` -> ``_c3_a9``).
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .descriptor import is_map_entry
from .image import MemoryImage
from .message import Message

__all__ = [
    "LAYOUT_3_12", "LAYOUT_3_15", "MAX_INSTANCE_LABELS", "TICK_EVERY", "CodeRanges", "InstanceLabel", "TableMatch",
    "class_names", "demangle",
    "filename_identifier", "find_tables", "instance_labels", "itanium_name", "namespace", "protodef_symbol",
    "table_symbol", "typeinfo_name", "vtable_of",
]

#: The ``DescriptorTable`` member orders :class:`TableMatch` tells apart (by the first release that has each).
LAYOUT_3_15 = "3.15"
LAYOUT_3_12 = "3.12"
MAX_DEPS = 100_000
MAX_MESSAGES = 1_000_000
#: Pointer-aligned copies of a descriptor's address checked as possible DescriptorTable members.
MAX_POINTERS = 256
#: Default instances named across one analysis (tables that list the same array are named once).
MAX_INSTANCE_LABELS = 2_000_000
#: C++ keywords; protoc appends ``_`` to a namespace or class name that is one.
CPP_KEYWORDS = frozenset({
    "NULL", "alignas", "alignof", "and", "and_eq", "asm", "assert", "auto", "bitand", "bitor", "bool", "break", "case",
    "catch", "char", "char8_t", "char16_t", "char32_t", "class", "compl", "concept", "const", "consteval", "constexpr",
    "constinit", "const_cast", "continue", "co_await", "co_return", "co_yield", "decltype", "default", "delete", "do",
    "double", "dynamic_cast", "else", "enum", "explicit", "export", "extern", "false", "float", "for", "friend",
    "goto", "if", "inline", "int", "long", "mutable", "namespace", "new", "noexcept", "not", "not_eq", "nullptr",
    "operator", "or", "or_eq", "private", "protected", "public", "register", "reinterpret_cast", "requires", "return",
    "short", "signed", "sizeof", "static", "static_assert", "static_cast", "struct", "switch", "template", "this",
    "thread_local", "throw", "true", "try", "typedef", "typeid", "typename", "union", "unsigned", "using", "virtual",
    "void", "volatile", "wchar_t", "while", "xor", "xor_eq",
})


def _resolve_keyword(name: str) -> str:
    return name + "_" if name in CPP_KEYWORDS else name


def filename_identifier(name: str) -> str:
    """protoc's ``FilenameIdentifier``: it walks the bytes of the UTF-8 name, not its characters."""
    return "".join(chr(b) if chr(b).isascii() and chr(b).isalnum() else f"_{b:x}"
                   for b in name.encode("utf-8", "surrogatepass"))


def protodef_symbol(name: str) -> str:
    return f"descriptor_table_protodef_{filename_identifier(name)}"


def table_symbol(name: str) -> str:
    return f"descriptor_table_{filename_identifier(name)}"


def namespace(package: str) -> str:
    """The C++ namespace of a package (components that are C++ keywords get a trailing ``_``)."""
    return "::".join(_resolve_keyword(p) for p in package.split(".")) if package else ""


def class_names(file: Message) -> List[Tuple[str, str]]:
    """``(proto full name, C++ class name)`` of every message in generator order (map entries ``_DoNotUse``).

    The class name is built as protoc's ``ClassName`` builds it: the parent's
    class name (already keyword-resolved, so ``delete`` gives ``delete_``),
    ``_``, the message name, ``_DoNotUse`` for a map entry, and the whole
    resolved as a keyword once more.
    """
    names: List[Tuple[str, str]] = []

    def walk(messages: Sequence[Message], scope: str, parent: Optional[str]) -> None:
        for message in messages:
            raw = str(message.get("name", ""))
            full = f"{scope}.{raw}" if scope else raw
            cls = (parent + "_" if parent is not None else "") + raw.replace(".", "_")
            if is_map_entry(message):
                cls += "_DoNotUse"
            cls = _resolve_keyword(cls)
            walk(list(message.messages("nested_type")), full, cls)  # nested messages first (post-order)
            names.append((full, cls))

    walk(list(file.messages("message_type")), str(file.get("package", "")), None)
    return names


def itanium_name(package: str, cls: str) -> str:
    """The Itanium C++ ABI type name of ``package``'s class ``cls`` (as RTTI stores it)."""
    parts = [_resolve_keyword(p) for p in package.split(".") if p] + [cls]
    if len(parts) == 1:
        return f"{len(cls)}{cls}"
    return "N" + "".join(f"{len(p)}{p}" for p in parts) + "E"


def demangle(name: str) -> Optional[str]:
    """``a::b::C`` from an Itanium type name ``N1a1b1CE`` or ``1C`` (other forms give ``None``)."""
    text = name.lstrip("*")
    nested = text.startswith("N") and text.endswith("E")
    body = text[1:-1] if nested else text
    parts = []
    pos = 0
    while pos < len(body):
        start = pos
        while pos < len(body) and body[pos] in "0123456789":  # ASCII only: str.isdigit() accepts "²"
            pos += 1
        if pos == start or pos - start > 9:  # no length, or longer than any name can be
            return None
        length = int(body[start:pos])
        if length == 0 or pos + length > len(body):
            return None
        parts.append(body[pos:pos + length])
        pos += length
    if not parts or (not nested and len(parts) != 1):
        return None
    return "::".join(parts)


@dataclass(frozen=True)
class TableMatch:
    """A ``DescriptorTable`` that points at a recovered descriptor."""

    address: int
    size: int
    descriptor: int
    filename: int
    num_deps: int
    num_messages: int
    deps: int
    instances: int
    #: The member order of the table (:data:`LAYOUT_3_15` or :data:`LAYOUT_3_12`).
    layout: str = LAYOUT_3_15


def _layout(image: MemoryImage, ref: int, blob: int, size: int, name: bytes) -> Optional[TableMatch]:
    """The table whose ``descriptor`` member is at ``ref``.

    The member is 8 bytes in for :data:`LAYOUT_3_15` (after two bools and an
    ``int``) and one pointer in for :data:`LAYOUT_3_12` (after two bools,
    padded to pointer alignment): the same offset on 64-bit targets, 4 on
    32-bit ones.  The 3.12 members then sit at ``filename`` 2p, ``size`` 3p,
    ``once`` 4p, ``init_default_instances`` 5p, ``deps`` 6p, ``num_sccs`` 7p,
    ``num_deps`` 7p+4, ``schemas`` 7p+8, default instances 8p+8, ``offsets``
    9p+8, ``file_level_metadata`` 10p+8 and ``num_messages`` 11p+8.
    """
    p = image.ptrsize
    if image.read_pointer(ref) != blob:
        return None
    if image.read_int(ref - 4, 4) == size:
        layout = LAYOUT_3_15
        table = ref - 8
        deps_at, num_deps_at, num_messages_at, instances_at = 8 + 3 * p, 8 + 4 * p, 12 + 4 * p, 16 + 5 * p
    elif image.read_int(ref + 2 * p, 4) == size:
        layout = LAYOUT_3_12
        table = ref - p
        deps_at, num_deps_at, num_messages_at, instances_at = 6 * p, 7 * p + 4, 11 * p + 8, 8 * p + 8
    else:
        return None
    filename = image.read_pointer(ref + p)
    if filename is None or image.read_cstring(filename, len(name) + 1) != name:
        return None
    deps = image.read_pointer(table + deps_at)
    num_deps = image.read_int(table + num_deps_at, 4)
    num_messages = image.read_int(table + num_messages_at, 4)
    instances = image.read_pointer(table + instances_at)
    if deps is None or num_deps is None or num_messages is None or instances is None:
        return None
    if not 0 <= num_deps <= MAX_DEPS or not 0 <= num_messages <= MAX_MESSAGES:
        return None
    return TableMatch(table, size, blob, filename, num_deps, num_messages, deps, instances, layout)


def find_tables(image: MemoryImage, blob: int, size: int, name: str, refs: Iterable[int] = (), *,
                pointers: Optional[Iterable[int]] = None) -> List[TableMatch]:
    """``DescriptorTable`` objects whose ``descriptor`` member points at the blob at ``blob``.

    ``refs`` adds addresses known to hold a pointer to the blob (data
    references from the disassembler); pointer-aligned copies of the address
    anywhere in the image are always checked: ``pointers`` lists them when
    they were already found (:meth:`MemoryImage.pointer_index`), else the
    image is searched.
    """
    encoded = name.encode("utf-8")
    seen = set()
    matches = []
    found = list(pointers) if pointers is not None else list(image.find_pointers(blob, limit=MAX_POINTERS))
    for ref in list(refs) + found:
        if ref in seen:
            continue
        seen.add(ref)
        match = _layout(image, ref, blob, size, encoded)
        if match is not None:
            matches.append(match)
    return matches


class CodeRanges:
    """The executable regions of an image as sorted bounds: one membership test is a binary search."""

    __slots__ = ("starts", "ends")

    def __init__(self, image: MemoryImage) -> None:
        code = [r for r in image.regions if r.executable]  # the image keeps its regions sorted and disjoint
        self.starts = [r.start for r in code]
        self.ends = [r.end for r in code]

    def __bool__(self) -> bool:
        return bool(self.starts)

    def __contains__(self, address: object) -> bool:
        if not isinstance(address, int):
            return False
        index = bisect.bisect_right(self.starts, address) - 1
        return index >= 0 and address < self.ends[index]


def vtable_of(image: MemoryImage, instance: int, code: Optional[CodeRanges] = None) -> Optional[int]:
    """The vtable address point an object starts with, when it looks like one (``None`` otherwise).

    ``code`` is :class:`CodeRanges` of ``image`` when the caller has it (it
    is built otherwise, which walks every region).
    """
    vptr = image.read_pointer(instance)
    if not vptr:
        return None
    region = image.region_at(vptr)
    if region is None or region.executable:
        return None
    first = image.read_pointer(vptr)
    if code is None:
        code = CodeRanges(image)
    if code and (first is None or first not in code):
        return None
    return vptr


def typeinfo_name(image: MemoryImage, vptr: int) -> Optional[str]:
    """The Itanium RTTI name of the class whose vtable address point is ``vptr`` (``None`` without RTTI)."""
    p = image.ptrsize
    typeinfo = image.read_pointer(vptr - p)
    if not typeinfo:
        return None
    name_pointer = image.read_pointer(typeinfo + p)
    if not name_pointer:
        return None
    raw = image.read_cstring(name_pointer, 1024)
    if not raw:
        return None
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    return text if text.isprintable() else None


@dataclass(frozen=True)
class InstanceLabel:
    """The default instance of ``message`` (C++ ``cpp_class``) at ``address``; ``rtti`` when RTTI confirmed it."""

    address: int
    message: str
    cpp_class: str
    vtable: Optional[int]
    rtti: bool


#: Instances named between two calls of :func:`instance_labels`' ``tick``.
TICK_EVERY = 4096


def instance_labels(image: MemoryImage, file: Message, table: TableMatch,
                    tick: Optional[Callable[[], None]] = None) -> List[InstanceLabel]:
    """Name the default instances a table lists.

    The array holds one pointer per message in the generator's order; that
    only holds when the table's message count equals the file's, so nothing
    is named otherwise.  Where an object has a vtable with RTTI, the RTTI
    name decides which message it is (and an object whose RTTI names a class
    of another file is left alone).  The executable regions are listed once
    per call and each distinct object is read once (crafted tables point
    every entry at one object); ``tick`` (a cancellation poll that may
    raise) is called every :data:`TICK_EVERY` instances.
    """
    classes = class_names(file)
    if table.num_messages != len(classes) or not classes:
        return []
    package = str(file.get("package", ""))
    ns = namespace(package)
    by_class = {cls: full for full, cls in classes}
    code = CodeRanges(image)
    seen: Dict[int, Tuple[Optional[int], Optional[str]]] = {}  # object -> (vtable, RTTI class)
    labels = []
    for index, (full, cls) in enumerate(classes):
        if tick is not None and index and index % TICK_EVERY == 0:
            tick()
        pointer = image.read_pointer(table.instances + index * image.ptrsize)
        if not pointer or not image.contains(pointer):
            continue
        known = seen.get(pointer)
        if known is None:
            vtable = vtable_of(image, pointer, code)
            known = seen[pointer] = (vtable, demangle(typeinfo_name(image, vtable) or "")
                                     if vtable is not None else None)
        vtable, rtti = known
        if rtti is not None:
            prefix = ns + "::" if ns else ""
            rtti_class = rtti[len(prefix):] if rtti.startswith(prefix) else None
            if rtti_class not in by_class:
                continue
            full, cls = by_class[rtti_class], rtti_class
        labels.append(InstanceLabel(pointer, full, f"{ns}::{cls}" if ns else cls, vtable, rtti is not None))
    return labels
