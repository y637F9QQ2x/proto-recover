"""C++ protobuf: the names protoc's C++ generator uses and the tables it emits next to a descriptor.

For every ``.proto`` file the generated ``.pb.cc`` defines

* ``descriptor_table_protodef_<id>``: the serialized descriptor;
* ``descriptor_table_<id>``: a ``DescriptorTable`` whose layout is the same
  from protobuf 3.12 to 36 in its first twelve members (``bool
  is_initialized; bool is_eager; int size; const char* descriptor; const
  char* filename; once; deps; int num_deps; int num_messages; schemas;
  default instances; offsets``);
* one default instance per message, in the order of the generator's
  flattened message list (nested messages before their parent, map entry
  messages included).  Protobuf 36 calls the array ``file_message_globals``
  and the objects ``<Class>_globals_``; with the default build options the
  default instance still starts each object.

``<id>`` is the file name with every character that is not a letter or digit
replaced by ``_`` and its hex code (``foo/bar.proto`` -> ``foo_2fbar_2eproto``).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple

from .descriptor import is_map_entry, iter_messages
from .image import MemoryImage
from .message import Message

__all__ = [
    "MAX_INSTANCE_LABELS", "InstanceLabel", "TableMatch", "class_names", "demangle", "filename_identifier",
    "find_tables", "instance_labels", "itanium_name", "namespace", "protodef_symbol", "table_symbol", "typeinfo_name",
    "vtable_of",
]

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
    return "".join(c if c.isascii() and c.isalnum() else f"_{ord(c):x}" for c in name)


def protodef_symbol(name: str) -> str:
    return f"descriptor_table_protodef_{filename_identifier(name)}"


def table_symbol(name: str) -> str:
    return f"descriptor_table_{filename_identifier(name)}"


def namespace(package: str) -> str:
    """The C++ namespace of a package (components that are C++ keywords get a trailing ``_``)."""
    return "::".join(_resolve_keyword(p) for p in package.split(".")) if package else ""


def class_names(file: Message) -> List[Tuple[str, str]]:
    """``(proto full name, C++ class name)`` of every message in generator order (map entries ``_DoNotUse``)."""
    package = str(file.get("package", ""))
    names = []
    for full, message, _parent in iter_messages(file, order="post"):
        relative = full[len(package) + 1:] if package else full
        cls = _resolve_keyword(relative.replace(".", "_"))
        if is_map_entry(message):
            cls += "_DoNotUse"
        names.append((full, cls))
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


def _layout(image: MemoryImage, ref: int, blob: int, size: int, name: bytes) -> Optional[TableMatch]:
    p = image.ptrsize
    table = ref - 8
    if image.read_pointer(ref) != blob or image.read_int(table + 4, 4) != size:
        return None
    filename = image.read_pointer(ref + p)
    if filename is None or image.read_cstring(filename, len(name) + 1) != name:
        return None
    deps = image.read_pointer(table + 8 + 3 * p)
    num_deps = image.read_int(table + 8 + 4 * p, 4)
    num_messages = image.read_int(table + 12 + 4 * p, 4)
    instances = image.read_pointer(table + 16 + 5 * p)
    if deps is None or num_deps is None or num_messages is None or instances is None:
        return None
    if not 0 <= num_deps <= MAX_DEPS or not 0 <= num_messages <= MAX_MESSAGES:
        return None
    return TableMatch(table, size, blob, filename, num_deps, num_messages, deps, instances)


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


def vtable_of(image: MemoryImage, instance: int) -> Optional[int]:
    """The vtable address point an object starts with, when it looks like one (``None`` otherwise)."""
    vptr = image.read_pointer(instance)
    if not vptr:
        return None
    region = image.region_at(vptr)
    if region is None or region.executable:
        return None
    first = image.read_pointer(vptr)
    code = [r for r in image.regions if r.executable]
    if code and (first is None or not any(r.start <= first < r.end for r in code)):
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


def instance_labels(image: MemoryImage, file: Message, table: TableMatch) -> List[InstanceLabel]:
    """Name the default instances a table lists.

    The array holds one pointer per message in the generator's order; that
    only holds when the table's message count equals the file's, so nothing
    is named otherwise.  Where an object has a vtable with RTTI, the RTTI
    name decides which message it is (and an object whose RTTI names a class
    of another file is left alone).
    """
    classes = class_names(file)
    if table.num_messages != len(classes) or not classes:
        return []
    package = str(file.get("package", ""))
    ns = namespace(package)
    by_class = {cls: full for full, cls in classes}
    labels = []
    for index, (full, cls) in enumerate(classes):
        pointer = image.read_pointer(table.instances + index * image.ptrsize)
        if not pointer or not image.contains(pointer):
            continue
        vtable = vtable_of(image, pointer)
        rtti = demangle(typeinfo_name(image, vtable) or "") if vtable is not None else None
        if rtti is not None:
            prefix = ns + "::" if ns else ""
            rtti_class = rtti[len(prefix):] if rtti.startswith(prefix) else None
            if rtti_class not in by_class:
                continue
            full, cls = by_class[rtti_class], rtti_class
        labels.append(InstanceLabel(pointer, full, f"{ns}::{cls}" if ns else cls, vtable, rtti is not None))
    return labels
