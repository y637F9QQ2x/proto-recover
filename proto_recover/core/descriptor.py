"""Serialized ``FileDescriptorProto`` blobs: reading them out of memory and describing their contents.

A blob found in a binary has no length prefix of its own (a C++ table, a Go
slice or a Python bytes constant knows it, the bytes do not), so
:func:`read_file_descriptor` finds where it ends: every serializer writes the
fields in field-number order and ``name`` (field 1) first, so the blob ends at
the first byte that is not a well-formed, plausible, in-order
``FileDescriptorProto`` field.  This is also where the next blob starts when
several are laid out back to back (the C++ ``protodesc_cold`` section).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Dict, Iterator, List, NamedTuple, Optional, Tuple

from . import schema
from .errors import ParseError
from .message import Budget, Message, decode_message, decode_value, store, wire_type_ok
from .wire import EGROUP, LEN, SGROUP, iter_fields, read_field, read_tag

__all__ = [
    "CONTENT_FIELDS", "FILE_TYPE", "MAX_BLOB", "MAX_NAME", "NAME_LOAD_BASE", "NAME_LOAD_PER_BYTE", "SYNTAXES",
    "FileBlob", "NameLoad", "check_file", "default_json_name", "edition_label", "file_counts", "file_syntax",
    "is_identifier", "is_map_entry", "iter_enums", "iter_messages", "name_load", "parse_descriptor_set",
    "read_file_descriptor", "scan_file_descriptor", "well_known",
]

FILE_TYPE = "FileDescriptorProto"
#: Largest blob accepted (descriptor.proto itself is about 10 KiB).
MAX_BLOB = 64 << 20
#: Longest file name accepted.
MAX_NAME = 4096
#: The full names of a file's elements (what the name tables store and the printer builds) may hold at most
#: this many characters per byte of the blob, plus :data:`NAME_LOAD_BASE`.  Real descriptors stay far below
#: (a field's own record takes room); a crafted blob whose thousands of fields sit under one huge name would
#: otherwise turn kilobytes into gigabytes.
NAME_LOAD_PER_BYTE = 64
NAME_LOAD_BASE = 1 << 16
SYNTAXES = ("proto2", "proto3", "editions")
#: ``Edition.EDITION_2024``, the first edition with ``import option`` (``option_dependency``).
EDITION_2024 = 1001
#: A scanned blob must have at least one of these besides its name.
CONTENT_FIELDS = ("package", "dependency", "message_type", "enum_type", "service", "extension", "syntax", "edition")
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_DOTTED = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\Z")
_EDITION_LABELS = MappingProxyType({1000: "2023", 1001: "2024", 1002: "2026", 9999: "UNSTABLE"})


@dataclass(frozen=True)
class FileBlob:
    """A decoded blob: ``data[start:end]`` is the serialized ``FileDescriptorProto``.

    ``exact`` is true when the length came from outside the blob (a
    descriptor set, a decompressed stream, a length prefix) rather than from
    the end-of-blob scan.
    """

    start: int
    end: int
    file: Message
    exact: bool
    warnings: Tuple[str, ...] = ()

    @property
    def size(self) -> int:
        return self.end - self.start

    @property
    def name(self) -> str:
        return self.file.get("name", "")


def is_identifier(text: Any) -> bool:
    return isinstance(text, str) and _IDENT.match(text) is not None


def _printable(text: str) -> bool:
    return not any(ord(c) < 0x20 or ord(c) == 0x7F for c in text)


def _plausible_name(name: Any) -> bool:
    return isinstance(name, str) and 0 < len(name) <= MAX_NAME and _printable(name)


def _plausible(field: str, values: List[Any], file: Message) -> bool:
    """Scan-time check of one top-level field against the fields read before it (``file``).

    An implausible value ends the blob before it: the bytes after a blob
    with no length of its own (a string that follows it, say) must not
    read as more of the blob.  The checks follow what protoc writes:
    import indexes point into ``dependency`` (field 3, read before 10 and
    11), ``edition`` is set only for an editions file (``syntax``, field
    12, comes first) and option imports exist from edition 2024 on.
    """
    value = values[0] if values else None
    if field in ("public_dependency", "weak_dependency"):
        count = len(file.list("dependency"))
        return all(isinstance(v, int) and 0 <= v < count for v in values)
    if field == "edition":
        return file.get("syntax") == "editions"
    if field == "option_dependency":
        edition = file.get("edition")
        if file.get("syntax") != "editions" or not isinstance(edition, int) or edition < EDITION_2024:
            return False
    if field in ("name", "dependency", "option_dependency"):
        return all(_plausible_name(v) for v in values)
    if field == "package":  # the length first: the pattern must not run over megabytes
        return value == "" or (len(value) <= MAX_NAME and bool(_DOTTED.match(value)))
    if field == "syntax":
        return value in SYNTAXES
    if field in ("message_type", "enum_type", "service", "extension"):
        return all(is_identifier(v.get("name")) for v in values)
    return True


def check_file(file: Message, *, scan: bool) -> Tuple[List[str], List[str]]:
    """``(problems, warnings)`` about a decoded ``FileDescriptorProto``.

    A blob with problems is rejected; a blob must contain more than its
    name.  ``scan`` (no external length) is strict: what is only a warning
    for an exact blob is a problem there.
    """
    problems: List[str] = []
    warnings: List[str] = []
    soft = problems if scan else warnings
    name = file.get("name")
    if not isinstance(name, str) or not name:
        problems.append("it has no file name")
    elif not _plausible_name(name):
        problems.append("its file name is implausible")
    syntax = file.get("syntax", "")
    if syntax not in ("",) + SYNTAXES:
        soft.append(f"unknown syntax {_short(syntax)} (read as proto2)")
    elif syntax == "editions" and not file.has("edition"):
        soft.append("an editions file without an edition")
    package = file.get("package", "")
    if package and (len(package) > MAX_NAME or not _DOTTED.match(package)):
        soft.append(f"invalid package name {_short(package)}")
    for kind in ("dependency", "option_dependency"):
        bad = [value for value in file.list(kind) if not _plausible_name(value)]
        if bad:  # one entry per kind: a crafted file can list millions
            soft.append(f"implausible {kind.replace('_', ' ')} names ({len(bad)}), such as {_short(bad[0])}")
    for kind in ("message_type", "enum_type", "service", "extension"):
        count, first = 0, None
        for item in file.messages(kind):
            if not is_identifier(item.get("name")):
                if not count:
                    first = item.get("name")
                count += 1
        label = kind.replace("_", " ")
        if count == 1:
            soft.append(f"invalid {label} name {_short(first)}")
        elif count:  # one entry per kind, as above
            soft.append(f"invalid {label} names ({count}), such as {_short(first)}")
    if not problems and not any(file.has(key) for key in CONTENT_FIELDS):
        problems.append("it has nothing but a name")
    if not problems:
        size = max(0, file.end - file.start)
        load = name_load(file)
        if load.chars > NAME_LOAD_PER_BYTE * size + NAME_LOAD_BASE:
            problems.append(f"its full names would take {load.chars} characters, implausibly many for {size} bytes")
    return problems, warnings


def _short(value: Any, limit: int = 80) -> str:
    """``repr`` of a value from the blob, cut to ``limit`` characters (a name can be megabytes long)."""
    text = repr(value)
    return text if len(text) <= limit else text[:limit] + "..."


class NameLoad(NamedTuple):
    """The full names a file defines: their characters in all (every package prefix included) and their count."""

    chars: int
    symbols: int


def _joined(scope: int, name: str) -> int:
    """The length of ``scope.name`` for a scope of length ``scope`` (just ``name`` at the top)."""
    return scope + 1 + len(name) if scope else len(name)


def name_load(file: Message) -> NameLoad:
    """What indexing ``file`` costs: the full names :class:`~.registry.Registry` would build, measured without
    building them (the same names the printer joins while it writes the file)."""
    chars = symbols = 0
    package = str(file.get("package", ""))
    if package:
        prefix = -1
        for part in package.split("."):
            prefix += len(part) + 1
            chars += prefix
            symbols += 1

    def enum(scope: int, node: Message) -> None:
        nonlocal chars, symbols
        chars += _joined(scope, str(node.get("name", "")))
        symbols += 1
        for value in node.messages("value"):  # enum values are siblings of their enum
            chars += _joined(scope, str(value.get("name", "")))
            symbols += 1

    def leaves(scope: int, nodes: Iterator[Message]) -> None:
        nonlocal chars, symbols
        for node in nodes:
            chars += _joined(scope, str(node.get("name", "")))
            symbols += 1

    top = len(package)
    for node in file.messages("enum_type"):
        enum(top, node)
    for service in file.messages("service"):
        full = _joined(top, str(service.get("name", "")))
        chars += full
        symbols += 1
        leaves(full, service.messages("method"))
    leaves(top, file.messages("extension"))
    pending = [(top, message) for message in file.messages("message_type")]
    while pending:
        scope, message = pending.pop()
        full = _joined(scope, str(message.get("name", "")))
        chars += full
        symbols += 1
        leaves(full, message.messages("field"))
        leaves(full, message.messages("oneof_decl"))
        leaves(full, message.messages("extension"))
        for node in message.messages("enum_type"):
            enum(full, node)
        pending.extend((full, nested) for nested in message.messages("nested_type"))
    return NameLoad(chars, symbols)


def _scan(data, start: int, limit: int) -> Tuple[Message, int, int]:
    """``(file, end of the blob, end of what was examined)``: a field that failed was read up to its end.

    ``FileDescriptorProto`` has no group fields, so a group tag ends the blob
    before the group is walked (a walk reads up to the end of the data, and a
    rejected candidate must only cost what the search is charged for).  What
    a failed read got through counts as examined.
    """
    specs = schema.fields_of(FILE_TYPE)
    message = Message(FILE_TYPE, start, start)
    budget = Budget()
    pos = examined = start
    last = 0
    while pos < limit:
        try:
            _number, wire_type, _after = read_tag(data, pos, limit)
            if wire_type in (SGROUP, EGROUP):
                break
            field = read_field(data, pos, limit)
        except ParseError as exc:
            examined = max(examined, exc.offset if exc.offset is not None and exc.offset <= limit else limit)
            break
        # what reading the field went through: the whole of a number, the tag and length of a LEN field
        read_to = field.start if field.wire_type == LEN else field.next
        spec = specs.get(field.number)
        if spec is None or (pos == start and field.number != 1) or field.number < last:
            examined = max(examined, read_to)
            break
        if field.number == last and not spec.repeated:
            examined = max(examined, read_to)
            break  # a second name (the next blob) or a repeated singular field
        if not wire_type_ok(spec, field.wire_type):
            examined = max(examined, read_to)
            break
        try:
            values = decode_value(data, spec, field, FILE_TYPE, 0, budget)
        except ParseError:
            examined = field.next
            break
        if not _plausible(spec.name, values, message):
            examined = field.next
            break
        store(message, spec, values)
        last = field.number
        pos = field.next
    message.end = pos
    return message, pos, max(pos, examined)


def _read(data, start: int, end: Optional[int], length: Optional[int], strict: bool,
          search: bool) -> Tuple[Optional[FileBlob], str, int]:
    """``(blob or None, why not, end of what was examined)`` for :func:`read_file_descriptor`.

    A malformed exact blob raises the decoder's own error unless ``search``.
    """
    if end is None:
        end = len(data)
    if not 0 <= start < end <= len(data):
        raise ParseError("blob start is outside the buffer", start)
    if length is not None:
        if not 0 < length <= min(end - start, MAX_BLOB):
            raise ParseError(f"blob length {length} does not fit", start)
        stop = start + length
        if not search:
            file = decode_message(data, FILE_TYPE, start, stop)
        else:
            try:
                file = decode_message(data, FILE_TYPE, start, stop)
            except ParseError as exc:  # decoding got as far as the error
                failed = exc.offset if exc.offset is not None and start <= exc.offset <= stop else stop
                return None, exc.message, max(start + 1, failed)
        problems, warnings = check_file(file, scan=strict)
        if problems:
            return None, problems[0], stop
        return FileBlob(start, stop, file, True, tuple(warnings)), "", stop
    file, stop, examined = _scan(data, start, min(end, start + MAX_BLOB))
    problems, warnings = check_file(file, scan=True)
    if problems:
        return None, problems[0], max(start + 1, examined)
    return FileBlob(start, stop, file, False, tuple(warnings)), "", examined


def read_file_descriptor(data, start: int = 0, end: Optional[int] = None, *, length: Optional[int] = None,
                         strict: bool = False) -> FileBlob:
    """Decode the ``FileDescriptorProto`` that starts at ``data[start]``.

    With ``length`` the blob is exactly ``data[start:start + length]`` and
    must decode completely (unknown fields are kept); ``strict`` then treats
    every implausibility as a problem, as the scan always does (for lengths
    that only a guess supplied, such as a whole decompressed stream).
    Without ``length`` the end is found by the in-order field scan described
    in the module documentation, never beyond ``end`` or :data:`MAX_BLOB`
    bytes.  Raises :class:`ParseError` when the bytes are not a plausible
    file descriptor.
    """
    blob, problem, _examined = _read(data, start, end, length, strict, False)
    if blob is None:
        raise ParseError(f"not a FileDescriptorProto: {problem}", start)
    return blob


def scan_file_descriptor(data, start: int = 0, end: Optional[int] = None, *, length: Optional[int] = None,
                         strict: bool = False) -> Tuple[Optional[FileBlob], int]:
    """:func:`read_file_descriptor` for a search: ``(blob or None, end of what was examined)``.

    A candidate that is not a descriptor gives ``None`` instead of an error,
    with how far its decoding reached, so that a search trying many
    candidates can bound the work it spends on the ones it rejects.  An
    argument outside the buffer still raises :class:`ParseError`.
    """
    blob, _problem, examined = _read(data, start, end, length, strict, True)
    return blob, examined


def parse_descriptor_set(data) -> List[FileBlob]:
    """The files of a serialized ``FileDescriptorSet`` (as written by ``protoc --descriptor_set_out``)."""
    blobs = []
    for field in iter_fields(data, 0, len(data)):
        if field.number != 1 or field.wire_type != LEN or field.end == field.start:
            raise ParseError("not a FileDescriptorSet: unexpected field", field.offset)
        blobs.append(read_file_descriptor(data, field.start, field.end, length=field.end - field.start))
    return blobs


# --------------------------------------------------------------------------- contents


def file_syntax(file: Message) -> str:
    """``proto2``, ``proto3`` or ``editions`` (an absent or unknown syntax reads as proto2)."""
    syntax = file.get("syntax", "")
    return syntax if syntax in SYNTAXES else "proto2"


def edition_label(file: Message) -> Optional[str]:
    """The ``edition = "..."`` label of an editions file (``None`` for proto2/proto3 or an unknown edition)."""
    if file_syntax(file) != "editions":
        return None
    return _EDITION_LABELS.get(file.get("edition", 0))


def well_known(name: str) -> bool:
    """Files that ship with protoc (``google/protobuf/...``): imports resolve without recovering them."""
    return name.startswith("google/protobuf/")


def is_map_entry(message: Message) -> bool:
    options = message.get("options")
    return isinstance(options, Message) and options.get("map_entry") is True


def _join(scope: str, name: str) -> str:
    return f"{scope}.{name}" if scope else name


def iter_messages(file: Message, *, order: str = "pre") -> Iterator[Tuple[str, Message, str]]:
    """``(full name, message, parent scope)`` of every message, nested ones included.

    ``order`` ``pre`` lists a message before its nested messages (protoc-gen-go
    order), ``post`` after them (the order of protoc's C++ code generator).
    """
    def walk(messages: List[Message], scope: str) -> Iterator[Tuple[str, Message, str]]:
        for message in messages:
            full = _join(scope, str(message.get("name", "")))
            if order == "pre":
                yield full, message, scope
            yield from walk(list(message.messages("nested_type")), full)
            if order != "pre":
                yield full, message, scope

    return walk(list(file.messages("message_type")), file.get("package", ""))


def iter_enums(file: Message) -> Iterator[Tuple[str, Message, str]]:
    """``(full name, enum, parent scope)``: the top-level enums, then each message's enums in message pre-order."""
    package = file.get("package", "")
    for enum in file.messages("enum_type"):
        yield _join(package, str(enum.get("name", ""))), enum, package
    for full, message, _parent in iter_messages(file):
        for enum in message.messages("enum_type"):
            yield _join(full, str(enum.get("name", ""))), enum, full


def file_counts(file: Message) -> Dict[str, int]:
    """Messages (map entries excluded), enums, services, methods, top-level and nested extensions, fields."""
    messages = [m for _f, m, _p in iter_messages(file) if not is_map_entry(m)]
    extensions = len(file.list("extension")) + sum(len(m.list("extension")) for _f, m, _p in iter_messages(file))
    return {
        "messages": len(messages),
        "enums": sum(1 for _e in iter_enums(file)),
        "services": len(file.list("service")),
        "methods": sum(len(s.list("method")) for s in file.messages("service")),
        "extensions": extensions,
        "fields": sum(len(m.list("field")) for m in messages),
    }


def default_json_name(name: str) -> str:
    """The JSON name protoc derives from a field name: underscores dropped, the following letter upper-cased."""
    out = []
    upper = False
    for char in name:
        if char == "_":
            upper = True
        elif upper:
            out.append(char.upper())
            upper = False
        else:
            out.append(char)
    return "".join(out)
