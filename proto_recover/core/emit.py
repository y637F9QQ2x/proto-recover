"""Printing a ``FileDescriptorProto`` as ``.proto`` source that compiles back to the same descriptor.

Everything a descriptor records is printed: syntax or edition, package,
imports (public, weak and option imports), every option (custom options are
resolved through the extensions of the recovered files; options whose
definition is missing become comments), messages with their fields, oneofs,
maps, proto2 groups, extension ranges, reserved ranges and names, nested
extensions, enums, services and methods.  Type names are written as short as
protoc's scoping rules allow without changing what they resolve to (the
fully-qualified ``.pkg.Type`` form otherwise).

Names and strings come from the binary, so every identifier is checked and
every string is escaped: nothing in a descriptor can break out of a literal
or a comment.  What cannot be expressed is reported in a
``// [proto-recover]`` comment and in :attr:`RenderedFile.warnings`.

The output is bounded by the size of the descriptor (:func:`output_budget`):
a crafted descriptor can make the printer repeat one long name thousands of
times (the values of a packed option, a map entry shared by many fields), so
the printer stops there and ends the file with a :data:`TRUNCATED` comment.
Names longer than :data:`~.descriptor.MAX_NAME` characters are written as a
bounded placeholder, and no pattern is run over them.
"""

from __future__ import annotations

import re
import zlib
from dataclasses import dataclass
from types import MappingProxyType
from typing import Container, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from . import schema
from .descriptor import (MAX_NAME, NAME_LOAD_BASE, NAME_LOAD_PER_BYTE, default_json_name, edition_label, file_syntax,
                         is_identifier, is_map_entry)
from .errors import ParseError
from .message import Message, UnknownField, decode_message
from .registry import ENUM, MESSAGE, Registry
from .text import c_unescape, comment_safe, format_double, format_float32, quote, sanitize_identifier
from .wire import (I32, I64, LEN, SGROUP, VARINT, double_from_bits, float_from_bits, iter_fields, read_varint,
                   signed32, signed64, zigzag_decode)

__all__ = ["COMMENT", "KEYWORDS", "MAX_OPTION_VALUES", "SCALAR_TYPES", "TRUNCATED", "EmitOptions", "RenderedFile",
           "output_budget", "render_file"]

INDENT = "  "
COMMENT = "// [proto-recover]"
#: The last line of a file whose output reached its budget (see :func:`output_budget`).
TRUNCATED = f"{COMMENT} output truncated: the descriptor refers to long names more often than its size allows"
MAX_FIELD_NUMBER = (1 << 29) - 1
MAX_ENUM_NUMBER = (1 << 31) - 1
#: Values printed at most for one option (over all its encoded records), and read at most from one packed
#: record of a field inside a message value (a packed option of megabytes holds millions of them).  What is
#: left out is said in a note.
MAX_OPTION_VALUES = 10_000
#: Longest note printed (names inside notes are cut much shorter; this bounds everything else).
MAX_NOTE = 1000

(T_DOUBLE, T_FLOAT, T_INT64, T_UINT64, T_INT32, T_FIXED64, T_FIXED32, T_BOOL, T_STRING, T_GROUP, T_MESSAGE, T_BYTES,
 T_UINT32, T_ENUM, T_SFIXED32, T_SFIXED64, T_SINT32, T_SINT64) = range(1, 19)
L_OPTIONAL, L_REQUIRED, L_REPEATED = 1, 2, 3

SCALAR_TYPES: Mapping[int, str] = MappingProxyType({
    T_DOUBLE: "double", T_FLOAT: "float", T_INT64: "int64", T_UINT64: "uint64", T_INT32: "int32",
    T_FIXED64: "fixed64", T_FIXED32: "fixed32", T_BOOL: "bool", T_STRING: "string", T_BYTES: "bytes",
    T_UINT32: "uint32", T_SFIXED32: "sfixed32", T_SFIXED64: "sfixed64", T_SINT32: "sint32", T_SINT64: "sint64",
})
#: Words that cannot start a type reference (keywords at the start of a statement, scalar type names).
KEYWORDS = frozenset({
    "syntax", "edition", "import", "package", "option", "message", "enum", "service", "extend", "extensions",
    "reserved", "oneof", "map", "optional", "required", "repeated", "group", "rpc", "returns", "stream", "export",
    "local", "weak", "public", "to", "max", "true", "false", "inf", "nan",
} | set(SCALAR_TYPES.values()))
_MAP_KEYS = frozenset({T_INT64, T_UINT64, T_INT32, T_FIXED64, T_FIXED32, T_BOOL, T_STRING, T_UINT32, T_SFIXED32,
                       T_SFIXED64, T_SINT32, T_SINT64})
_VARINT_TYPES = frozenset({T_INT64, T_UINT64, T_INT32, T_BOOL, T_UINT32, T_ENUM, T_SINT32, T_SINT64})
_I32_TYPES = frozenset({T_FLOAT, T_FIXED32, T_SFIXED32})
_I64_TYPES = frozenset({T_DOUBLE, T_FIXED64, T_SFIXED64})
_INTEGER_TYPES = frozenset({T_INT64, T_UINT64, T_INT32, T_FIXED64, T_FIXED32, T_UINT32, T_SFIXED32, T_SFIXED64,
                            T_SINT32, T_SINT64})
_INT_RE = re.compile(r"-?(?:0|[1-9][0-9]*)\Z")
#: Unambiguous (one way to match each digit), so a long run of digits that fails at its end costs linear time.
_FLOAT_RE = re.compile(r"-?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\Z")
#: Most characters of an unwritable default value (or of a name) quoted in a note (they come from the binary).
_MAX_NOTED_DEFAULT = 64
_DOTTED_RE = re.compile(r"\.?[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\Z")
_MAX_AGGREGATE_DEPTH = 32
#: Shortest name tails tried for a short type reference before the fully-qualified name is written.
MAX_NAME_CANDIDATES = 16
#: Characters of a long name checksummed at a time (no single call runs over a name of megabytes).
_CHECKSUM_WINDOW = 1 << 20


@dataclass(frozen=True)
class EmitOptions:
    """``short_names`` writes type names as short as scoping allows (else always ``.fully.qualified``).

    ``source_size`` is the size of the serialized descriptor in bytes, which
    the output budget grows with (:func:`output_budget`); without it the
    decoded span of the file (``file.end - file.start``) is taken.
    """

    short_names: bool = True
    header: Tuple[str, ...] = ()
    source_size: Optional[int] = None


@dataclass(frozen=True)
class RenderedFile:
    name: str
    text: str
    warnings: Tuple[str, ...]


def output_budget(size: int) -> int:
    """Most characters of ``.proto`` text printed for a descriptor of ``size`` bytes.

    The bound the name tables already use (:data:`~.descriptor.NAME_LOAD_PER_BYTE`
    characters per byte plus :data:`~.descriptor.NAME_LOAD_BASE`): real
    descriptors print a few characters per byte.
    """
    return NAME_LOAD_PER_BYTE * max(0, size) + NAME_LOAD_BASE


def render_file(file: Message, registry: Optional[Registry] = None,
                options: EmitOptions = EmitOptions()) -> RenderedFile:
    """``.proto`` source for ``file``; ``registry`` holds every recovered file (for names and custom options)."""
    return _Printer(file, registry if registry is not None else Registry([file]), options).render()


def _join(scope: str, name: str) -> str:
    return f"{scope}.{name}" if scope else name


def _noted_default(value: object) -> str:
    """``repr`` of a value for a note, cut short when long (a crafted default or name can be megabytes)."""
    if isinstance(value, str) and len(value) > _MAX_NOTED_DEFAULT:
        return f"{value[:_MAX_NOTED_DEFAULT]!r}... ({len(value)} characters)"
    return repr(value)


def _cut(text: str) -> str:
    """``text`` (a name from the binary) for a note: cut short when long."""
    if len(text) > _MAX_NOTED_DEFAULT:
        return f"{text[:_MAX_NOTED_DEFAULT]}... ({len(text)} characters)"
    return text


def _ident_ok(text: object) -> bool:
    """Whether ``text`` is an identifier of at most :data:`MAX_NAME` characters (a longer one is not matched)."""
    return isinstance(text, str) and len(text) <= MAX_NAME and is_identifier(text)


def _dotted_ok(text: str) -> bool:
    return len(text) <= MAX_NAME and _DOTTED_RE.match(text) is not None


def _long_name(name: str) -> str:
    """The identifier written for a name of more than :data:`MAX_NAME` characters.

    Its first characters made valid and a checksum of the whole name: the
    same name always gives the same placeholder (a reference to it still
    resolves), and the placeholder stays short.
    """
    crc = 0
    for pos in range(0, len(name), _CHECKSUM_WINDOW):
        crc = zlib.crc32(name[pos:pos + _CHECKSUM_WINDOW].encode("utf-8", "surrogatepass"), crc)
    return f"{sanitize_identifier(name[:MAX_NAME])}_{crc:08x}"


def _clean(part: str) -> str:
    """``part`` as an identifier: itself when it is one."""
    if len(part) > MAX_NAME:
        return _long_name(part)
    return part if is_identifier(part) else sanitize_identifier(part)


def _grouped(unknown: Sequence[UnknownField]) -> List[Tuple[int, List[UnknownField]]]:
    """Unknown fields by number, in order of first appearance."""
    groups: Dict[int, List[UnknownField]] = {}
    for item in unknown:
        groups.setdefault(item.number, []).append(item)
    return list(groups.items())


def _aggregate_printable(text: str) -> bool:
    """Whether an uninterpreted aggregate value can stand between ``{ }`` without changing what protoc parses.

    No control characters or bytes that were not UTF-8 anywhere; outside its
    ``'`` and ``"`` literals (backslash escapes included) no ``/`` (a
    comment), ``{`` or ``}``; and no literal left open.
    """
    quote_char = ""
    escaped = False
    for char in text:
        if ord(char) < 0x20 or ord(char) == 0x7F or 0xD800 <= ord(char) <= 0xDFFF:
            return False
        if quote_char:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote_char:
                quote_char = ""
        elif char in "'\"":
            quote_char = char
        elif char in "/{}":
            return False
    return not quote_char


def _preview(item: UnknownField) -> str:
    if isinstance(item.value, int):
        return str(item.value)
    data = item.value[:16]
    return "0x" + data.hex() + ("..." if len(item.value) > 16 else "")


def _varint_text(ftype: int, raw: int, names: Optional[Mapping[int, str]]) -> str:
    if ftype == T_BOOL:
        return "true" if raw else "false"
    if ftype == T_INT32:
        return str(signed32(raw))
    if ftype == T_INT64:
        return str(signed64(raw))
    if ftype == T_UINT32:
        return str(raw & 0xFFFFFFFF)
    if ftype in (T_SINT32, T_SINT64):
        return str(zigzag_decode(raw))
    if ftype == T_ENUM:
        number = signed32(raw)
        name = names.get(number) if names else None
        return name if name is not None else str(number)
    return str(raw)


def _fixed_text(ftype: int, raw: int) -> str:
    """Text of a 32- or 64-bit fixed-size value ``raw`` of the scalar type ``ftype``."""
    if ftype == T_FLOAT:
        return format_float32(float_from_bits(raw))
    if ftype == T_DOUBLE:
        return format_double(double_from_bits(raw))
    if ftype == T_SFIXED32:
        return str(signed32(raw))
    if ftype == T_SFIXED64:
        return str(signed64(raw))
    return str(raw)


class _Problems(list):
    """What could not be printed for one element, kept while the printer's output budget allows."""

    def __init__(self, printer: "_Printer") -> None:
        super().__init__()
        self._printer = printer

    def append(self, text: str) -> None:  # type: ignore[override]
        if self._printer.afford(len(text)):
            super().append(text)


class _Extends:
    """The extensions declared in one scope, printed in order: up to a group's body where it stands, the rest last."""

    __slots__ = ("items", "index", "done")

    def __init__(self, items: List[Message]) -> None:
        self.items = items
        self.index = {id(item): position for position, item in enumerate(items)}
        self.done = 0  # the extensions before this one are printed


class _Printer:
    def __init__(self, file: Message, registry: Registry, options: EmitOptions) -> None:
        self.file = file
        self.registry = registry
        self.options = options
        self.name = str(file.get("name", ""))
        self.syntax = file_syntax(file)
        self.editions = self.syntax == "editions"
        self.package = str(file.get("package", ""))
        # this file's imports (also for a second copy of a name); walked only when an option asks
        self.visible: Container[str] = registry.visibility(self.name, file)
        self.lines: List[str] = []
        self.warnings: List[str] = []
        size = options.source_size if options.source_size is not None else file.end - file.start
        self.size = max(0, size)
        self.limit = output_budget(self.size)
        #: Characters still allowed (the truncation comment and the closing braces are kept room for).
        self.left = self.limit
        #: Characters generated for the element being printed and not printed yet (see afford()).
        self.pending = 0
        self.open = 0  # blocks opened and not closed by the lines printed
        self.stopped = False
        self._enum_names: Dict[int, Dict[int, str]] = {}

    # ------------------------------------------------------------------ output helpers
    @staticmethod
    def _tail(opens: int) -> int:
        """Characters of the truncation comment at depth ``opens`` and the lines that close ``opens`` blocks."""
        return len(INDENT) * opens + len(TRUNCATED) + 1 + opens * opens + opens

    def out(self, depth: int, text: str = "") -> bool:
        """Print a line (``False`` once the output budget is spent: nothing more is printed then)."""
        if self.stopped:
            return False
        size = (len(INDENT) * depth + len(text) if text else 0) + 1
        opens = self.open
        if text and not text.startswith("//"):
            if text.endswith("{"):
                opens += 1
            elif text == "}":
                opens -= 1
        if size + self._tail(max(0, opens)) > self.left:
            self.stop()
            return False
        self.left -= size
        self.pending = 0
        self.open = max(0, opens)
        self.lines.append(INDENT * depth + text if text else "")
        return True

    def afford(self, size: int) -> bool:
        """Whether ``size`` more characters may be generated for the element being printed.

        What an element generates (option values, entries, notes) is printed
        right after, so generating more than the budget has left only builds
        text that cannot be printed: this stops it before it is built.
        """
        if self.stopped:
            return False
        if self.pending + size > self.left:
            self.stop()
            return False
        self.pending += size
        return True

    def stop(self) -> None:
        """End the output: the budget is spent (the truncation comment is added when the file ends)."""
        if not self.stopped:
            self.stopped = True
            self.warnings.append(f"the output was truncated after {self.limit - self.left} characters, the most "
                                 f"printed for a descriptor of {self.size} bytes: it refers to long names far more "
                                 "often than real descriptors do")

    def note(self, depth: int, text: str) -> None:
        if self.stopped:
            return
        if len(text) > MAX_NOTE:
            text = f"{text[:MAX_NOTE]}... ({len(text)} characters)"
        if self.out(depth, f"{COMMENT} {comment_safe(text)}"):
            self.warnings.append(text)

    def blank(self) -> None:
        if self.lines and self.lines[-1] != "" and not self.lines[-1].endswith("{"):
            self.out(0)

    def keep(self, entries: List[Tuple[str, str]], name: str, text: str) -> bool:
        """Add the option entry ``name = text`` (``False`` once the output budget is spent)."""
        if not self.afford(len(name) + len(text) + 4):
            return False
        entries.append((name, text))
        return True

    def ident(self, raw: object, depth: int) -> str:
        text = raw if isinstance(raw, str) else ""
        if _ident_ok(text):
            return text
        clean = _clean(text)
        why = f"is longer than {MAX_NAME} characters" if len(text) > MAX_NAME else "is not a valid identifier"
        self.note(depth, f"the name {_noted_default(text)} {why}; it is written as {_cut(clean)}")
        return clean

    @staticmethod
    def clean_dotted(name: str) -> str:
        return ".".join(_clean(part) for part in name.split("."))

    def unknown_note(self, node: Message, what: str, depth: int) -> None:
        if node.unknown:
            numbers = ", ".join(str(n) for n, _items in _grouped(node.unknown))
            self.note(depth, f"{what} has descriptor fields this tool does not know ({numbers}); they are not printed")

    # ------------------------------------------------------------------ type names
    def target_of(self, type_name: str, relative_to: str) -> Tuple[str, bool]:
        """``(full name, resolved)`` of a type reference (relative references are resolved like protoc does)."""
        if type_name.startswith("."):
            return type_name[1:], True
        symbol = self.registry.resolve_type(type_name, relative_to)
        if symbol is not None:
            return symbol.full_name, True
        return type_name, False

    def symbol_ref(self, target: str, relative_to: str, *, types_only: bool = True) -> str:
        """How to write the symbol ``target`` (a full name) inside the element ``relative_to``."""
        if self.options.short_names:
            candidates = []
            if not self.package or target.startswith(self.package + "."):
                # inside the file's package: the shortest tail of the package-relative name that resolves
                # (the shortest few: past them the fully-qualified name is as good and costs less to find)
                parts = target[len(self.package) + 1:].split(".") if self.package else target.split(".")
                last = len(parts) - 1
                candidates = [".".join(parts[i:]) for i in range(last, max(-1, last - MAX_NAME_CANDIDATES), -1)]
            candidates.append(target)
            for candidate in candidates:
                if candidate.split(".", 1)[0] in KEYWORDS:
                    continue
                found = self.registry.resolve(candidate, relative_to, types_only=types_only)
                if found is not None and found.full_name == target:
                    return self.clean_dotted(candidate)
        return "." + self.clean_dotted(target)

    def type_ref(self, type_name: str, relative_to: str, *, types_only: bool = True) -> str:
        """How to write a reference to a message or enum.

        ``types_only`` is how protoc looks the written name up: field types
        skip symbols that are not types (LOOKUP_TYPES), while an extendee
        and an rpc's input and output take the first symbol of any kind
        (LOOKUP_ALL), so a same-named field or method there shadows the type.
        """
        target, resolved = self.target_of(type_name, relative_to)
        if not resolved:
            return self.clean_dotted(type_name) if _dotted_ok(type_name) else "." + self.clean_dotted(type_name)
        return self.symbol_ref(target, relative_to, types_only=types_only)

    def field_type(self, field: Message, relative_to: str) -> Optional[int]:
        """The field's type number; a missing type is taken from what ``type_name`` resolves to."""
        ftype = field.get("type")
        if isinstance(ftype, int):
            return ftype
        type_name = field.get("type_name")
        if isinstance(type_name, str) and type_name:
            target, resolved = self.target_of(type_name, relative_to)
            symbol = self.registry.find(target) if resolved else None
            if symbol is not None:
                return T_ENUM if symbol.kind == ENUM else T_MESSAGE
        return None

    # ------------------------------------------------------------------ file
    def render(self) -> RenderedFile:
        for line in self.options.header:
            self.out(0, "// " + comment_safe(line))
        if self.options.header:
            self.out(0)
        self.unknown_note(self.file, "the file", 0)
        if self.editions:
            label = edition_label(self.file)
            if label is None:
                label = str(self.file.get("edition", ""))
                self.note(0, f"unknown edition {label!r}; protoc may not accept it")
            self.out(0, f"edition = {quote(label)};")
        else:
            self.out(0, f'syntax = "{self.syntax}";')
        if self.package:
            self.out(0)
            self.out(0, f"package {self.clean_dotted(self.package)};")
        self.imports()
        # protoc interprets file options inside package + ".dummy": the package's own scope is searched too
        self.option_statements(self.file.get("options"), "FileOptions", _join(self.package, "dummy"), 0,
                               blank_before=True)
        top = {_join(self.package, str(m.get("name", ""))): m for m in self.file.messages("message_type")}
        extensions = _Extends(list(self.file.messages("extension")))
        plan = self.plan(extensions.items, self.package, top)
        consumer = {body: key for key, (kind, body, _node) in plan.items() if body and kind != "shared map"}
        for full, message in top.items():
            if self.stopped:
                break
            key = consumer.get(full)
            if key is None:
                self.blank()
                self.message(message, self.package, 0)
            else:  # the body of an extension group: protoc recorded it here, so its extend block stands here
                self.extends(extensions, self.package, 0, plan, upto=key)
        for enum in self.file.messages("enum_type"):
            if self.stopped:
                break
            self.blank()
            self.enum(enum, self.package, 0)
        self.extends(extensions, self.package, 0, plan)
        for service in self.file.messages("service"):
            if self.stopped:
                break
            self.blank()
            self.service(service, 0)
        if self.stopped:  # room for these lines was kept: the text stays within the budget
            self.lines.append(INDENT * self.open + TRUNCATED)
            self.lines += [INDENT * depth + "}" for depth in range(self.open - 1, -1, -1)]
        text = "\n".join(self.lines).rstrip("\n") + "\n"
        return RenderedFile(self.name, text, tuple(self.warnings))

    def imports(self) -> None:
        deps = [str(d) for d in self.file.list("dependency")]
        public = set(self.file.list("public_dependency"))
        weak = set(self.file.list("weak_dependency"))
        option_deps = [str(d) for d in self.file.list("option_dependency")]
        if deps or option_deps:
            self.out(0)
        for index, dep in enumerate(deps):
            kind = "public " if index in public else "weak " if index in weak else ""
            if not self.out(0, f"import {kind}{quote(dep)};"):
                return
        for dep in option_deps:
            if not self.out(0, f"import option {quote(dep)};"):
                return

    # ------------------------------------------------------------------ options
    def option_statements(self, options: object, options_type: str, relative_to: str, depth: int, *,
                          skip: Tuple[str, ...] = (), blank_before: bool = False) -> None:
        entries, problems = self.option_entries(options, options_type, relative_to, skip)
        if blank_before and (entries or problems):
            self.out(0)
        for problem in problems:
            self.note(depth, problem)
        for name, value in entries:
            if not self.out(depth, f"option {name} = {value};"):
                return

    def option_list(self, entries: List[Tuple[str, str]]) -> str:
        return f" [{', '.join(f'{name} = {value}' for name, value in entries)}]" if entries else ""

    def option_entries(self, options: object, options_type: str, relative_to: str,
                       skip: Tuple[str, ...] = ()) -> Tuple[List[Tuple[str, str]], List[str]]:
        """``(name, value)`` pairs of an options message, and what could not be printed."""
        entries: List[Tuple[str, str]] = []
        problems: List[str] = _Problems(self)
        if not isinstance(options, Message) or self.stopped:
            return entries, problems
        for spec in sorted(schema.fields_of(options_type).values(), key=lambda s: s.number):
            if spec.name in skip or not options.has(spec.name):
                continue
            value = options.get(spec.name)
            if spec.name == "uninterpreted_option":
                self.uninterpreted(value, problems, entries)
            elif spec.name == "features" and isinstance(value, Message):
                self.feature_entries(value, "features", relative_to, entries, problems)
            else:
                items = value if spec.repeated else [value]
                if len(items) > MAX_OPTION_VALUES:
                    problems.append(f"option {spec.name} has {len(items)} values; only the first "
                                    f"{MAX_OPTION_VALUES} are printed")
                for item in items[:MAX_OPTION_VALUES]:
                    text = self.schema_value(spec, item, problems)
                    if text is not None and not self.keep(entries, spec.name, text):
                        break
        self.custom_entries(options.unknown, options_type, relative_to, problems, entries)
        return entries, problems

    def schema_value(self, spec: schema.FieldSpec, value: object, problems: List[str]) -> Optional[str]:
        kind = spec.kind
        if kind == "bool":
            return "true" if value else "false"
        if kind in ("string", "bytes"):
            return quote(value)  # type: ignore[arg-type]
        if kind == "double":
            return format_double(float(value))  # type: ignore[arg-type]
        if kind == "enum":
            name = schema.enum_name(spec.ref, value)  # type: ignore[arg-type]
            if name is None:
                problems.append(f"option {spec.name} has the value {value}, which {spec.ref} does not define")
            return name
        if kind == "message":
            return self.schema_aggregate(value, problems)  # type: ignore[arg-type]
        return str(value)

    def schema_aggregate(self, message: Message, problems: List[str]) -> str:
        """Text-format ``{ ... }`` of a message of a :mod:`schema` type."""
        specs = schema.fields_by_name(message.type)
        parts = []
        for name in sorted(message.values, key=lambda n: specs[n].number):
            spec = specs[name]
            value = message.values[name]
            for item in value if spec.repeated else [value]:
                if spec.kind == "message":
                    parts.append(f"{name} {self.schema_aggregate(item, problems)}")
                else:
                    text = self.schema_value(spec, item, problems)
                    if text is not None:
                        parts.append(f"{name}: {text}")
        if message.unknown:
            problems.append(f"{message.type} carries unknown fields that were not printed")
        return "{ " + " ".join(parts) + " }" if parts else "{}"

    def add_records(self, entries: List[Tuple[str, str]], records: Iterable[Tuple[List[Tuple[str, str]], List[str]]],
                    full: str, problems: List[str]) -> bool:
        """Add the ``name = value`` entries of the encoded records of the option ``full``.

        At most :data:`MAX_OPTION_VALUES` entries are added for the option,
        however many records hold them.  ``records`` gives, record by record,
        its entries and what reading it left out (see :meth:`cut_notes`); it
        is read lazily, so past the cap only the record that shows values were
        left out is decoded.  Each part left out is said once, in a note, when
        the records are done.  ``False`` once the output budget is spent.
        """
        cut: List[str] = []
        count = 0
        for pairs, read in records:
            if self.stopped:
                return False
            room = MAX_OPTION_VALUES - count
            for name, text in pairs[:room]:
                if not self.keep(entries, name, text):
                    return False
            if len(pairs) > room:
                # past the cap: this record is printed in part if at all, so what reading it left out is not
                # said; the note on the option's own values covers it
                cut.append("")
                break
            count += len(pairs)
            cut.extend(read)
        self.cut_notes(cut, full, problems)
        return True

    def extension_records(self, field: Message, items: Sequence[UnknownField], full: str, name: str,
                          problems: List[str], *,
                          flat: bool) -> Iterable[Tuple[List[Tuple[str, str]], List[str]]]:
        """Entries (written ``name``) and what was left out, record by record, of the custom option ``full``.

        With ``flat``, a message-typed feature extension whose fields are all
        plain values gives one ``name.field`` entry per value (see :meth:`flat_feature`).
        """
        for item in items:
            read: List[str] = []
            pairs = self.flat_feature(field, item, full, read) if flat else None
            if pairs is not None:
                yield [(f"{name}.{label}", text) for label, text in pairs], read
            else:
                yield [(name, text) for text in self.extension_values(field, item, full, problems, read) or ()], read

    def known_feature_records(self, items: Sequence[UnknownField], known: schema.KnownExtension, prefix: str,
                              problems: List[str]) -> Iterable[Tuple[List[Tuple[str, str]], List[str]]]:
        """Entries of the records of the protoc-provided feature extension ``known`` (nothing is left out)."""
        specs = schema.fields_by_name(known.message)
        for item in items:
            message = self.decode_known(item, known.message, problems)
            if message is None:
                continue
            pairs = []
            for name in sorted(message.values, key=lambda n: specs[n].number):
                text = self.schema_value(specs[name], message.values[name], problems)
                if text is not None:
                    pairs.append((f"{prefix}.({known.full_name}).{name}", text))
            if message.unknown:
                problems.append(f"{known.message} carries unknown fields that were not printed")
            yield pairs, []

    def known_option_records(self, items: Sequence[UnknownField], known: schema.KnownExtension,
                             problems: List[str]) -> Iterable[Tuple[List[Tuple[str, str]], List[str]]]:
        """Entries of the records of the protoc-provided option ``known``, one message value each."""
        for item in items:
            message = self.decode_known(item, known.message, problems)
            if message is not None:
                yield [(f"({known.full_name})", self.schema_aggregate(message, problems))], []

    def cut_notes(self, cut: List[str], full: str, problems: List[str]) -> None:
        """Note, once each, the values of the option ``full`` left out past :data:`MAX_OPTION_VALUES`.

        ``cut`` holds ``""`` for the option's own values, and the path of the
        field inside a message value (``inner.tags``) whose packed values were
        cut short.
        """
        for path in dict.fromkeys(cut):
            where = f" in its field {path}" if path else ""
            problems.append(f"option ({_cut(full)}) has more than {MAX_OPTION_VALUES} values{where}; only the first "
                            f"{MAX_OPTION_VALUES} are printed")
        cut.clear()

    def feature_entries(self, features: Message, prefix: str, relative_to: str, entries: List[Tuple[str, str]],
                        problems: List[str]) -> None:
        for spec in sorted(schema.fields_of("FeatureSet").values(), key=lambda s: s.number):
            if features.has(spec.name):
                text = self.schema_value(spec, features.get(spec.name), problems)
                if text is not None and not self.keep(entries, f"{prefix}.{spec.name}", text):
                    return
        for number, items in _grouped(features.unknown):
            if self.stopped:
                return
            symbol = self.registry.extension("google.protobuf.FeatureSet", number, self.visible)
            if symbol is not None and symbol.node is not None:
                name = self.extension_name(symbol.full_name, symbol.file, relative_to, problems)
                if name is not None:
                    records = self.extension_records(symbol.node, items, symbol.full_name, f"{prefix}.{name}",
                                                     problems, flat=True)
                    if not self.add_records(entries, records, symbol.full_name, problems):
                        return
                continue
            known = schema.KNOWN_EXTENSIONS.get(("FeatureSet", number))
            if known is None or not any(f in self.visible for f in known.files):
                problems.append(f"feature extension {number} = {_preview(items[0])} is not known or its file is "
                                "not imported")
                continue
            if not self.add_records(entries, self.known_feature_records(items, known, prefix, problems),
                                    known.full_name, problems):
                return

    def flat_feature(self, field: Message, item: UnknownField, full: str,
                     cut: List[str]) -> Optional[List[Tuple[str, str]]]:
        """A message-typed feature extension as ``(field, value)`` pairs when every field is a plain value.

        What reading the value left out is added to ``cut`` only when the pairs are returned.
        """
        if self.field_type(field, full) != T_MESSAGE or item.wire_type != LEN or not isinstance(item.value, bytes):
            return None
        target, resolved = self.target_of(str(field.get("type_name", "")), full)
        read: List[str] = []
        parts = self.aggregate_parts(item.value, target, 1, read) if resolved else None
        if not parts or any(text.startswith("{") or not _ident_ok(label) for label, text in parts):
            return None
        cut.extend(read)
        return parts

    def decode_known(self, item: UnknownField, message_type: str, problems: List[str]) -> Optional[Message]:
        if item.wire_type != LEN or not isinstance(item.value, bytes):
            problems.append(f"option field {item.number} has an unexpected encoding")
            return None
        try:
            return decode_message(item.value, message_type)
        except ParseError as exc:
            problems.append(f"option field {item.number} does not decode as {message_type}: {exc}")
            return None

    def extension_name(self, full: str, file: str, relative_to: str, problems: List[str]) -> Optional[str]:
        if file not in self.visible:
            problems.append(f"option ({_cut(full)}) is defined in {_cut(file)}, which this file does not import")
            return None
        return "(" + self.symbol_ref(full, relative_to, types_only=False) + ")"

    def custom_entries(self, unknown: Sequence[UnknownField], options_type: str, relative_to: str,
                       problems: List[str], entries: List[Tuple[str, str]]) -> None:
        for number, items in _grouped(unknown):
            if self.stopped:
                return
            symbol = self.registry.extension(f"google.protobuf.{options_type}", number, self.visible)
            if symbol is not None and symbol.node is not None:
                name = self.extension_name(symbol.full_name, symbol.file, relative_to, problems)
                if name is not None:
                    records = self.extension_records(symbol.node, items, symbol.full_name, name, problems, flat=False)
                    if not self.add_records(entries, records, symbol.full_name, problems):
                        return
                continue
            known = schema.KNOWN_EXTENSIONS.get((options_type, number))
            if known is not None and any(f in self.visible for f in known.files):
                if not self.add_records(entries, self.known_option_records(items, known, problems), known.full_name,
                                        problems):
                    return
                continue
            problems.append(f"option field {number} of {options_type} = {_preview(items[0])} is not printed: its "
                            "extension definition was not recovered")

    def uninterpreted(self, items: List[Message], problems: List[str], entries: List[Tuple[str, str]]) -> None:
        for item in items:
            parts = []
            for part in item.messages("name"):
                text = str(part.get("name_part", ""))
                if part.get("is_extension"):
                    parts.append(f"({text})" if _dotted_ok(text) else "")
                else:
                    parts.append(text if _ident_ok(text) else "")
            if not parts or not all(parts):
                problems.append("an uninterpreted option has an invalid name")
                continue
            aggregate = str(item.get("aggregate_value", ""))
            if item.has("identifier_value") and _ident_ok(item.get("identifier_value")):
                value = str(item.get("identifier_value"))
            elif item.has("positive_int_value"):
                value = str(item.get("positive_int_value"))
            elif item.has("negative_int_value"):
                value = str(item.get("negative_int_value"))
            elif item.has("double_value"):
                value = format_double(item.get("double_value"))
            elif item.has("string_value"):
                value = quote(item.get("string_value"))
            elif item.has("aggregate_value") and "\n" not in aggregate and "}" not in aggregate and \
                    _aggregate_printable(aggregate):
                value = "{ " + aggregate + " }"
            else:
                problems.append(f"uninterpreted option {_cut('.'.join(parts))} has no printable value")
                continue
            if not self.keep(entries, ".".join(parts), value):
                return

    # ------------------------------------------------------------------ dynamic values (custom options)
    def extension_values(self, field: Message, item: UnknownField, full: str, problems: List[str],
                         cut: List[str]) -> Optional[List[str]]:
        """Text of the value(s) of one record of the custom option ``full``; ``cut`` gets what was left out."""
        mark = len(cut)
        texts = self.wire_values(field, item.wire_type, item.value, full, 0, cut)
        if texts is None:
            del cut[mark:]  # a value that is not printed leaves nothing out
            if not self.stopped:  # (a value cut short by the budget is no mismatch)
                problems.append(f"option ({_cut(full)}) = {_preview(item)} does not match the option's type")
        return texts

    def enum_values(self, field: Message, relative_to: str) -> Mapping[int, str]:
        """``number -> name`` of the enum ``field`` refers to (the first valid name of a number; remembered)."""
        target, resolved = self.target_of(str(field.get("type_name", "")), relative_to)
        enum = self.registry.node(target, ENUM) if resolved else None
        if enum is None:
            return {}
        names = self._enum_names.get(id(enum))
        if names is None:
            names = {}
            for value in enum.messages("value"):
                number, name = value.get("number", 0), value.get("name")
                if isinstance(number, int) and number not in names and _ident_ok(name):
                    names[number] = name
            self._enum_names[id(enum)] = names
        return names

    def wire_values(self, field: Message, wire_type: int, value: object, relative_to: str, depth: int,
                    cut: List[str]) -> Optional[List[str]]:
        """Text of the value(s) of ``field`` read with ``wire_type`` (packed scalars give several).

        ``None`` when the encoding does not fit the field's type, or when the
        output budget runs out (see :meth:`afford`).  Packed values past
        :data:`MAX_OPTION_VALUES` are not read: ``""`` is added to ``cut``
        for them (and a field's path for those of a message value).
        """
        ftype = self.field_type(field, relative_to)
        if ftype in _VARINT_TYPES or ftype in _I32_TYPES or ftype in _I64_TYPES:
            expected = VARINT if ftype in _VARINT_TYPES else I64 if ftype in _I64_TYPES else I32
            unpacked = self.unpack(wire_type, value, expected)
            if unpacked is None:
                return None
            raws, more = unpacked
            if more:
                cut.append("")
            names = self.enum_values(field, relative_to) if ftype == T_ENUM else None
            texts: List[str] = []
            for raw in raws:
                text = _varint_text(ftype, raw, names) if expected == VARINT else _fixed_text(ftype, raw)
                if not self.afford(len(text)):
                    return None
                texts.append(text)
            return texts
        if ftype in (T_STRING, T_BYTES) and wire_type == LEN and isinstance(value, bytes):
            text = quote(value)
            return [text] if self.afford(len(text)) else None
        if ftype in (T_MESSAGE, T_GROUP) and wire_type == (LEN if ftype == T_MESSAGE else SGROUP) and \
                isinstance(value, bytes):
            target, resolved = self.target_of(str(field.get("type_name", "")), relative_to)
            text = self.aggregate(value, target, depth + 1, cut) if resolved else None
            return None if text is None else [text]
        return None

    @staticmethod
    def unpack(wire_type: int, value: object, expected: int) -> Optional[Tuple[List[int], bool]]:
        """``(raw values, more)`` of a scalar (several when packed); ``None`` when the encoding does not fit.

        At most :data:`MAX_OPTION_VALUES` values are read; ``more`` says that
        the packed value holds further data, which is not read.
        """
        if wire_type == expected and isinstance(value, int):
            return [value], False
        if wire_type != LEN or not isinstance(value, bytes):
            return None
        raws: List[int] = []
        pos = 0
        try:
            while pos < len(value):
                if len(raws) == MAX_OPTION_VALUES:
                    return raws, True
                if expected == VARINT:
                    raw, pos = read_varint(value, pos, len(value))
                else:
                    size = 4 if expected == I32 else 8
                    if pos + size > len(value):
                        return None
                    raw = int.from_bytes(value[pos:pos + size], "little")
                    pos += size
                raws.append(raw)
        except ParseError:
            return None
        return raws, False

    def aggregate_parts(self, data: bytes, message_full: str, depth: int,
                        cut: List[str]) -> Optional[List[Tuple[str, str]]]:
        """``(field label, value text)`` pairs of ``data`` decoded as the recovered message ``message_full``.

        A field whose packed values were cut short (see :meth:`wire_values`)
        is added to ``cut`` by its path from this message.
        """
        node = self.registry.node(message_full, MESSAGE)
        if node is None or depth > _MAX_AGGREGATE_DEPTH:
            return None
        fields = {f.get("number"): f for f in node.messages("field")}
        parts: List[Tuple[str, str]] = []
        try:
            raw_fields = list(iter_fields(data, 0, len(data)))
        except ParseError:
            return None
        for raw in raw_fields:
            field = fields.get(raw.number)
            if field is not None:
                label = str(field.get("name", ""))
                if field.get("type") == T_GROUP:
                    label = str(field.get("type_name", "")).rsplit(".", 1)[-1]
                scope = _join(message_full, label)
            else:
                symbol = self.registry.extension(message_full, raw.number, self.visible)
                if symbol is None or symbol.node is None or symbol.file not in self.visible:
                    return None
                field = symbol.node
                label = f"[{symbol.full_name}]"
                scope = symbol.full_name
            if len(label) > MAX_NAME + 2 or not is_identifier(label.strip("[]").replace(".", "_")):
                return None
            value: object = raw.value if raw.wire_type in (VARINT, I32, I64) else bytes(data[raw.start:raw.end])
            mark = len(cut)
            texts = self.wire_values(field, raw.wire_type, value, scope, depth, cut)
            if texts is None:
                return None
            if len(cut) > mark:  # this field's values (or those of a field inside it) were cut short
                cut[mark:] = [f"{_cut(label)}.{inner}" if inner else _cut(label) for inner in cut[mark:]]
            for text in texts:
                if not self.afford(len(label) + 2):
                    return None
                parts.append((label, text))
        return parts

    def aggregate(self, data: bytes, message_full: str, depth: int, cut: List[str]) -> Optional[str]:
        """Text-format ``{ ... }`` of ``data`` decoded as ``message_full`` (``cut``: see :meth:`aggregate_parts`)."""
        parts = self.aggregate_parts(data, message_full, depth, cut)
        if parts is None:
            return None
        text = " ".join(f"{label} {value}" if value.startswith("{") else f"{label}: {value}" for label, value in parts)
        return "{ " + text + " }" if parts else "{}"

    # ------------------------------------------------------------------ messages
    def plan(self, fields: Iterable[Message], scope: str,
             nested: Mapping[str, Message]) -> Dict[int, Tuple[str, str, Optional[Message]]]:
        """``id(field) -> (kind, body full name, body)``: ``map`` and ``group`` fields print a nested message inline.

        Each body stands where its first field is.  A group body is printed by
        that field only: a later field of the same body refers to it as a
        plain message (with a note).  protoc gives every map field an entry
        of its own, so a later field of the same map entry (only a crafted
        descriptor shares one) is a ``shared map``: it is written as a map of
        its own, with a note (:meth:`field`), and the output budget bounds the
        repetition.
        """
        plan: Dict[int, Tuple[str, str, Optional[Message]]] = {}
        claimed = set()  # bodies whose first field is planned
        for field in fields:
            ftype = field.get("type")
            type_name = str(field.get("type_name", ""))
            relative_to = _join(scope, str(field.get("name", "")))
            target, resolved = self.target_of(type_name, relative_to) if type_name else ("", False)
            body = nested.get(target) if resolved else None
            if body is None:
                continue
            if ftype == T_MESSAGE and field.get("label") == L_REPEATED and is_map_entry(body) and \
                    self.map_types(body) is not None:
                plan[id(field)] = ("shared map" if target in claimed else "map", target, body)
                claimed.add(target)
            elif ftype == T_GROUP and not self.editions and target not in claimed and \
                    str(body.get("name", "")).lower() == str(field.get("name", "")) and not is_map_entry(body):
                plan[id(field)] = ("group", target, body)
                claimed.add(target)
        return plan

    @staticmethod
    def map_types(entry: Message) -> Optional[Tuple[Message, Message]]:
        fields = {f.get("number"): f for f in entry.messages("field")}
        key, value = fields.get(1), fields.get(2)
        if len(fields) != 2 or key is None or value is None or key.get("type") not in _MAP_KEYS:
            return None
        return key, value

    def visibility(self, node: Message) -> str:
        value = node.get("visibility")
        return "export " if value == 2 else "local " if value == 1 else ""

    def message(self, message: Message, scope: str, depth: int) -> None:
        if self.stopped:
            return
        raw = str(message.get("name", ""))
        full = _join(scope, raw)
        name = self.ident(raw, depth)
        self.out(depth, f"{self.visibility(message)}message {name} {{")
        self.message_body(message, full, depth + 1)
        self.out(depth, "}")

    def message_body(self, message: Message, full: str, depth: int) -> None:
        """Options, nested enums, then fields and nested messages, then ranges, extensions and reservations.

        protoc adds the entry message of a map field and the body of a group
        to the nested types where the field is declared, so the order of the
        nested types tells where each explicitly declared nested message
        stood between the fields; fields and nested messages are interleaved
        to reproduce it.  The body of an extension group is where its
        ``extend`` block stood, so the block is printed there.
        """
        if self.stopped:
            return
        self.unknown_note(message, f"message {_cut(full)}", depth)
        if is_map_entry(message):
            self.note(depth, f"{_cut(full)} is a map entry that no map field uses; it is written as a plain message")
        self.option_statements(message.get("options"), "MessageOptions", full, depth, skip=("map_entry",))
        nested = {_join(full, str(n.get("name", ""))): n for n in message.messages("nested_type")}
        fields = list(message.messages("field"))
        extensions = _Extends(list(message.messages("extension")))
        plan = self.plan(fields + extensions.items, full, nested)
        consumer = {body: key for key, (kind, body, _node) in plan.items() if kind != "shared map"}
        for enum in message.messages("enum_type"):
            if self.stopped:
                return
            self.blank()
            self.enum(enum, full, depth)
        units, unit_of = self.units(message, fields, depth)
        printed = 0
        for nested_full, nested_message in nested.items():
            if self.stopped:
                return
            key = consumer.get(nested_full)
            if key is None:
                self.blank()
                self.message(nested_message, full, depth)
            elif key in unit_of:
                while printed <= unit_of[key]:
                    self.unit(units[printed], full, depth, plan)
                    printed += 1
            else:  # the body of an extension group declared here
                self.extends(extensions, full, depth, plan, upto=key)
        while printed < len(units) and not self.stopped:
            self.unit(units[printed], full, depth, plan)
            printed += 1
        self.extension_ranges(message, full, depth)
        self.extends(extensions, full, depth, plan)
        self.reserved(message, depth, enum=False)

    def units(self, message: Message, fields: List[Message],
              depth: int) -> Tuple[List[Tuple[str, object, List[Message]]], Dict[int, int]]:
        """Fields in order, a oneof standing as one unit where its first field is: ``(units, id(field) -> unit)``."""
        oneofs = list(message.messages("oneof_decl"))
        members: Dict[int, List[Message]] = {}
        for field in fields:
            index = field.get("oneof_index")
            if isinstance(index, int):
                members.setdefault(index, []).append(field)
        synthetic = {i for i, group in members.items()
                     if group and all(f.get("proto3_optional") for f in group) and 0 <= i < len(oneofs)}
        units: List[Tuple[str, object, List[Message]]] = []
        unit_of: Dict[int, int] = {}
        oneof_unit: Dict[int, int] = {}
        for field in fields:
            index = field.get("oneof_index")
            if isinstance(index, int) and 0 <= index < len(oneofs) and index not in synthetic:
                if index not in oneof_unit:
                    oneof_unit[index] = len(units)
                    units.append(("oneof", oneofs[index], members[index]))
                unit_of[id(field)] = oneof_unit[index]
                continue
            if isinstance(index, int) and not 0 <= index < len(oneofs):
                self.note(depth, f"field {_noted_default(field.get('name'))} names oneof {index}, which does not "
                                 "exist")
            unit_of[id(field)] = len(units)
            units.append(("field", field, []))
        for index, oneof in enumerate(oneofs):
            if index not in oneof_unit and index not in synthetic:
                self.note(depth, f"oneof {_noted_default(oneof.get('name'))} has no fields, so it cannot be written")
        return units, unit_of

    def unit(self, unit: Tuple[str, object, List[Message]], full: str, depth: int,
             plan: Mapping[int, Tuple[str, str, Optional[Message]]]) -> None:
        kind, node, members = unit
        if kind == "oneof":
            self.oneof(node, members, full, depth, plan)  # type: ignore[arg-type]
        else:
            self.field(node, full, depth, plan, in_oneof=False)  # type: ignore[arg-type]

    def oneof(self, oneof: Message, members: List[Message], full: str, depth: int,
              plan: Mapping[int, Tuple[str, str, Optional[Message]]]) -> None:
        if self.stopped:
            return
        raw = str(oneof.get("name", ""))
        self.out(depth, f"oneof {self.ident(raw, depth)} {{")
        self.option_statements(oneof.get("options"), "OneofOptions", _join(full, raw), depth + 1)
        for field in members:
            self.field(field, full, depth + 1, plan, in_oneof=True)
        self.out(depth, "}")

    def label(self, field: Message, depth: int, in_oneof: bool) -> str:
        label = field.get("label", L_OPTIONAL)
        if in_oneof:
            return ""
        if label == L_REPEATED:
            return "repeated "
        if self.editions:
            if label == L_REQUIRED:
                self.note(depth, f"field {_noted_default(field.get('name'))} is required; editions express that "
                                 "with features.field_presence = LEGACY_REQUIRED")
            return ""
        if self.syntax == "proto3":
            if label == L_REQUIRED:
                self.note(depth, f"field {_noted_default(field.get('name'))} is required, which proto3 does not "
                                 "allow")
                return "required "
            return "optional " if field.get("proto3_optional") else ""
        return "required " if label == L_REQUIRED else "optional "

    def default_text(self, field: Message, ftype: Optional[int]) -> Optional[str]:
        raw = field.get("default_value")
        if not isinstance(raw, str):
            return None
        if ftype == T_STRING:
            return quote(raw)  # a default that is not UTF-8 is written as its bytes
        if ftype == T_BYTES:
            data = c_unescape(raw)
            return quote(data) if data is not None else None
        if len(raw) > MAX_NAME:  # protoc writes numbers in at most 24 characters and enum values are names
            return None
        if ftype == T_BOOL:
            return raw if raw in ("true", "false") else None
        if ftype in (T_FLOAT, T_DOUBLE):
            return raw if raw in ("inf", "-inf", "nan") or _FLOAT_RE.match(raw) else None
        if ftype == T_ENUM:
            return raw if is_identifier(raw) else None
        if ftype in _INTEGER_TYPES:
            return raw if _INT_RE.match(raw) else None
        return None

    def field_options(self, field: Message, ftype: Optional[int], relative_to: str, depth: int) -> str:
        entries: List[Tuple[str, str]] = []
        problems: List[str] = _Problems(self)
        name = str(field.get("name", ""))
        if field.has("default_value"):
            text = self.default_text(field, ftype)
            if self.syntax == "proto3":
                problems.append(f"the default value of {_noted_default(name)} was dropped: proto3 does not allow "
                                "defaults")
            elif text is None:
                problems.append(f"the default value {_noted_default(field.get('default_value'))} of "
                                f"{_noted_default(name)} cannot be written")
            else:
                self.keep(entries, "default", text)
        json_name = field.get("json_name")
        if isinstance(json_name, str) and json_name != default_json_name(name):
            self.keep(entries, "json_name", quote(json_name))
        option_entries, option_problems = self.option_entries(field.get("options"), "FieldOptions", relative_to)
        for problem in problems + option_problems:
            self.note(depth, problem)
        return self.option_list(entries + option_entries)

    def field(self, field: Message, scope: str, depth: int, plan: Mapping[int, Tuple[str, str, Optional[Message]]],
              *, in_oneof: bool) -> None:
        if self.stopped:
            return
        raw = str(field.get("name", ""))
        relative_to = _join(scope, raw)
        self.unknown_note(field, f"field {_cut(relative_to)}", depth)
        name = self.ident(raw, depth)
        number = field.get("number")
        if not isinstance(number, int) or not 1 <= number <= MAX_FIELD_NUMBER:
            self.note(depth, f"field {_noted_default(raw)} has the invalid number {number!r}")
        ftype = self.field_type(field, relative_to)
        kind, body_full, body = plan.get(id(field), ("field", "", None))
        options = self.field_options(field, ftype, relative_to, depth)
        if self.stopped:
            return
        if kind in ("map", "shared map") and body is not None:
            if kind == "shared map":
                self.note(depth, f"field {_noted_default(raw)} uses the map entry {_cut(body_full)} of an earlier "
                                 "field, which protoc cannot express; it is written as a map of its own, which "
                                 "protoc gives an entry message of its own")
            key, value = self.map_types(body) or (body, body)
            value_text = self.value_type(value, _join(body_full, "value"))
            self.out(depth, f"map<{SCALAR_TYPES[key.get('type')]}, {value_text}> {name} = {number}{options};")
            return
        label = self.label(field, depth, in_oneof)
        if kind == "group" and body is not None:
            group = self.ident(str(body.get("name", "")), depth)
            self.out(depth, f"{label}group {group} = {number}{options} {{")
            self.message_body(body, body_full, depth + 1)
            self.out(depth, "}")
            return
        self.out(depth, f"{label}{self.type_text(field, ftype, relative_to, depth)} {name} = {number}{options};")

    def value_type(self, field: Message, relative_to: str) -> str:
        ftype = self.field_type(field, relative_to)
        if ftype in SCALAR_TYPES:
            return SCALAR_TYPES[ftype]
        return self.type_ref(str(field.get("type_name", "")), relative_to)

    def type_text(self, field: Message, ftype: Optional[int], relative_to: str, depth: int) -> str:
        if ftype in SCALAR_TYPES:
            return SCALAR_TYPES[ftype]
        type_name = field.get("type_name")
        if not isinstance(type_name, str) or not type_name:
            self.note(depth, f"field {_noted_default(field.get('name'))} has no type; it is written as bytes")
            return "bytes"
        if ftype == T_GROUP:
            self.note(depth, f"group field {_noted_default(field.get('name'))} cannot be written as a group here; it "
                             "is written as a message field (a different wire encoding)")
        return self.type_ref(type_name, relative_to)

    def extension_ranges(self, message: Message, full: str, depth: int) -> None:
        for item in message.messages("extension_range"):
            if self.stopped:
                return
            start, end = item.get("start", 0), item.get("end", 0)
            if end > MAX_FIELD_NUMBER:
                text = f"{start} to max"
            elif end == start + 1:
                text = str(start)
            else:
                text = f"{start} to {end - 1}"
            entries, problems = self.option_entries(item.get("options"), "ExtensionRangeOptions", full)
            for problem in problems:
                self.note(depth, problem)
            self.out(depth, f"extensions {text}{self.option_list(entries)};")

    def reserved(self, node: Message, depth: int, *, enum: bool) -> None:
        if self.stopped:
            return
        ranges = []
        for item in node.messages("reserved_range"):
            start, end = item.get("start", 0), item.get("end", 0)
            if enum:  # inclusive end
                ranges.append(str(start) if end == start else f"{start} to {'max' if end >= MAX_ENUM_NUMBER else end}")
            elif end > MAX_FIELD_NUMBER:
                ranges.append(f"{start} to max")
            else:
                ranges.append(str(start) if end == start + 1 else f"{start} to {end - 1}")
        if ranges:
            self.out(depth, f"reserved {', '.join(ranges)};")
        names = [str(n) for n in node.list("reserved_name")]
        if names:
            if self.editions:
                bad = [n for n in names if not _ident_ok(n)]
                if bad:
                    shown = ", ".join(_noted_default(n) for n in bad[:8]) + (", ..." if len(bad) > 8 else "")
                    self.note(depth, f"reserved names [{shown}] are not identifiers, which editions require")
                names = [n for n in names if _ident_ok(n)]
                if names:
                    self.out(depth, f"reserved {', '.join(names)};")
            else:
                self.out(depth, f"reserved {', '.join(quote(n) for n in names)};")

    def extends(self, extensions: _Extends, scope: str, depth: int,
                plan: Mapping[int, Tuple[str, str, Optional[Message]]], *, upto: Optional[int] = None) -> None:
        """Print the extensions not printed yet: all of them, or (``upto``, the id of one) up to that one.

        An extension group's body stands among the messages where protoc
        recorded it, so its block is printed there, after the extensions
        declared before it: both the order of the messages and the order of
        the extensions stay as recorded.  Consecutive extensions of one
        extendee share a block.
        """
        stop = len(extensions.items) if upto is None else extensions.index.get(upto, -1) + 1
        block_items = extensions.items[extensions.done:stop]
        extensions.done = max(extensions.done, stop)
        index = 0
        while index < len(block_items) and not self.stopped:
            extendee = str(block_items[index].get("extendee", ""))
            block = [block_items[index]]
            index += 1
            while index < len(block_items) and str(block_items[index].get("extendee", "")) == extendee:
                block.append(block_items[index])
                index += 1
            self.blank()
            relative_to = _join(scope, str(block[0].get("name", "")))
            if not extendee:
                self.note(depth, "extensions without an extended message were skipped")
                continue
            self.out(depth, f"extend {self.type_ref(extendee, relative_to, types_only=False)} {{")
            for extension in block:
                self.field(extension, scope, depth + 1, plan, in_oneof=False)
            self.out(depth, "}")

    # ------------------------------------------------------------------ enums and services
    def enum(self, enum: Message, scope: str, depth: int) -> None:
        if self.stopped:
            return
        raw = str(enum.get("name", ""))
        full = _join(scope, raw)
        self.out(depth, f"{self.visibility(enum)}enum {self.ident(raw, depth)} {{")
        self.unknown_note(enum, f"enum {_cut(full)}", depth + 1)
        self.option_statements(enum.get("options"), "EnumOptions", full, depth + 1)
        values = list(enum.messages("value"))
        if not values:
            self.note(depth + 1, "the enum has no values; protoc requires at least one")
        for value in values:
            if self.stopped:
                return
            value_raw = str(value.get("name", ""))
            if value_raw in ("option", "reserved"):
                self.note(depth + 1, f"the enum value name {value_raw!r} is a keyword where it stands; protoc will "
                                     "not accept this line")
            entries, problems = self.option_entries(value.get("options"), "EnumValueOptions", _join(scope, value_raw))
            for problem in problems:
                self.note(depth + 1, problem)
            name = self.ident(value_raw, depth + 1)
            self.out(depth + 1, f"{name} = {value.get('number', 0)}{self.option_list(entries)};")
        self.reserved(enum, depth + 1, enum=True)
        self.out(depth, "}")

    def service(self, service: Message, depth: int) -> None:
        if self.stopped:
            return
        raw = str(service.get("name", ""))
        full = _join(self.package, raw)
        self.out(depth, f"service {self.ident(raw, depth)} {{")
        self.unknown_note(service, f"service {_cut(full)}", depth + 1)
        self.option_statements(service.get("options"), "ServiceOptions", full, depth + 1)
        for method in service.messages("method"):
            if self.stopped:
                return
            method_raw = str(method.get("name", ""))
            method_full = _join(full, method_raw)
            inputs, outputs = method.get("input_type"), method.get("output_type")
            if not isinstance(inputs, str) or not inputs or not isinstance(outputs, str) or not outputs:
                self.note(depth + 1, f"method {_noted_default(method_raw)} lacks an input or output type and was "
                                     "skipped")
                continue
            entries, problems = self.option_entries(method.get("options"), "MethodOptions", method_full)
            for problem in problems:
                self.note(depth + 1, problem)
            client = "stream " if method.get("client_streaming") else ""
            server = "stream " if method.get("server_streaming") else ""
            head = (f"rpc {self.ident(method_raw, depth + 1)}"
                    f"({client}{self.type_ref(inputs, method_full, types_only=False)}) returns "
                    f"({server}{self.type_ref(outputs, method_full, types_only=False)})")
            if entries:
                self.out(depth + 1, head + " {")
                for name, value in entries:
                    self.out(depth + 2, f"option {name} = {value};")
                self.out(depth + 1, "}")
            elif isinstance(method.get("options"), Message):
                self.out(depth + 1, head + " {}")  # protoc records options for an empty body
            else:
                self.out(depth + 1, head + ";")
        self.out(depth, "}")
