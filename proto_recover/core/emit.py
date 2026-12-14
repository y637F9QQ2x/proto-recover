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
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from . import schema
from .descriptor import MAX_NAME, default_json_name, edition_label, file_syntax, is_identifier, is_map_entry
from .errors import ParseError
from .message import Message, UnknownField, decode_message
from .registry import ENUM, MESSAGE, Registry
from .text import c_unescape, comment_safe, format_double, format_float32, quote, sanitize_identifier
from .wire import (I32, I64, LEN, SGROUP, VARINT, double_from_bits, float_from_bits, iter_fields, read_varint,
                   signed32, signed64, zigzag_decode)

__all__ = ["COMMENT", "KEYWORDS", "SCALAR_TYPES", "EmitOptions", "RenderedFile", "render_file"]

INDENT = "  "
COMMENT = "// [proto-recover]"
MAX_FIELD_NUMBER = (1 << 29) - 1
MAX_ENUM_NUMBER = (1 << 31) - 1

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
#: Most characters of an unwritable default value quoted in a note (defaults come from the binary).
_MAX_NOTED_DEFAULT = 64
_DOTTED_RE = re.compile(r"\.?[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\Z")
_MAX_AGGREGATE_DEPTH = 32
#: Shortest name tails tried for a short type reference before the fully-qualified name is written.
MAX_NAME_CANDIDATES = 16


@dataclass(frozen=True)
class EmitOptions:
    """``short_names`` writes type names as short as scoping allows (else always ``.fully.qualified``)."""

    short_names: bool = True
    header: Tuple[str, ...] = ()


@dataclass(frozen=True)
class RenderedFile:
    name: str
    text: str
    warnings: Tuple[str, ...]


def render_file(file: Message, registry: Optional[Registry] = None,
                options: EmitOptions = EmitOptions()) -> RenderedFile:
    """``.proto`` source for ``file``; ``registry`` holds every recovered file (for names and custom options)."""
    return _Printer(file, registry if registry is not None else Registry([file]), options).render()


def _join(scope: str, name: str) -> str:
    return f"{scope}.{name}" if scope else name


def _noted_default(value: object) -> str:
    """``repr`` of a default value for a note, cut short when long (a crafted default can be megabytes)."""
    if isinstance(value, str) and len(value) > _MAX_NOTED_DEFAULT:
        return f"{value[:_MAX_NOTED_DEFAULT]!r}... ({len(value)} characters)"
    return repr(value)


def _grouped(unknown: Sequence[UnknownField]) -> List[Tuple[int, List[UnknownField]]]:
    """Unknown fields by number, in order of first appearance."""
    groups: Dict[int, List[UnknownField]] = {}
    for item in unknown:
        groups.setdefault(item.number, []).append(item)
    return list(groups.items())


def _aggregate_printable(text: str) -> bool:
    """Whether an uninterpreted aggregate value can stand between ``{ }`` without changing what protoc parses.

    No control characters anywhere; outside its ``'`` and ``"`` literals
    (backslash escapes included) no ``/`` (a comment), ``{`` or ``}``; and
    no literal left open.
    """
    quote_char = ""
    escaped = False
    for char in text:
        if ord(char) < 0x20 or ord(char) == 0x7F:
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


class _Printer:
    def __init__(self, file: Message, registry: Registry, options: EmitOptions) -> None:
        self.file = file
        self.registry = registry
        self.options = options
        self.name = str(file.get("name", ""))
        self.syntax = file_syntax(file)
        self.editions = self.syntax == "editions"
        self.package = str(file.get("package", ""))
        self.visible = registry.visible_files(self.name, file)  # this file's imports, also for a second copy
        self.lines: List[str] = []
        self.warnings: List[str] = []

    # ------------------------------------------------------------------ output helpers
    def out(self, depth: int, text: str = "") -> None:
        self.lines.append(INDENT * depth + text if text else "")

    def note(self, depth: int, text: str) -> None:
        self.warnings.append(text)
        self.out(depth, f"{COMMENT} {comment_safe(text)}")

    def blank(self) -> None:
        if self.lines and self.lines[-1] != "" and not self.lines[-1].endswith("{"):
            self.lines.append("")

    def ident(self, raw: object, depth: int) -> str:
        text = raw if isinstance(raw, str) else ""
        if is_identifier(text):
            return text
        clean = sanitize_identifier(text)
        self.note(depth, f"the name {text!r} is not a valid identifier; it is written as {clean}")
        return clean

    @staticmethod
    def clean_dotted(name: str) -> str:
        return ".".join(part if is_identifier(part) else sanitize_identifier(part) for part in name.split("."))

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
            return self.clean_dotted(type_name) if _DOTTED_RE.match(type_name) else "." + self.clean_dotted(type_name)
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
        plan = self.plan(list(self.file.messages("extension")), self.package, top)
        consumed = {body for _kind, body, _node in plan.values() if body}
        for full, message in top.items():
            if full not in consumed:
                self.blank()
                self.message(message, self.package, 0)
        for enum in self.file.messages("enum_type"):
            self.blank()
            self.enum(enum, self.package, 0)
        self.extends(list(self.file.messages("extension")), self.package, 0, plan)
        for service in self.file.messages("service"):
            self.blank()
            self.service(service, 0)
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
            self.out(0, f"import {kind}{quote(dep)};")
        for dep in option_deps:
            self.out(0, f"import option {quote(dep)};")

    # ------------------------------------------------------------------ options
    def option_statements(self, options: object, options_type: str, relative_to: str, depth: int, *,
                          skip: Tuple[str, ...] = (), blank_before: bool = False) -> None:
        entries, problems = self.option_entries(options, options_type, relative_to, skip)
        if blank_before and (entries or problems):
            self.out(0)
        for problem in problems:
            self.note(depth, problem)
        for name, value in entries:
            self.out(depth, f"option {name} = {value};")

    def option_list(self, entries: List[Tuple[str, str]]) -> str:
        return f" [{', '.join(f'{name} = {value}' for name, value in entries)}]" if entries else ""

    def option_entries(self, options: object, options_type: str, relative_to: str,
                       skip: Tuple[str, ...] = ()) -> Tuple[List[Tuple[str, str]], List[str]]:
        """``(name, value)`` pairs of an options message, and what could not be printed."""
        entries: List[Tuple[str, str]] = []
        problems: List[str] = []
        if not isinstance(options, Message):
            return entries, problems
        for spec in sorted(schema.fields_of(options_type).values(), key=lambda s: s.number):
            if spec.name in skip or not options.has(spec.name):
                continue
            value = options.get(spec.name)
            if spec.name == "uninterpreted_option":
                entries += self.uninterpreted(value, problems)
            elif spec.name == "features" and isinstance(value, Message):
                self.feature_entries(value, "features", relative_to, entries, problems)
            else:
                for item in value if spec.repeated else [value]:
                    text = self.schema_value(spec, item, problems)
                    if text is not None:
                        entries.append((spec.name, text))
        entries += self.custom_entries(options.unknown, options_type, relative_to, problems)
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

    def feature_entries(self, features: Message, prefix: str, relative_to: str, entries: List[Tuple[str, str]],
                        problems: List[str]) -> None:
        for spec in sorted(schema.fields_of("FeatureSet").values(), key=lambda s: s.number):
            if features.has(spec.name):
                text = self.schema_value(spec, features.get(spec.name), problems)
                if text is not None:
                    entries.append((f"{prefix}.{spec.name}", text))
        for number, items in _grouped(features.unknown):
            symbol = self.registry.extension("google.protobuf.FeatureSet", number)
            if symbol is not None and symbol.node is not None:
                name = self.extension_name(symbol.full_name, symbol.file, relative_to, problems)
                if name is not None:
                    for item in items:
                        flat = self.flat_feature(symbol.node, item, symbol.full_name)
                        if flat is not None:
                            entries += [(f"{prefix}.{name}.{label}", text) for label, text in flat]
                            continue
                        for text in self.extension_values(symbol.node, item, symbol.full_name, problems) or ():
                            entries.append((f"{prefix}.{name}", text))
                continue
            known = schema.KNOWN_EXTENSIONS.get(("FeatureSet", number))
            if known is None or not any(f in self.visible for f in known.files):
                problems.append(f"feature extension {number} = {_preview(items[0])} is not known or its file is "
                                "not imported")
                continue
            for item in items:
                message = self.decode_known(item, known.message, problems)
                if message is None:
                    continue
                specs = schema.fields_by_name(known.message)
                for name in sorted(message.values, key=lambda n: specs[n].number):
                    text = self.schema_value(specs[name], message.values[name], problems)
                    if text is not None:
                        entries.append((f"{prefix}.({known.full_name}).{name}", text))
                if message.unknown:
                    problems.append(f"{known.message} carries unknown fields that were not printed")

    def flat_feature(self, field: Message, item: UnknownField, full: str) -> Optional[List[Tuple[str, str]]]:
        """A message-typed feature extension as ``(field, value)`` pairs when every field is a plain value."""
        if self.field_type(field, full) != T_MESSAGE or item.wire_type != LEN or not isinstance(item.value, bytes):
            return None
        target, resolved = self.target_of(str(field.get("type_name", "")), full)
        parts = self.aggregate_parts(item.value, target, 1) if resolved else None
        if not parts or any(text.startswith("{") or not is_identifier(label) for label, text in parts):
            return None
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
            problems.append(f"option ({full}) is defined in {file}, which this file does not import")
            return None
        return "(" + self.symbol_ref(full, relative_to, types_only=False) + ")"

    def custom_entries(self, unknown: Sequence[UnknownField], options_type: str, relative_to: str,
                       problems: List[str]) -> List[Tuple[str, str]]:
        entries: List[Tuple[str, str]] = []
        for number, items in _grouped(unknown):
            symbol = self.registry.extension(f"google.protobuf.{options_type}", number)
            if symbol is not None and symbol.node is not None:
                name = self.extension_name(symbol.full_name, symbol.file, relative_to, problems)
                if name is not None:
                    for item in items:
                        for text in self.extension_values(symbol.node, item, symbol.full_name, problems) or ():
                            entries.append((name, text))
                continue
            known = schema.KNOWN_EXTENSIONS.get((options_type, number))
            if known is not None and any(f in self.visible for f in known.files):
                for item in items:
                    message = self.decode_known(item, known.message, problems)
                    if message is not None:
                        entries.append((f"({known.full_name})", self.schema_aggregate(message, problems)))
                continue
            problems.append(f"option field {number} of {options_type} = {_preview(items[0])} is not printed: its "
                            "extension definition was not recovered")
        return entries

    def uninterpreted(self, items: List[Message], problems: List[str]) -> List[Tuple[str, str]]:
        entries = []
        for item in items:
            parts = []
            for part in item.messages("name"):
                text = str(part.get("name_part", ""))
                if part.get("is_extension"):
                    parts.append(f"({text})" if _DOTTED_RE.match(text) else "")
                else:
                    parts.append(text if is_identifier(text) else "")
            if not parts or not all(parts):
                problems.append("an uninterpreted option has an invalid name")
                continue
            aggregate = str(item.get("aggregate_value", ""))
            if item.has("identifier_value") and is_identifier(item.get("identifier_value")):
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
                problems.append(f"uninterpreted option {'.'.join(parts)} has no printable value")
                continue
            entries.append((".".join(parts), value))
        return entries

    # ------------------------------------------------------------------ dynamic values (custom options)
    def extension_values(self, field: Message, item: UnknownField, full: str,
                         problems: List[str]) -> Optional[List[str]]:
        texts = self.wire_values(field, item.wire_type, item.value, full, 0)
        if texts is None:
            problems.append(f"option ({full}) = {_preview(item)} does not match the option's type")
        return texts

    def wire_values(self, field: Message, wire_type: int, value: object, relative_to: str,
                    depth: int) -> Optional[List[str]]:
        """Text of the value(s) of ``field`` read with ``wire_type`` (packed scalars give several)."""
        ftype = self.field_type(field, relative_to)
        if ftype in _VARINT_TYPES:
            raws = self.unpack(wire_type, value, VARINT)
            return None if raws is None else [self.varint_text(field, ftype, raw, relative_to) for raw in raws]
        if ftype in _I32_TYPES:
            raws = self.unpack(wire_type, value, I32)
            if raws is None:
                return None
            if ftype == T_FLOAT:
                return [format_float32(float_from_bits(raw)) for raw in raws]
            return [str(signed32(raw) if ftype == T_SFIXED32 else raw) for raw in raws]
        if ftype in _I64_TYPES:
            raws = self.unpack(wire_type, value, I64)
            if raws is None:
                return None
            if ftype == T_DOUBLE:
                return [format_double(double_from_bits(raw)) for raw in raws]
            return [str(signed64(raw) if ftype == T_SFIXED64 else raw) for raw in raws]
        if ftype in (T_STRING, T_BYTES) and wire_type == LEN and isinstance(value, bytes):
            return [quote(value)]
        if ftype in (T_MESSAGE, T_GROUP) and wire_type == (LEN if ftype == T_MESSAGE else SGROUP) and \
                isinstance(value, bytes):
            target, resolved = self.target_of(str(field.get("type_name", "")), relative_to)
            text = self.aggregate(value, target, depth + 1) if resolved else None
            return None if text is None else [text]
        return None

    @staticmethod
    def unpack(wire_type: int, value: object, expected: int) -> Optional[List[int]]:
        if wire_type == expected and isinstance(value, int):
            return [value]
        if wire_type != LEN or not isinstance(value, bytes):
            return None
        raws: List[int] = []
        pos = 0
        try:
            while pos < len(value):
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
        return raws

    def varint_text(self, field: Message, ftype: int, raw: int, relative_to: str) -> str:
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
            target, resolved = self.target_of(str(field.get("type_name", "")), relative_to)
            enum = self.registry.node(target, ENUM) if resolved else None
            number = signed32(raw)
            for value in enum.messages("value") if enum is not None else ():
                if value.get("number", 0) == number and is_identifier(value.get("name")):
                    return str(value.get("name"))
            return str(number)
        return str(raw)

    def aggregate_parts(self, data: bytes, message_full: str, depth: int) -> Optional[List[Tuple[str, str]]]:
        """``(field label, value text)`` pairs of ``data`` decoded as the recovered message ``message_full``."""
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
                symbol = self.registry.extension(message_full, raw.number)
                if symbol is None or symbol.node is None or symbol.file not in self.visible:
                    return None
                field = symbol.node
                label = f"[{symbol.full_name}]"
                scope = symbol.full_name
            if not is_identifier(label.strip("[]").replace(".", "_")):
                return None
            value: object = raw.value if raw.wire_type in (VARINT, I32, I64) else bytes(data[raw.start:raw.end])
            texts = self.wire_values(field, raw.wire_type, value, scope, depth)
            if texts is None:
                return None
            parts += [(label, text) for text in texts]
        return parts

    def aggregate(self, data: bytes, message_full: str, depth: int) -> Optional[str]:
        """Text-format ``{ ... }`` of ``data`` decoded as the recovered message ``message_full``."""
        parts = self.aggregate_parts(data, message_full, depth)
        if parts is None:
            return None
        text = " ".join(f"{label} {value}" if value.startswith("{") else f"{label}: {value}" for label, value in parts)
        return "{ " + text + " }" if parts else "{}"

    # ------------------------------------------------------------------ messages
    def plan(self, fields: Iterable[Message], scope: str,
             nested: Mapping[str, Message]) -> Dict[int, Tuple[str, str, Optional[Message]]]:
        """``id(field) -> (kind, body full name, body)``: ``map`` and ``group`` fields print a nested message inline."""
        plan: Dict[int, Tuple[str, str, Optional[Message]]] = {}
        claimed = set()  # group bodies already printed by a field: each body is printed once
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
                plan[id(field)] = ("map", target, body)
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
        to reproduce it.
        """
        self.unknown_note(message, f"message {full}", depth)
        if is_map_entry(message):
            self.note(depth, f"{full} is a map entry that no map field uses; it is written as a plain message")
        self.option_statements(message.get("options"), "MessageOptions", full, depth, skip=("map_entry",))
        nested = {_join(full, str(n.get("name", ""))): n for n in message.messages("nested_type")}
        fields = list(message.messages("field"))
        extensions = list(message.messages("extension"))
        plan = self.plan(fields + extensions, full, nested)
        consumer = {body: key for key, (_kind, body, _node) in plan.items()}
        for enum in message.messages("enum_type"):
            self.blank()
            self.enum(enum, full, depth)
        units, unit_of = self.units(message, fields, depth)
        printed = 0
        for nested_full, nested_message in nested.items():
            key = consumer.get(nested_full)
            if key is None:
                self.blank()
                self.message(nested_message, full, depth)
            elif key in unit_of:
                while printed <= unit_of[key]:
                    self.unit(units[printed], full, depth, plan)
                    printed += 1
        while printed < len(units):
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
                self.note(depth, f"field {field.get('name')!r} names oneof {index}, which does not exist")
            unit_of[id(field)] = len(units)
            units.append(("field", field, []))
        for index, oneof in enumerate(oneofs):
            if index not in oneof_unit and index not in synthetic:
                self.note(depth, f"oneof {oneof.get('name')!r} has no fields, so it cannot be written")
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
                self.note(depth, f"field {field.get('name')!r} is required; editions express that with "
                                 "features.field_presence = LEGACY_REQUIRED")
            return ""
        if self.syntax == "proto3":
            if label == L_REQUIRED:
                self.note(depth, f"field {field.get('name')!r} is required, which proto3 does not allow")
                return "required "
            return "optional " if field.get("proto3_optional") else ""
        return "required " if label == L_REQUIRED else "optional "

    def default_text(self, field: Message, ftype: Optional[int]) -> Optional[str]:
        raw = field.get("default_value")
        if not isinstance(raw, str):
            return None
        if ftype == T_STRING:
            return quote(raw)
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
        problems: List[str] = []
        name = str(field.get("name", ""))
        if field.has("default_value"):
            text = self.default_text(field, ftype)
            if self.syntax == "proto3":
                problems.append(f"the default value of {name!r} was dropped: proto3 does not allow defaults")
            elif text is None:
                problems.append(f"the default value {_noted_default(field.get('default_value'))} of {name!r} "
                                "cannot be written")
            else:
                entries.append(("default", text))
        json_name = field.get("json_name")
        if isinstance(json_name, str) and json_name != default_json_name(name):
            entries.append(("json_name", quote(json_name)))
        option_entries, option_problems = self.option_entries(field.get("options"), "FieldOptions", relative_to)
        for problem in problems + option_problems:
            self.note(depth, problem)
        return self.option_list(entries + option_entries)

    def field(self, field: Message, scope: str, depth: int, plan: Mapping[int, Tuple[str, str, Optional[Message]]],
              *, in_oneof: bool) -> None:
        raw = str(field.get("name", ""))
        relative_to = _join(scope, raw)
        self.unknown_note(field, f"field {relative_to}", depth)
        name = self.ident(raw, depth)
        number = field.get("number")
        if not isinstance(number, int) or not 1 <= number <= MAX_FIELD_NUMBER:
            self.note(depth, f"field {raw!r} has the invalid number {number!r}")
        ftype = self.field_type(field, relative_to)
        kind, body_full, body = plan.get(id(field), ("field", "", None))
        options = self.field_options(field, ftype, relative_to, depth)
        if kind == "map" and body is not None:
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
            self.note(depth, f"field {field.get('name')!r} has no type; it is written as bytes")
            return "bytes"
        if ftype == T_GROUP:
            self.note(depth, f"group field {field.get('name')!r} cannot be written as a group here; it is written "
                             "as a message field (a different wire encoding)")
        return self.type_ref(type_name, relative_to)

    def extension_ranges(self, message: Message, full: str, depth: int) -> None:
        for item in message.messages("extension_range"):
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
                bad = [n for n in names if not is_identifier(n)]
                if bad:
                    self.note(depth, f"reserved names {bad!r} are not identifiers, which editions require")
                names = [n for n in names if is_identifier(n)]
                if names:
                    self.out(depth, f"reserved {', '.join(names)};")
            else:
                self.out(depth, f"reserved {', '.join(quote(n) for n in names)};")

    def extends(self, extensions: List[Message], scope: str, depth: int,
                plan: Mapping[int, Tuple[str, str, Optional[Message]]]) -> None:
        index = 0
        while index < len(extensions):
            extendee = str(extensions[index].get("extendee", ""))
            block = [extensions[index]]
            index += 1
            while index < len(extensions) and str(extensions[index].get("extendee", "")) == extendee:
                block.append(extensions[index])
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
        raw = str(enum.get("name", ""))
        full = _join(scope, raw)
        self.out(depth, f"{self.visibility(enum)}enum {self.ident(raw, depth)} {{")
        self.unknown_note(enum, f"enum {full}", depth + 1)
        self.option_statements(enum.get("options"), "EnumOptions", full, depth + 1)
        values = list(enum.messages("value"))
        if not values:
            self.note(depth + 1, "the enum has no values; protoc requires at least one")
        for value in values:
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
        raw = str(service.get("name", ""))
        full = _join(self.package, raw)
        self.out(depth, f"service {self.ident(raw, depth)} {{")
        self.unknown_note(service, f"service {full}", depth + 1)
        self.option_statements(service.get("options"), "ServiceOptions", full, depth + 1)
        for method in service.messages("method"):
            method_raw = str(method.get("name", ""))
            method_full = _join(full, method_raw)
            inputs, outputs = method.get("input_type"), method.get("output_type")
            if not isinstance(inputs, str) or not inputs or not isinstance(outputs, str) or not outputs:
                self.note(depth + 1, f"method {method_raw!r} lacks an input or output type and was skipped")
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
