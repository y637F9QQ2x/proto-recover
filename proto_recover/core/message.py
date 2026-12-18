"""Table-driven decoding of the descriptor messages (see :mod:`schema`) into :class:`Message` objects."""

from __future__ import annotations

import base64
from typing import Any, Dict, Iterator, List, NamedTuple, Optional, Union

from . import schema
from .errors import LimitError, ParseError
from .wire import (I64, LEN, SGROUP, VARINT, WIRE_TYPE_NAMES, Field, double_from_bits, iter_fields, read_varint,
                   signed32, signed64)

__all__ = ["MAX_DEPTH", "MAX_FIELDS", "TEXT_FIELDS", "Budget", "Message", "UnknownField", "decode_message",
           "decode_value", "raw_text", "store", "unknown_field", "wire_type_ok"]

#: Deepest message nesting accepted: the suite's recursion cap of 64 (protobuf's own default limit is 100; real
#: descriptors nest far less deeply).
MAX_DEPTH = 64
#: Most fields decoded for one top-level message.
MAX_FIELDS = 2_000_000

_LEN_KINDS = frozenset({"string", "bytes", "message"})
#: ``string`` fields that hold text rather than a name.  ``descriptor.proto`` is proto2, so its strings are
#: not checked for UTF-8: protoc and the runtimes keep a proto2 string default such as ``"\xff"`` as the raw
#: bytes.  These decode with ``surrogateescape`` (each invalid byte becomes a lone surrogate that encodes back
#: to it); every other string field is a name and must be valid UTF-8 (a plausibility check of the search).
TEXT_FIELDS = frozenset({
    ("FieldDescriptorProto", "default_value"),
    ("FileOptions", "java_package"), ("FileOptions", "java_outer_classname"), ("FileOptions", "go_package"),
    ("FileOptions", "objc_class_prefix"), ("FileOptions", "csharp_namespace"), ("FileOptions", "swift_prefix"),
    ("FileOptions", "php_class_prefix"), ("FileOptions", "php_namespace"),
    ("FileOptions", "php_metadata_namespace"), ("FileOptions", "ruby_package"),
    ("FieldOptions.EditionDefault", "value"), ("FieldOptions.FeatureSupport", "deprecation_warning"),
    ("FieldOptions.FeatureSupport", "removal_error"), ("UninterpretedOption", "aggregate_value"),
    ("SourceCodeInfo.Location", "leading_comments"), ("SourceCodeInfo.Location", "trailing_comments"),
    ("SourceCodeInfo.Location", "leading_detached_comments"), ("pb.file.CppFileOptions", "namespace"),
    ("pb.enumvalue.JsonEnumValueOptions", "string"),
})

Value = Union[str, bytes, bool, int, float, "Message"]


class UnknownField(NamedTuple):
    """A field the schema does not list: ``value`` is the integer (VARINT/I32/I64) or the payload bytes."""

    number: int
    wire_type: int
    value: Union[int, bytes]


class Budget:
    """Counts decoded fields across one top-level decode and stops runaway input."""

    __slots__ = ("left",)

    def __init__(self, limit: int = MAX_FIELDS) -> None:
        self.left = limit

    def charge(self, offset: int) -> None:
        self.left -= 1
        if self.left < 0:
            raise LimitError("too many fields", offset)


class Message:
    """A decoded message: known fields by name, unknown fields in order, and the decoded span."""

    __slots__ = ("type", "values", "unknown", "start", "end")

    def __init__(self, type_name: str, start: int = 0, end: int = 0) -> None:
        self.type = type_name
        self.values: Dict[str, Any] = {}
        self.unknown: List[UnknownField] = []
        self.start = start
        self.end = end

    def get(self, name: str, default: Any = None) -> Any:
        return self.values.get(name, default)

    def list(self, name: str) -> List[Any]:
        """The values of a repeated field (empty when absent)."""
        value = self.values.get(name)
        return value if isinstance(value, list) else []

    def has(self, name: str) -> bool:
        return name in self.values

    def set(self, name: str, value: Any) -> "Message":
        """Set a field (builder use); returns the message."""
        self.values[name] = value
        return self

    def messages(self, name: str) -> Iterator["Message"]:
        for value in self.list(name):
            if isinstance(value, Message):
                yield value

    def to_dict(self) -> Dict[str, Any]:
        """A JSON-compatible form: enums by name (number when unnamed), bytes as base64, unknown fields listed.

        A text field (:data:`TEXT_FIELDS`) whose bytes are not valid UTF-8 is
        written as the base64 of those bytes (every value of a repeated one),
        and ``_invalid_utf8`` lists the names of such fields, so the JSON
        stays valid UTF-8 and loses nothing.
        """
        out: Dict[str, Any] = {}
        invalid: List[str] = []
        specs = schema.fields_by_name(self.type)
        for name, value in self.values.items():
            spec = specs.get(name)
            items = value if isinstance(value, list) else [value]
            if (self.type, name) in TEXT_FIELDS and \
                    any(isinstance(item, str) and raw_text(item) is not None for item in items):
                invalid.append(name)
                encoded = [base64.b64encode(item.encode("utf-8", "surrogateescape")).decode()
                           if isinstance(item, str) else _json_value(spec, item) for item in items]
                out[name] = encoded if isinstance(value, list) else encoded[0]
            elif isinstance(value, list):
                out[name] = [_json_value(spec, item) for item in value]
            else:
                out[name] = _json_value(spec, value)
        if invalid:
            out["_invalid_utf8"] = invalid
        if self.unknown:
            out["_unknown"] = [{"number": u.number, "wire_type": WIRE_TYPE_NAMES[u.wire_type],
                                "value": u.value if isinstance(u.value, int) else base64.b64encode(u.value).decode()}
                               for u in self.unknown]
        return out

    def __repr__(self) -> str:
        name = self.values.get("name")
        return f"<{self.type}{' ' + repr(name) if isinstance(name, str) else ''}>"


def _json_value(spec: Optional[schema.FieldSpec], value: Any) -> Any:
    if isinstance(value, Message):
        return value.to_dict()
    if isinstance(value, bytes):
        return base64.b64encode(value).decode()
    if spec is not None and spec.kind == "enum" and isinstance(value, int) and not isinstance(value, bool):
        return schema.enum_name(spec.ref, value) or value
    if isinstance(value, float) and value != value:
        return "nan"
    if isinstance(value, float) and value in (float("inf"), float("-inf")):
        return "inf" if value > 0 else "-inf"
    return value


def _scalar(kind: str, raw: int) -> Any:
    if kind == "bool":
        return raw != 0
    if kind == "int32" or kind == "enum":
        return signed32(raw)
    if kind == "int64":
        return signed64(raw)
    return raw  # uint64


def _text(data, field: Field, type_name: str, name: str) -> str:
    raw = bytes(data[field.start:field.end])
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        if (type_name, name) in TEXT_FIELDS:
            return raw.decode("utf-8", "surrogateescape")
        raise ParseError(f"{type_name}.{name} is not valid UTF-8", field.start) from None


def raw_text(value: str) -> Optional[bytes]:
    """The bytes of a :data:`TEXT_FIELDS` value that is not valid UTF-8 (``None`` for valid text)."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return value.encode("utf-8", "surrogateescape")
    return None


def _packed(data, spec: schema.FieldSpec, field: Field, budget: Budget) -> List[Any]:
    values: List[Any] = []
    pos, end = field.start, field.end
    while pos < end:
        budget.charge(pos)
        if spec.kind == "double":
            if end - pos < 8:
                raise ParseError("truncated packed double", pos)
            values.append(double_from_bits(int.from_bytes(bytes(data[pos:pos + 8]), "little")))
            pos += 8
        else:
            raw, pos = read_varint(data, pos, end)
            values.append(_scalar(spec.kind, raw))
    return values


def decode_value(data, spec: schema.FieldSpec, field: Field, owner: str, depth: int, budget: Budget) -> List[Any]:
    """The value(s) of a known ``field`` (a list: packed repeated fields carry several)."""
    wire = field.wire_type
    kind = spec.kind
    if kind in _LEN_KINDS:
        if wire != LEN:
            raise ParseError(f"{owner}.{spec.name} has wire type {WIRE_TYPE_NAMES[wire]}, expected LEN", field.offset)
        if kind == "string":
            return [_text(data, field, owner, spec.name)]
        if kind == "bytes":
            return [bytes(data[field.start:field.end])]
        return [decode_message(data, spec.ref, field.start, field.end, depth=depth + 1, budget=budget)]
    if spec.repeated and wire == LEN:
        return _packed(data, spec, field, budget)
    if kind == "double":
        if wire != I64:
            raise ParseError(f"{owner}.{spec.name} has wire type {WIRE_TYPE_NAMES[wire]}, expected I64", field.offset)
        return [double_from_bits(field.value or 0)]
    if wire != VARINT:
        raise ParseError(f"{owner}.{spec.name} has wire type {WIRE_TYPE_NAMES[wire]}, expected VARINT", field.offset)
    return [_scalar(kind, field.value or 0)]


def _merge(old: Message, new: Message) -> Message:
    """Protobuf merge semantics for a singular message field that occurs twice."""
    specs = schema.fields_by_name(old.type)
    for name, value in new.values.items():
        spec = specs.get(name)
        if spec is not None and spec.repeated:
            old.values.setdefault(name, []).extend(value)
        elif isinstance(value, Message) and isinstance(old.values.get(name), Message):
            _merge(old.values[name], value)
        else:
            old.values[name] = value
    old.unknown.extend(new.unknown)
    old.end = max(old.end, new.end)
    return old


def store(message: Message, spec: schema.FieldSpec, values: List[Any]) -> None:
    """Add decoded ``values`` of ``spec`` to ``message`` (append, replace or merge)."""
    if spec.repeated:
        message.values.setdefault(spec.name, []).extend(values)
        return
    for value in values:
        current = message.values.get(spec.name)
        if isinstance(value, Message) and isinstance(current, Message):
            _merge(current, value)
        else:
            message.values[spec.name] = value


def unknown_field(data, field: Field) -> UnknownField:
    if field.wire_type in (LEN, SGROUP):
        return UnknownField(field.number, field.wire_type, bytes(data[field.start:field.end]))
    return UnknownField(field.number, field.wire_type, field.value or 0)


def decode_message(data, type_name: str, start: int = 0, end: Optional[int] = None, *, depth: int = 0,
                   budget: Optional[Budget] = None) -> Message:
    """Decode ``data[start:end]`` as a ``type_name`` message (a key of :data:`schema.MESSAGES`).

    Known fields must have the wire type the schema implies (packed encoding
    is accepted for repeated scalars), strings must be valid UTF-8 and the
    whole span must consist of well-formed fields.  Unknown fields are kept.
    """
    if end is None:
        end = len(data)
    if not 0 <= start <= end <= len(data):
        raise ParseError("message span is outside the buffer", start)
    if depth > MAX_DEPTH:
        raise LimitError("messages nest too deeply", start)
    specs = schema.fields_of(type_name)
    budget = budget if budget is not None else Budget()
    message = Message(type_name, start, end)
    for field in iter_fields(data, start, end):
        budget.charge(field.offset)
        spec = specs.get(field.number)
        if spec is None:
            message.unknown.append(unknown_field(data, field))
            continue
        store(message, spec, decode_value(data, spec, field, type_name, depth, budget))
    return message


def wire_type_ok(spec: schema.FieldSpec, wire_type: int) -> bool:
    """Whether a field of ``spec`` may arrive with ``wire_type``."""
    if spec.kind in _LEN_KINDS:
        return wire_type == LEN
    if spec.repeated and wire_type == LEN:
        return True
    if spec.kind == "double":
        return wire_type == I64
    return wire_type == VARINT
