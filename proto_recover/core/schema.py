"""The subset of ``google/protobuf/descriptor.proto`` the decoder knows, as immutable tables.

The message, field and enum names and numbers below follow the public
``descriptor.proto`` (Copyright 2008 Google LLC, BSD 3-Clause license) up to
the 2026 editions additions, plus the language feature sets and first-class
options that ship with ``protoc`` (``cpp_features.proto``,
``java_features.proto``, ``go_features.proto``, ``c_sharp_features.proto``,
``cpp_file_options.proto`` and ``json_enumvalue_options.proto``), so that a
decoded descriptor can be printed back as ``.proto`` source.  Fields the
tables do not list are kept as unknown fields by the decoder.

``kind`` is one of ``string``, ``bytes``, ``bool``, ``int32``, ``int64``,
``uint64``, ``double``, ``enum`` or ``message``; ``ref`` names the message or
enum type of ``enum``/``message`` fields (keys of :data:`MESSAGES` and
:data:`ENUMS`).
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Mapping, NamedTuple, Optional, Tuple

__all__ = [
    "ENUMS", "KNOWN_EXTENSIONS", "MESSAGES", "FieldSpec", "KnownExtension", "enum_name", "enum_number",
    "field_by_name", "fields_by_name", "fields_of",
]


class FieldSpec(NamedTuple):
    number: int
    name: str
    kind: str
    repeated: bool = False
    ref: str = ""


class KnownExtension(NamedTuple):
    """An extension shipped with protoc that descriptors use without the user defining it."""

    extendee: str
    number: int
    full_name: str
    message: str
    files: Tuple[str, ...]


def _f(number: int, name: str, kind: str, ref: str = "") -> FieldSpec:
    return FieldSpec(number, name, kind, False, ref)


def _r(number: int, name: str, kind: str, ref: str = "") -> FieldSpec:
    return FieldSpec(number, name, kind, True, ref)


_UNINTERPRETED = _r(999, "uninterpreted_option", "message", "UninterpretedOption")

_MESSAGE_TABLE: Tuple[Tuple[str, Tuple[FieldSpec, ...]], ...] = (
    ("FileDescriptorSet", (
        _r(1, "file", "message", "FileDescriptorProto"),
    )),
    ("FileDescriptorProto", (
        _f(1, "name", "string"),
        _f(2, "package", "string"),
        _r(3, "dependency", "string"),
        _r(4, "message_type", "message", "DescriptorProto"),
        _r(5, "enum_type", "message", "EnumDescriptorProto"),
        _r(6, "service", "message", "ServiceDescriptorProto"),
        _r(7, "extension", "message", "FieldDescriptorProto"),
        _f(8, "options", "message", "FileOptions"),
        _f(9, "source_code_info", "message", "SourceCodeInfo"),
        _r(10, "public_dependency", "int32"),
        _r(11, "weak_dependency", "int32"),
        _f(12, "syntax", "string"),
        _f(14, "edition", "enum", "Edition"),
        _r(15, "option_dependency", "string"),
    )),
    ("DescriptorProto", (
        _f(1, "name", "string"),
        _r(2, "field", "message", "FieldDescriptorProto"),
        _r(3, "nested_type", "message", "DescriptorProto"),
        _r(4, "enum_type", "message", "EnumDescriptorProto"),
        _r(5, "extension_range", "message", "DescriptorProto.ExtensionRange"),
        _r(6, "extension", "message", "FieldDescriptorProto"),
        _f(7, "options", "message", "MessageOptions"),
        _r(8, "oneof_decl", "message", "OneofDescriptorProto"),
        _r(9, "reserved_range", "message", "DescriptorProto.ReservedRange"),
        _r(10, "reserved_name", "string"),
        _f(11, "visibility", "enum", "SymbolVisibility"),
    )),
    ("DescriptorProto.ExtensionRange", (
        _f(1, "start", "int32"),
        _f(2, "end", "int32"),
        _f(3, "options", "message", "ExtensionRangeOptions"),
    )),
    ("DescriptorProto.ReservedRange", (
        _f(1, "start", "int32"),
        _f(2, "end", "int32"),
    )),
    ("ExtensionRangeOptions", (
        _r(2, "declaration", "message", "ExtensionRangeOptions.Declaration"),
        _f(3, "verification", "enum", "ExtensionRangeOptions.VerificationState"),
        _f(50, "features", "message", "FeatureSet"),
        _UNINTERPRETED,
    )),
    ("ExtensionRangeOptions.Declaration", (
        _f(1, "number", "int32"),
        _f(2, "full_name", "string"),
        _f(3, "type", "string"),
        _f(5, "reserved", "bool"),
        _f(6, "repeated", "bool"),
    )),
    ("FieldDescriptorProto", (
        _f(1, "name", "string"),
        _f(2, "extendee", "string"),
        _f(3, "number", "int32"),
        _f(4, "label", "enum", "FieldDescriptorProto.Label"),
        _f(5, "type", "enum", "FieldDescriptorProto.Type"),
        _f(6, "type_name", "string"),
        _f(7, "default_value", "string"),
        _f(8, "options", "message", "FieldOptions"),
        _f(9, "oneof_index", "int32"),
        _f(10, "json_name", "string"),
        _f(17, "proto3_optional", "bool"),
    )),
    ("OneofDescriptorProto", (
        _f(1, "name", "string"),
        _f(2, "options", "message", "OneofOptions"),
    )),
    ("EnumDescriptorProto", (
        _f(1, "name", "string"),
        _r(2, "value", "message", "EnumValueDescriptorProto"),
        _f(3, "options", "message", "EnumOptions"),
        _r(4, "reserved_range", "message", "EnumDescriptorProto.EnumReservedRange"),
        _r(5, "reserved_name", "string"),
        _f(6, "visibility", "enum", "SymbolVisibility"),
    )),
    ("EnumDescriptorProto.EnumReservedRange", (
        _f(1, "start", "int32"),
        _f(2, "end", "int32"),
    )),
    ("EnumValueDescriptorProto", (
        _f(1, "name", "string"),
        _f(2, "number", "int32"),
        _f(3, "options", "message", "EnumValueOptions"),
    )),
    ("ServiceDescriptorProto", (
        _f(1, "name", "string"),
        _r(2, "method", "message", "MethodDescriptorProto"),
        _f(3, "options", "message", "ServiceOptions"),
    )),
    ("MethodDescriptorProto", (
        _f(1, "name", "string"),
        _f(2, "input_type", "string"),
        _f(3, "output_type", "string"),
        _f(4, "options", "message", "MethodOptions"),
        _f(5, "client_streaming", "bool"),
        _f(6, "server_streaming", "bool"),
    )),
    ("FileOptions", (
        _f(1, "java_package", "string"),
        _f(8, "java_outer_classname", "string"),
        _f(9, "optimize_for", "enum", "FileOptions.OptimizeMode"),
        _f(10, "java_multiple_files", "bool"),
        _f(11, "go_package", "string"),
        _f(16, "cc_generic_services", "bool"),
        _f(17, "java_generic_services", "bool"),
        _f(18, "py_generic_services", "bool"),
        _f(20, "java_generate_equals_and_hash", "bool"),
        _f(23, "deprecated", "bool"),
        _f(27, "java_string_check_utf8", "bool"),
        _f(31, "cc_enable_arenas", "bool"),
        _f(36, "objc_class_prefix", "string"),
        _f(37, "csharp_namespace", "string"),
        _f(39, "swift_prefix", "string"),
        _f(40, "php_class_prefix", "string"),
        _f(41, "php_namespace", "string"),
        _f(44, "php_metadata_namespace", "string"),
        _f(45, "ruby_package", "string"),
        _f(50, "features", "message", "FeatureSet"),
        _UNINTERPRETED,
    )),
    ("MessageOptions", (
        _f(1, "message_set_wire_format", "bool"),
        _f(2, "no_standard_descriptor_accessor", "bool"),
        _f(3, "deprecated", "bool"),
        _f(7, "map_entry", "bool"),
        _f(11, "deprecated_legacy_json_field_conflicts", "bool"),
        _f(12, "features", "message", "FeatureSet"),
        _UNINTERPRETED,
    )),
    ("FieldOptions", (
        _f(1, "ctype", "enum", "FieldOptions.CType"),
        _f(2, "packed", "bool"),
        _f(3, "deprecated", "bool"),
        _f(5, "lazy", "bool"),
        _f(6, "jstype", "enum", "FieldOptions.JSType"),
        _f(10, "weak", "bool"),
        _f(15, "unverified_lazy", "bool"),
        _f(16, "debug_redact", "bool"),
        _f(17, "retention", "enum", "FieldOptions.OptionRetention"),
        _r(19, "targets", "enum", "FieldOptions.OptionTargetType"),
        _r(20, "edition_defaults", "message", "FieldOptions.EditionDefault"),
        _f(21, "features", "message", "FeatureSet"),
        _f(22, "feature_support", "message", "FieldOptions.FeatureSupport"),
        _UNINTERPRETED,
    )),
    ("FieldOptions.EditionDefault", (
        _f(2, "value", "string"),
        _f(3, "edition", "enum", "Edition"),
    )),
    ("FieldOptions.FeatureSupport", (
        _f(1, "edition_introduced", "enum", "Edition"),
        _f(2, "edition_deprecated", "enum", "Edition"),
        _f(3, "deprecation_warning", "string"),
        _f(4, "edition_removed", "enum", "Edition"),
        _f(5, "removal_error", "string"),
    )),
    ("OneofOptions", (
        _f(1, "features", "message", "FeatureSet"),
        _UNINTERPRETED,
    )),
    ("EnumOptions", (
        _f(2, "allow_alias", "bool"),
        _f(3, "deprecated", "bool"),
        _f(6, "deprecated_legacy_json_field_conflicts", "bool"),
        _f(7, "features", "message", "FeatureSet"),
        _UNINTERPRETED,
    )),
    ("EnumValueOptions", (
        _f(1, "deprecated", "bool"),
        _f(2, "features", "message", "FeatureSet"),
        _f(3, "debug_redact", "bool"),
        _f(4, "feature_support", "message", "FieldOptions.FeatureSupport"),
        _UNINTERPRETED,
    )),
    ("ServiceOptions", (
        _f(33, "deprecated", "bool"),
        _f(34, "features", "message", "FeatureSet"),
        _UNINTERPRETED,
    )),
    ("MethodOptions", (
        _f(33, "deprecated", "bool"),
        _f(34, "idempotency_level", "enum", "MethodOptions.IdempotencyLevel"),
        _f(35, "features", "message", "FeatureSet"),
        _UNINTERPRETED,
    )),
    ("UninterpretedOption", (
        _r(2, "name", "message", "UninterpretedOption.NamePart"),
        _f(3, "identifier_value", "string"),
        _f(4, "positive_int_value", "uint64"),
        _f(5, "negative_int_value", "int64"),
        _f(6, "double_value", "double"),
        _f(7, "string_value", "bytes"),
        _f(8, "aggregate_value", "string"),
    )),
    ("UninterpretedOption.NamePart", (
        _f(1, "name_part", "string"),
        _f(2, "is_extension", "bool"),
    )),
    ("FeatureSet", (
        _f(1, "field_presence", "enum", "FeatureSet.FieldPresence"),
        _f(2, "enum_type", "enum", "FeatureSet.EnumType"),
        _f(3, "repeated_field_encoding", "enum", "FeatureSet.RepeatedFieldEncoding"),
        _f(4, "utf8_validation", "enum", "FeatureSet.Utf8Validation"),
        _f(5, "message_encoding", "enum", "FeatureSet.MessageEncoding"),
        _f(6, "json_format", "enum", "FeatureSet.JsonFormat"),
        _f(7, "enforce_naming_style", "enum", "FeatureSet.EnforceNamingStyle"),
        _f(8, "default_symbol_visibility", "enum", "FeatureSet.VisibilityFeature.DefaultSymbolVisibility"),
        _f(9, "enforce_proto_limits", "enum", "FeatureSet.ProtoLimitsFeature.EnforceProtoLimits"),
    )),
    ("SourceCodeInfo", (
        _r(1, "location", "message", "SourceCodeInfo.Location"),
    )),
    ("SourceCodeInfo.Location", (
        _r(1, "path", "int32"),
        _r(2, "span", "int32"),
        _f(3, "leading_comments", "string"),
        _f(4, "trailing_comments", "string"),
        _r(6, "leading_detached_comments", "string"),
    )),
    # Language feature sets and first-class options shipped with protoc.
    ("pb.CppFeatures", (
        _f(1, "legacy_closed_enum", "bool"),
        _f(2, "string_type", "enum", "pb.CppFeatures.StringType"),
        _f(3, "enum_name_uses_string_view", "bool"),
        _f(4, "repeated_type", "enum", "pb.CppFeatures.RepeatedType"),
    )),
    ("pb.JavaFeatures", (
        _f(1, "legacy_closed_enum", "bool"),
        _f(2, "utf8_validation", "enum", "pb.JavaFeatures.Utf8Validation"),
        _f(3, "large_enum", "bool"),
        _f(4, "use_old_outer_classname_default", "bool"),
        _f(5, "nest_in_file_class", "enum", "pb.JavaFeatures.NestInFileClassFeature.NestInFileClass"),
    )),
    ("pb.GoFeatures", (
        _f(1, "legacy_unmarshal_json_enum", "bool"),
        _f(2, "api_level", "enum", "pb.GoFeatures.APILevel"),
        _f(3, "strip_enum_prefix", "enum", "pb.GoFeatures.StripEnumPrefix"),
        _f(4, "optimize_mode", "enum", "pb.GoFeatures.OptimizeModeFeature.OptimizeMode"),
    )),
    ("pb.CSharpFeatures", (
        _f(1, "nullable_reference_types", "bool"),
    )),
    ("pb.file.CppFileOptions", (
        _f(1, "namespace", "string"),
    )),
    ("pb.enumvalue.JsonEnumValueOptions", (
        _f(1, "string", "string"),
    )),
)

_ENUM_TABLE: Tuple[Tuple[str, Tuple[Tuple[int, str], ...]], ...] = (
    ("Edition", (
        (0, "EDITION_UNKNOWN"), (900, "EDITION_LEGACY"), (998, "EDITION_PROTO2"), (999, "EDITION_PROTO3"),
        (1000, "EDITION_2023"), (1001, "EDITION_2024"), (1002, "EDITION_2026"), (9999, "EDITION_UNSTABLE"),
        (1, "EDITION_1_TEST_ONLY"), (2, "EDITION_2_TEST_ONLY"), (99997, "EDITION_99997_TEST_ONLY"),
        (99998, "EDITION_99998_TEST_ONLY"), (99999, "EDITION_99999_TEST_ONLY"), (0x7FFFFFFF, "EDITION_MAX"),
    )),
    ("SymbolVisibility", ((0, "VISIBILITY_UNSET"), (1, "VISIBILITY_LOCAL"), (2, "VISIBILITY_EXPORT"))),
    ("FieldDescriptorProto.Type", (
        (1, "TYPE_DOUBLE"), (2, "TYPE_FLOAT"), (3, "TYPE_INT64"), (4, "TYPE_UINT64"), (5, "TYPE_INT32"),
        (6, "TYPE_FIXED64"), (7, "TYPE_FIXED32"), (8, "TYPE_BOOL"), (9, "TYPE_STRING"), (10, "TYPE_GROUP"),
        (11, "TYPE_MESSAGE"), (12, "TYPE_BYTES"), (13, "TYPE_UINT32"), (14, "TYPE_ENUM"), (15, "TYPE_SFIXED32"),
        (16, "TYPE_SFIXED64"), (17, "TYPE_SINT32"), (18, "TYPE_SINT64"),
    )),
    ("FieldDescriptorProto.Label", ((1, "LABEL_OPTIONAL"), (2, "LABEL_REQUIRED"), (3, "LABEL_REPEATED"))),
    ("FileOptions.OptimizeMode", ((1, "SPEED"), (2, "CODE_SIZE"), (3, "LITE_RUNTIME"))),
    ("FieldOptions.CType", ((0, "STRING"), (1, "CORD"), (2, "STRING_PIECE"))),
    ("FieldOptions.JSType", ((0, "JS_NORMAL"), (1, "JS_STRING"), (2, "JS_NUMBER"))),
    ("FieldOptions.OptionRetention", ((0, "RETENTION_UNKNOWN"), (1, "RETENTION_RUNTIME"), (2, "RETENTION_SOURCE"))),
    ("FieldOptions.OptionTargetType", (
        (0, "TARGET_TYPE_UNKNOWN"), (1, "TARGET_TYPE_FILE"), (2, "TARGET_TYPE_EXTENSION_RANGE"),
        (3, "TARGET_TYPE_MESSAGE"), (4, "TARGET_TYPE_FIELD"), (5, "TARGET_TYPE_ONEOF"), (6, "TARGET_TYPE_ENUM"),
        (7, "TARGET_TYPE_ENUM_ENTRY"), (8, "TARGET_TYPE_SERVICE"), (9, "TARGET_TYPE_METHOD"),
    )),
    ("ExtensionRangeOptions.VerificationState", ((0, "DECLARATION"), (1, "UNVERIFIED"))),
    ("MethodOptions.IdempotencyLevel", ((0, "IDEMPOTENCY_UNKNOWN"), (1, "NO_SIDE_EFFECTS"), (2, "IDEMPOTENT"))),
    ("FeatureSet.FieldPresence", (
        (0, "FIELD_PRESENCE_UNKNOWN"), (1, "EXPLICIT"), (2, "IMPLICIT"), (3, "LEGACY_REQUIRED"),
    )),
    ("FeatureSet.EnumType", ((0, "ENUM_TYPE_UNKNOWN"), (1, "OPEN"), (2, "CLOSED"))),
    ("FeatureSet.RepeatedFieldEncoding", ((0, "REPEATED_FIELD_ENCODING_UNKNOWN"), (1, "PACKED"), (2, "EXPANDED"))),
    ("FeatureSet.Utf8Validation", ((0, "UTF8_VALIDATION_UNKNOWN"), (2, "VERIFY"), (3, "NONE"))),
    ("FeatureSet.MessageEncoding", ((0, "MESSAGE_ENCODING_UNKNOWN"), (1, "LENGTH_PREFIXED"), (2, "DELIMITED"))),
    ("FeatureSet.JsonFormat", ((0, "JSON_FORMAT_UNKNOWN"), (1, "ALLOW"), (2, "LEGACY_BEST_EFFORT"))),
    ("FeatureSet.EnforceNamingStyle", (
        (0, "ENFORCE_NAMING_STYLE_UNKNOWN"), (1, "STYLE2024"), (2, "STYLE_LEGACY"), (3, "STYLE2026"),
    )),
    ("FeatureSet.VisibilityFeature.DefaultSymbolVisibility", (
        (0, "DEFAULT_SYMBOL_VISIBILITY_UNKNOWN"), (1, "EXPORT_ALL"), (2, "EXPORT_TOP_LEVEL"), (3, "LOCAL_ALL"),
        (4, "STRICT"),
    )),
    ("FeatureSet.ProtoLimitsFeature.EnforceProtoLimits", (
        (0, "PROTO_LIMITS_UNKNOWN"), (1, "LEGACY_NO_EXPLICIT_LIMITS"), (2, "PROTO_LIMITS2026"),
    )),
    ("pb.CppFeatures.StringType", ((0, "STRING_TYPE_UNKNOWN"), (1, "VIEW"), (2, "CORD"), (3, "STRING"))),
    ("pb.CppFeatures.RepeatedType", ((0, "REPEATED_TYPE_UNKNOWN"), (1, "LEGACY"), (2, "PROXY"))),
    ("pb.JavaFeatures.Utf8Validation", ((0, "UTF8_VALIDATION_UNKNOWN"), (1, "DEFAULT"), (2, "VERIFY"))),
    ("pb.JavaFeatures.NestInFileClassFeature.NestInFileClass", (
        (0, "NEST_IN_FILE_CLASS_UNKNOWN"), (1, "NO"), (2, "YES"), (3, "LEGACY"),
    )),
    ("pb.GoFeatures.APILevel", ((0, "API_LEVEL_UNSPECIFIED"), (1, "API_OPEN"), (2, "API_HYBRID"), (3, "API_OPAQUE"))),
    ("pb.GoFeatures.StripEnumPrefix", (
        (0, "STRIP_ENUM_PREFIX_UNSPECIFIED"), (1, "STRIP_ENUM_PREFIX_KEEP"), (2, "STRIP_ENUM_PREFIX_GENERATE_BOTH"),
        (3, "STRIP_ENUM_PREFIX_STRIP"),
    )),
    ("pb.GoFeatures.OptimizeModeFeature.OptimizeMode", ((0, "OPTIMIZE_MODE_UNSPECIFIED"), (1, "SPEED"), (2, "CODE_SIZE"))),
)

#: Message type name -> {field number: FieldSpec}.
MESSAGES: Mapping[str, Mapping[int, FieldSpec]] = MappingProxyType(
    {name: MappingProxyType({spec.number: spec for spec in specs}) for name, specs in _MESSAGE_TABLE})
_BY_NAME: Mapping[str, Mapping[str, FieldSpec]] = MappingProxyType(
    {name: MappingProxyType({spec.name: spec for spec in specs}) for name, specs in _MESSAGE_TABLE})
#: Enum type name -> {number: value name} (the first name of a number wins).
ENUMS: Mapping[str, Mapping[int, str]] = MappingProxyType(
    {name: MappingProxyType(dict(reversed(values))) for name, values in _ENUM_TABLE})
_NO_FIELDS: Mapping[str, FieldSpec] = MappingProxyType({})
_ENUM_NUMBERS: Mapping[str, Mapping[str, int]] = MappingProxyType(
    {name: MappingProxyType({label: number for number, label in values}) for name, values in _ENUM_TABLE})

#: (extendee message, extension number) -> the protoc-provided extension.
KNOWN_EXTENSIONS: Mapping[Tuple[str, int], KnownExtension] = MappingProxyType({
    (ext.extendee, ext.number): ext for ext in (
        KnownExtension("FeatureSet", 1000, "pb.cpp", "pb.CppFeatures", ("google/protobuf/cpp_features.proto",)),
        KnownExtension("FeatureSet", 1001, "pb.java", "pb.JavaFeatures", ("google/protobuf/java_features.proto",)),
        KnownExtension("FeatureSet", 1002, "pb.go", "pb.GoFeatures", ("google/protobuf/go_features.proto",)),
        KnownExtension("FeatureSet", 1004, "pb.csharp", "pb.CSharpFeatures",
                       ("google/protobuf/c_sharp_features.proto",)),
        KnownExtension("FileOptions", 990, "pb.file.cpp", "pb.file.CppFileOptions",
                       ("google/protobuf/cpp_file_options.proto", "google/protobuf/cpp_options.proto")),
        KnownExtension("EnumValueOptions", 998, "pb.enumvalue.json", "pb.enumvalue.JsonEnumValueOptions",
                       ("google/protobuf/json_enumvalue_options.proto", "google/protobuf/json_options.proto")),
    )
})


def fields_of(message_type: str) -> Mapping[int, FieldSpec]:
    """``{number: FieldSpec}`` of a known message type (``KeyError`` for an unknown one)."""
    return MESSAGES[message_type]


def fields_by_name(message_type: str) -> Mapping[str, FieldSpec]:
    """``{name: FieldSpec}`` of a known message type (empty for an unknown one)."""
    return _BY_NAME.get(message_type, _NO_FIELDS)


def field_by_name(message_type: str, name: str) -> Optional[FieldSpec]:
    return fields_by_name(message_type).get(name)


def enum_name(enum_type: str, number: int) -> Optional[str]:
    """The value name of ``number`` in a known enum (``None`` when it has none)."""
    table = ENUMS.get(enum_type)
    return table.get(number) if table is not None else None


def enum_number(enum_type: str, name: str) -> Optional[int]:
    table = _ENUM_NUMBERS.get(enum_type)
    return table.get(name) if table is not None else None
