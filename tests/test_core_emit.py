from __future__ import annotations

import pytest

from proto_recover.core import emit as emit_module
from proto_recover.core.emit import COMMENT, KEYWORDS, TRUNCATED, EmitOptions, render_file
from proto_recover.core.message import decode_message
from proto_recover.core.registry import Registry
from proto_recover.core.wire import (EGROUP, SGROUP, encode_double, encode_float, encode_tag, encode_varint,
                                     fixed32_field, fixed64_field, len_field, varint_field, zigzag_encode)

from protofixtures import FIXTURE_FILES, descriptor_blobs, enum, field, file, golden, message, method, service

STRING, INT32, MESSAGE, ENUM, GROUP, BYTES, BOOL = 9, 5, 11, 14, 10, 12, 8
OPTIONAL, REQUIRED, REPEATED = 1, 2, 3


def decoded(data):
    return decode_message(data, "FileDescriptorProto")


def render(*datas, short=True, header=()):
    files = [decoded(d) for d in datas]
    return render_file(files[0], Registry(files), EmitOptions(short_names=short, header=tuple(header)))


@pytest.fixture(scope="module")
def fixture_registry():
    blobs = descriptor_blobs()
    return {b.name: b.file for b in blobs}, Registry([b.file for b in blobs])


@pytest.mark.parametrize("name", FIXTURE_FILES)
@pytest.mark.parametrize("short", [True, False])
def test_fixtures_match_the_protoc_verified_goldens(fixture_registry, name, short):
    files, registry = fixture_registry
    rendered = render_file(files[name], registry, EmitOptions(short_names=short))
    assert rendered.warnings == () and rendered.name == name
    assert rendered.text == golden(name, qualified=not short)


def test_header_lines_are_comments():
    text = render(file("a.proto", syntax="proto3"), header=["line one", "evil\nmessage X {}"]).text
    assert text.startswith("// line one\n// evil\\x0amessage X {}\n\nsyntax = \"proto3\";\n")


def test_imports_of_every_kind():
    text = render(file("a.proto", syntax="editions", edition=1001, deps=["b.proto", "c.proto", "d.proto"],
                       public=[1], weak=[2], option_deps=["o.proto"])).text
    assert 'edition = "2024";' in text
    assert 'import "b.proto";\nimport public "c.proto";\nimport weak "d.proto";\nimport option "o.proto";' in text


def test_unknown_edition_is_reported():
    rendered = render(file("a.proto", syntax="editions", edition=1500))
    assert 'edition = "1500";' in rendered.text and "unknown edition" in rendered.warnings[0]


def test_invalid_identifiers_are_sanitized_and_reported():
    data = file("a.proto", package="good.1bad", messages=[message("Bad Name", [field("x y", 1, INT32)])],
                enums=[enum("E-1", [("A B", 0)])], services=[service("S S", [method("M M", ".x", ".y")])])
    rendered = render(data)
    for clean in ("package good._1bad;", "message Bad_Name {", "int32 x_y = 1;", "enum E_1 {", "A_B = 0;",
                  "service S_S {", "rpc M_M("):
        assert clean in rendered.text, clean
    assert sum("not a valid identifier" in w for w in rendered.warnings) == 6


def test_strings_from_the_binary_cannot_break_out():
    opts = len_field(1, 'x";\nmessage Evil {') + len_field(11, "ok")
    data = file("a.proto", deps=['evil";\nimport "x'], options=opts, syntax="proto2",
                messages=[message("M", [field("s", 1, STRING, default='a"\n}')])])
    text = render(data).text
    assert "message Evil" not in text.replace('message Evil {"', "")
    assert 'option java_package = "x\\";\\nmessage Evil {";' in text
    assert 'import "evil\\";\\nimport \\"x";' in text
    assert '[default = "a\\"\\n}"]' in text
    unescaped = [line.replace("\\\\", "").replace('\\"', "") for line in text.splitlines() if not line.startswith("//")]
    assert all(line.count('"') % 2 == 0 for line in unescaped)


def test_labels_per_syntax():
    fields = [field("a", 1, INT32, OPTIONAL), field("b", 2, INT32, REQUIRED), field("c", 3, INT32, REPEATED)]
    p2 = render(file("a.proto", syntax="proto2", messages=[message("M", fields)])).text
    assert "optional int32 a = 1;" in p2 and "required int32 b = 2;" in p2 and "repeated int32 c = 3;" in p2
    p3 = render(file("a.proto", syntax="proto3", messages=[message("M", fields + [
        field("d", 4, INT32, OPTIONAL, oneof=0, proto3_optional=True)], oneofs=[len_field(1, "_d")])]))
    assert "  int32 a = 1;" in p3.text and "required int32 b = 2;" in p3.text and "optional int32 d = 4;" in p3.text
    assert "oneof" not in p3.text and any("proto3 does not allow" in w for w in p3.warnings)
    ed = render(file("a.proto", syntax="editions", edition=1000, messages=[message("M", fields)]))
    assert "  int32 a = 1;" in ed.text and "  int32 b = 2;" in ed.text and "repeated int32 c = 3;" in ed.text
    assert any("LEGACY_REQUIRED" in w for w in ed.warnings)


def test_defaults_of_every_type():
    fields = [
        field("s", 1, STRING, default="x"), field("b", 2, BYTES, default="\\001\\377"),
        field("e", 3, ENUM, type_name=".p.E", default="E1"), field("t", 4, BOOL, default="true"),
        field("f", 5, 2, default="-inf"), field("d", 6, 1, default="1.5e-07"), field("i", 7, 3, default="-12"),
        field("bad_bytes", 8, BYTES, default="\\q"), field("bad_bool", 9, BOOL, default="yes"),
        field("bad_float", 10, 1, default="1.2.3"), field("bad_enum", 11, ENUM, type_name=".p.E", default="1x"),
        field("bad_int", 12, INT32, default="0x10"), field("msg", 13, MESSAGE, type_name=".p.M", default="x"),
    ]
    rendered = render(file("a.proto", package="p", syntax="proto2", messages=[message("M", fields)],
                           enums=[enum("E", [("E0", 0), ("E1", 1)])]))
    for text in ('[default = "x"]', '[default = "\\001\\377"]', "[default = E1]", "[default = true]",
                 "[default = -inf]", "[default = 1.5e-07]", "[default = -12]"):
        assert text in rendered.text, text
    assert sum("cannot be written" in w for w in rendered.warnings) == 6
    p3 = render(file("a.proto", syntax="proto3", messages=[message("M", [field("s", 1, STRING, default="x")])]))
    assert "[default" not in p3.text and p3.warnings


def test_json_names_are_written_only_when_they_differ():
    fields = [field("foo_bar", 1, INT32, json_name="fooBar"), field("baz", 2, INT32, json_name="custom")]
    text = render(file("a.proto", syntax="proto3", messages=[message("M", fields)])).text
    assert "int32 foo_bar = 1;" in text and 'int32 baz = 2 [json_name = "custom"];' in text


def test_type_names_avoid_keywords_and_shadowing():
    outer = message("Outer", [field("a", 1, MESSAGE, type_name=".p.Status"), field("b", 2, MESSAGE,
                                                                                 type_name=".p.Outer.Status"),
                              field("c", 3, MESSAGE, type_name=".p.message"), field("d", 4, MESSAGE,
                                                                                    type_name=".q.Other"),
                              field("e", 5, MESSAGE, type_name=".missing.Type"), field("f", 6, MESSAGE,
                                                                                       type_name="Status")],
                    nested=[message("Status")])
    data = file("a.proto", package="p", syntax="proto3", deps=["q.proto"],
                messages=[message("Status"), message("message"), outer])
    other = file("q.proto", package="q", syntax="proto3", messages=[message("Other")])
    text = render(data, other).text
    assert "p.Status a = 1;" in text and "  Status b = 2;" in text and "  p.message c = 3;" in text
    assert "q.Other d = 4;" in text and ".missing.Type e = 5;" in text and "  Status f = 6;" in text
    long = render(data, other, short=False).text
    assert ".p.Status a = 1;" in long and ".p.Outer.Status b = 2;" in long and ".q.Other d = 4;" in long
    assert "message" in KEYWORDS and "string" in KEYWORDS


def test_unresolvable_relative_type_names_are_kept_as_written():
    data = file("a.proto", syntax="proto2", messages=[message("M", [
        field("a", 1, MESSAGE, type_name="some.Thing"), field("b", 2, MESSAGE, type_name="bad name"),
        field("c", 3, None, type_name="Inner"), field("d", 4, None, type_name="Kind")],
        nested=[message("Inner")], enums=[enum("Kind", [("K", 0)])])])
    text = render(data).text
    assert "optional some.Thing a = 1;" in text and "optional .bad_name b = 2;" in text
    assert "optional Inner c = 3;" in text and "optional Kind d = 4;" in text


def test_maps_groups_and_oneofs():
    entry = message("ValuesEntry", [field("key", 1, STRING), field("value", 2, MESSAGE, type_name=".p.M.Inner")],
                    options=varint_field(7, 1))
    bad_entry = message("BadEntry", [field("key", 1, 2), field("value", 2, INT32)], options=varint_field(7, 1))
    group = message("Result", [field("url", 1, STRING)])
    fields = [field("values", 1, MESSAGE, REPEATED, ".p.M.ValuesEntry"),
              field("bad", 2, MESSAGE, REPEATED, ".p.M.BadEntry"),
              field("result", 3, GROUP, OPTIONAL, ".p.M.Result"),
              field("x", 4, INT32, oneof=0), field("y", 5, STRING, oneof=0), field("z", 6, INT32, oneof=7),
              field("other", 7, GROUP, OPTIONAL, ".p.Elsewhere")]
    rendered = render(file("a.proto", package="p", syntax="proto2", messages=[
        message("M", fields, nested=[message("Inner"), entry, bad_entry, group],
                oneofs=[len_field(1, "choice"), len_field(1, "empty")]), message("Elsewhere")]))
    text = rendered.text
    assert "map<string, Inner> values = 1;" in text and "repeated BadEntry bad = 2;" in text
    assert "optional group Result = 3 {\n    optional string url = 1;\n  }" in text
    assert "oneof choice {\n    int32 x = 4;\n    string y = 5;\n  }" in text
    assert "names oneof 7" in "\n".join(rendered.warnings) and "has no fields" in "\n".join(rendered.warnings)
    assert "message BadEntry" in text and any("map entry that no map field uses" in w for w in rendered.warnings)
    assert "optional Elsewhere other = 7;" in text and any("cannot be written as a group" in w
                                                         for w in rendered.warnings)


def test_fields_that_share_one_map_entry_are_each_written_as_a_map_with_a_note():
    # protoc gives every map field an entry of its own; a later field that names the first one's entry once
    # referred to it as a message that was never declared, with no note
    entry = message("EEntry", [field("key", 1, STRING), field("value", 2, INT32)], options=varint_field(7, 1))
    rendered = render(file("c.proto", messages=[message("M", [
        field("e", 1, MESSAGE, REPEATED, ".M.EEntry"), field("x", 2, INT32),
        field("other", 7, MESSAGE, REPEATED, ".M.EEntry")], nested=[entry])]))
    note = ("field 'other' uses the map entry M.EEntry of an earlier field, which protoc cannot express; it is "
            "written as a map of its own, which protoc gives an entry message of its own")
    assert rendered.text == ('syntax = "proto2";\n\nmessage M {\n  map<string, int32> e = 1;\n  optional int32 x = 2;\n'
                             f"  {COMMENT} {note}\n  map<string, int32> other = 7;\n}}\n")
    assert rendered.warnings == (note,)


def test_field_problems():
    rendered = render(file("a.proto", syntax="proto2", messages=[message("M", [
        field("nothing", 1, None), field("zero", 0, INT32), field("huge", 1 << 29, INT32)])]))
    assert "optional bytes nothing = 1;" in rendered.text
    assert sum("invalid number" in w for w in rendered.warnings) == 2 and any("no type" in w for w in rendered.warnings)


def test_enums_reserved_ranges_and_names():
    data = file("a.proto", syntax="proto2", enums=[
        enum("E", [("A", 0), ("option", 1)], reserved=[(5, 5), (10, 20), (100, 2147483647)],
             reserved_names=["OLD"]), enum("Empty", [])],
        messages=[message("M", reserved=[(50, 51), (60, 71), (1000, 536870912)], reserved_names=["old"],
                          ranges=[(100, 200), (300, 301), (1000, 536870912)])])
    rendered = render(data)
    assert "reserved 5, 10 to 20, 100 to max;" in rendered.text and 'reserved "OLD";' in rendered.text
    assert "reserved 50, 60 to 70, 1000 to max;" in rendered.text and 'reserved "old";' in rendered.text
    assert "extensions 100 to 199;\n  extensions 300;\n  extensions 1000 to max;" in rendered.text
    assert any("keyword" in w for w in rendered.warnings) and any("no values" in w for w in rendered.warnings)
    editions = render(file("a.proto", syntax="editions", edition=1000,
                           messages=[message("M", reserved_names=["ok_name", "bad name"])]))
    assert "reserved ok_name;" in editions.text and any("not identifiers" in w for w in editions.warnings)
    only_bad = render(file("a.proto", syntax="editions", edition=1000, messages=[message("M", reserved_names=["1"])]))
    assert "reserved" not in only_bad.text.replace("reserved names", "")


def test_services_and_methods():
    data = file("a.proto", package="p", syntax="proto3", messages=[message("Req"), message("stream")], services=[
        service("S", [method("A", ".p.Req", ".p.Req", client=True, server=True),
                      method("B", ".p.stream", ".p.Req", options=varint_field(34, 2)),
                      b"\x0a\x01C\x12\x05.p.Rq"])])
    rendered = render(data)
    assert "rpc A(stream Req) returns (stream Req);" in rendered.text
    assert "rpc B(p.stream) returns (Req) {\n    option idempotency_level = IDEMPOTENT;\n  }" in rendered.text
    assert any("lacks an input or output type" in w for w in rendered.warnings)


def test_extensions_and_extension_groups():
    group = message("Grp", [field("v", 1, INT32)])
    data = file("a.proto", package="p", syntax="proto2", messages=[message("Base", ranges=[(100, 500)]), group],
                extensions=[field("a", 100, INT32, extendee=".p.Base"), field("b", 101, INT32, extendee=".p.Base"),
                            field("grp", 102, GROUP, OPTIONAL, ".p.Grp", extendee=".p.Base"),
                            field("c", 103, INT32, extendee="")])
    rendered = render(data)
    assert "extend Base {\n  optional int32 a = 100;\n  optional int32 b = 101;\n  optional group Grp = 102 {" in \
        rendered.text
    assert "message Grp" not in rendered.text
    assert any("without an extended message" in w for w in rendered.warnings)


def test_unknown_descriptor_fields_are_reported():
    data = file("a.proto", syntax="proto2", extra=varint_field(90, 1), messages=[
        message("M", [field("x", 1, INT32, extra=varint_field(91, 1))], extra=varint_field(92, 1))],
        enums=[enum("E", [("A", 0)]) + varint_field(93, 1)], services=[service("S") + varint_field(94, 1)])
    warnings = "\n".join(render(data).warnings)
    for number in ("90", "91", "92", "93", "94"):
        assert f"({number})" in warnings


def options_file(field_options: bytes, *, ext_type=STRING, ext_label=OPTIONAL, ext_type_name="", deps=("o.proto",),
                 syntax="proto2"):
    ext = field("opt", 50000, ext_type, ext_label, ext_type_name, extendee=".google.protobuf.FieldOptions")
    definitions = file("o.proto", package="o", syntax="proto2", deps=["google/protobuf/descriptor.proto"],
                       extensions=[ext], enums=[enum("Color", [("RED", 0), ("BLUE", 1)])],
                       messages=[message("Info", [field("name", 1, STRING), field("tags", 2, INT32, REPEATED),
                                                  field("color", 3, ENUM, type_name=".o.Color"),
                                                  field("sub", 4, GROUP, type_name=".o.Info.Sub"),
                                                  field("inner", 5, MESSAGE, type_name=".o.Info")],
                                         nested=[message("Sub", [field("q", 1, INT32)])], ranges=[(100, 200)]),
                                 ],)
    user = file("u.proto", package="u", syntax=syntax, deps=list(deps),
                messages=[message("M", [field("f", 1, INT32, options=field_options)])])
    return user, definitions


@pytest.mark.parametrize("ext_type, payload, expected", [
    (STRING, len_field(50000, "hi"), '(o.opt) = "hi"'),
    (BYTES, len_field(50000, b"\x00"), '(o.opt) = "\\000"'),
    (BOOL, varint_field(50000, 1), "(o.opt) = true"),
    (INT32, varint_field(50000, (1 << 64) - 3), "(o.opt) = -3"),
    (3, varint_field(50000, (1 << 64) - 3), "(o.opt) = -3"),
    (4, varint_field(50000, 7), "(o.opt) = 7"),
    (13, varint_field(50000, (1 << 32) + 5), "(o.opt) = 5"),
    (17, varint_field(50000, zigzag_encode(-9)), "(o.opt) = -9"),
    (18, varint_field(50000, zigzag_encode(10**12)), "(o.opt) = 1000000000000"),
    (7, fixed32_field(50000, 0xFFFFFFFF), "(o.opt) = 4294967295"),
    (15, fixed32_field(50000, 0xFFFFFFFF), "(o.opt) = -1"),
    (2, encode_tag(50000, 5) + encode_float(0.1), "(o.opt) = 0.1"),
    (6, fixed64_field(50000, 2**63), "(o.opt) = 9223372036854775808"),
    (16, fixed64_field(50000, -2), "(o.opt) = -2"),
    (1, encode_tag(50000, 1) + encode_double(-0.25), "(o.opt) = -0.25"),
])
def test_custom_option_scalars(ext_type, payload, expected):
    user, definitions = options_file(payload, ext_type=ext_type)
    rendered = render(user, definitions)
    assert f"[{expected}]" in rendered.text and not rendered.warnings


def test_custom_option_enums_packed_and_repeated():
    user, definitions = options_file(varint_field(50000, 1) + varint_field(50000, 7), ext_type=ENUM,
                                     ext_type_name=".o.Color", ext_label=REPEATED)
    assert "[(o.opt) = BLUE, (o.opt) = 7]" in render(user, definitions).text
    user, definitions = options_file(len_field(50000, encode_varint(1) + encode_varint(0)), ext_type=INT32,
                                     ext_label=REPEATED)
    assert "[(o.opt) = 1, (o.opt) = 0]" in render(user, definitions).text
    user, definitions = options_file(len_field(50000, b"\x00\x00\x80\x3f"), ext_type=2, ext_label=REPEATED)
    assert "[(o.opt) = 1.0]" in render(user, definitions).text
    user, definitions = options_file(len_field(50000, b"\x00\x00\x80"), ext_type=2, ext_label=REPEATED)
    assert render(user, definitions).warnings


def test_custom_option_messages_as_aggregates():
    sub = encode_tag(4, SGROUP) + varint_field(1, 3) + encode_tag(4, EGROUP)
    info = len_field(1, "n") + len_field(2, encode_varint(1) + encode_varint(2)) + varint_field(3, 1) + sub + \
        len_field(5, len_field(1, "deep"))
    user, definitions = options_file(len_field(50000, info), ext_type=MESSAGE, ext_type_name=".o.Info")
    text = render(user, definitions).text
    assert '[(o.opt) = { name: "n" tags: 1 tags: 2 color: BLUE Sub { q: 3 } inner { name: "deep" } }]' in text
    user, definitions = options_file(len_field(50000, b""), ext_type=MESSAGE, ext_type_name=".o.Info")
    assert "[(o.opt) = {}]" in render(user, definitions).text


@pytest.mark.parametrize("payload", [
    len_field(50000, varint_field(99, 1)),          # unknown field in the aggregate
    len_field(50000, b"\xff"),                       # not a message
    len_field(50000, varint_field(1, 1)),           # wrong wire type for a string field
])
def test_custom_option_messages_that_cannot_be_printed(payload):
    user, definitions = options_file(payload, ext_type=MESSAGE, ext_type_name=".o.Info")
    rendered = render(user, definitions)
    assert "[(o.opt)" not in rendered.text and rendered.warnings


def test_aggregate_extension_fields_and_missing_types():
    user, definitions = options_file(len_field(50000, len_field(150, "e")), ext_type=MESSAGE, ext_type_name=".o.Info")
    info_ext = field("info_ext", 150, STRING, extendee=".o.Info")
    definitions = definitions + len_field(7, info_ext)
    assert '[(o.opt) = { [o.info_ext]: "e" }]' in render(user, definitions).text
    user, definitions = options_file(len_field(50000, b""), ext_type=MESSAGE, ext_type_name=".o.Missing")
    assert render(user, definitions).warnings
    user, definitions = options_file(len_field(50000, b""), ext_type=MESSAGE, ext_type_name="Relative.Missing")
    assert render(user, definitions).warnings


def test_custom_options_that_are_unknown_or_not_imported():
    user, definitions = options_file(varint_field(50000, 1), ext_type=BOOL, deps=())
    rendered = render(user, definitions)
    assert "does not import" in rendered.warnings[0] and "[(o.opt)" not in rendered.text
    user, _definitions = options_file(varint_field(50001, 1))
    rendered = render(user)
    assert "option field 50001 of FieldOptions = 1 is not printed" in rendered.warnings[0]
    user, definitions = options_file(varint_field(50000, 1), ext_type=STRING)
    assert "does not match" in render(user, definitions).warnings[0]


def test_feature_options_and_language_features():
    cpp = len_field(1000, varint_field(2, 1) + varint_field(9, 1))
    features = varint_field(1, 2) + cpp
    data = file("a.proto", syntax="editions", edition=1000, deps=["google/protobuf/cpp_features.proto"],
                options=len_field(50, features), messages=[message("M", [
                    field("x", 1, INT32, options=len_field(21, varint_field(4, 3) + len_field(1001, b"")))])])
    rendered = render(data)
    assert "option features.field_presence = IMPLICIT;" in rendered.text
    assert "option features.(pb.cpp).string_type = VIEW;" in rendered.text
    assert "[features.utf8_validation = NONE]" in rendered.text
    assert any("unknown fields" in w for w in rendered.warnings)
    assert any("feature extension 1001" in w for w in rendered.warnings)
    bad = file("a.proto", syntax="editions", edition=1000, deps=["google/protobuf/cpp_features.proto"],
               options=len_field(50, varint_field(1000, 1) + len_field(1000, b"\xff")))
    assert sum("pb.CppFeatures" in w or "unexpected encoding" in w for w in render(bad).warnings) == 2


def test_user_defined_feature_extensions():
    ext = field("mine", 9995, MESSAGE, type_name=".o.Feat", extendee=".google.protobuf.FeatureSet")
    scalar = field("plain", 9996, INT32, extendee=".google.protobuf.FeatureSet")
    definitions = file("o.proto", package="o", syntax="proto2", extensions=[ext, scalar],
                       messages=[message("Feat", [field("level", 1, INT32), field("sub", 2, MESSAGE,
                                                                                  type_name=".o.Feat")])])
    data = file("a.proto", syntax="editions", edition=1000, deps=["o.proto"],
                options=len_field(50, len_field(9995, varint_field(1, 4)) + varint_field(9996, 3)))
    text = render(data, definitions).text
    assert "option features.(o.mine).level = 4;" in text and "option features.(o.plain) = 3;" in text
    nested = file("a.proto", syntax="editions", edition=1000, deps=["o.proto"],
                  options=len_field(50, len_field(9995, len_field(2, varint_field(1, 1)))))
    assert "option features.(o.mine) = { sub { level: 1 } };" in render(nested, definitions).text
    hidden = file("a.proto", syntax="editions", edition=1000, options=len_field(50, varint_field(9996, 3)))
    assert "does not import" in render(hidden, definitions).warnings[0]


def test_first_class_options_and_enum_value_options():
    data = file("a.proto", syntax="editions", edition=1002,
                deps=["google/protobuf/cpp_options.proto", "google/protobuf/json_options.proto"],
                options=len_field(990, len_field(1, "ns")),
                enums=[enum("E", [("A", 0, len_field(998, len_field(1, "a"))), ("B", 1, varint_field(1, 1))],
                            options=varint_field(2, 1))])
    text = render(data).text
    assert 'option (pb.file.cpp) = { namespace: "ns" };' in text
    assert 'A = 0 [(pb.enumvalue.json) = { string: "a" }];' in text and "B = 1 [deprecated = true];" in text
    assert "option allow_alias = true;" in text


def test_uninterpreted_options():
    def unint(parts, **values):
        out = b"".join(len_field(2, len_field(1, n) + varint_field(2, int(e))) for n, e in parts)
        if "ident" in values:
            out += len_field(3, values["ident"])
        if "pos" in values:
            out += varint_field(4, values["pos"])
        if "neg" in values:
            out += varint_field(5, values["neg"])
        if "dbl" in values:
            out += encode_tag(6, 1) + encode_double(values["dbl"])
        if "string" in values:
            out += len_field(7, values["string"])
        if "agg" in values:
            out += len_field(8, values["agg"])
        return len_field(999, out)

    options = (unint([("my", True), ("field", False)], ident="VALUE") + unint([("a", False)], pos=5)
               + unint([("b", False)], neg=(1 << 64) - 2) + unint([("c", False)], dbl=0.5)
               + unint([("d", False)], string=b"s") + unint([("e", False)], agg="x: 1")
               + unint([("bad name", False)], pos=1) + unint([("f", False)]) + unint([("g", False)], agg="}"))
    rendered = render(file("a.proto", syntax="proto2", options=options))
    for text in ("option (my).field = VALUE;", "option a = 5;", "option b = -2;", "option c = 0.5;",
                 'option d = "s";', "option e = { x: 1 };"):
        assert text in rendered.text, text
    assert sum("uninterpreted option" in w for w in rendered.warnings) == 3


def uninterpreted_aggregate(name: str, value: str) -> bytes:
    """FileOptions.uninterpreted_option ``name`` with the aggregate value ``value``."""
    return len_field(999, len_field(2, len_field(1, name) + varint_field(2, 0)) + len_field(8, value))


def test_aggregate_values_that_would_change_the_parse_are_not_printed():
    # the text between "/*" and "*/" would become a comment for protoc; raw control characters reach the file
    rendered = render(file("a.proto", syntax="proto2", options=uninterpreted_aggregate("a", "/* ")
                           + uninterpreted_aggregate("b", "*/ x\r\x01")))
    # no option statement carries the value; the explanatory comment may name the (validated) option
    assert "option a =" not in rendered.text and "option b =" not in rendered.text
    assert "// [proto-recover] uninterpreted option a has no printable value" in rendered.text
    assert sum("has no printable value" in w for w in rendered.warnings) == 2
    assert "/*" not in rendered.text and "*/" not in rendered.text
    assert "\r" not in rendered.text and "\x01" not in rendered.text
    for bad in ('x: "open', "x: 'open", "x: 1 //", "x { y: 1", "x: 1 }"):
        rendered = render(file("a.proto", syntax="proto2", options=uninterpreted_aggregate("c", bad)))
        assert "option c =" not in rendered.text and bad not in rendered.text, bad
        assert "has no printable value" in rendered.warnings[0], bad
    kept = render(file("a.proto", syntax="proto2", options=uninterpreted_aggregate("d", 'name: "http://x/*y"')
                       + uninterpreted_aggregate("e", "s: 'it\\'s // fine'")))
    assert 'option d = { name: "http://x/*y" };' in kept.text and not kept.warnings
    assert "option e = { s: 'it\\'s // fine' };" in kept.text


def test_enum_option_values_outside_the_enum():
    rendered = render(file("a.proto", syntax="proto2", options=varint_field(9, 7)))
    assert "option optimize_for =" not in rendered.text and "does not define" in rendered.warnings[0]


def test_schema_aggregates_and_their_unknown_fields():
    defaults = len_field(20, varint_field(3, 1000) + len_field(2, "true") + varint_field(77, 1))
    support = len_field(22, varint_field(1, 1000) + len_field(3, "soon"))
    data = file("a.proto", syntax="proto2", messages=[message("M", [field("x", 1, BOOL, options=defaults + support
                                                                           + varint_field(19, 4) + varint_field(17, 2))])])
    rendered = render(data)
    assert ('[retention = RETENTION_SOURCE, targets = TARGET_TYPE_FIELD, edition_defaults = { value: "true" edition: '
            'EDITION_2023 }, feature_support = { edition_introduced: EDITION_2023 deprecation_warning: "soon" }]'
            ) in rendered.text
    assert any("unknown fields" in w for w in rendered.warnings)


def test_message_options_skip_map_entry_and_visibility():
    data = file("a.proto", syntax="editions", edition=1001, messages=[
        message("M", options=varint_field(3, 1) + varint_field(7, 1), visibility=2),
        message("L", visibility=1)], enums=[enum("E", [("A", 0)], visibility=1)])
    rendered = render(data)
    assert "export message M {" in rendered.text and "option deprecated = true;" in rendered.text
    assert "map_entry" not in rendered.text and "local message L {" in rendered.text and "local enum E {" in rendered.text


def test_editions_group_fields_and_proto3_extensions():
    data = file("a.proto", syntax="editions", edition=1000, messages=[message("M", [
        field("g", 1, GROUP, OPTIONAL, ".M.G")], nested=[message("G")])])
    rendered = render(data)
    assert "G g = 1;" in rendered.text and "message G {" in rendered.text
    ext = render(file("a.proto", syntax="proto3", extensions=[field("x", 50000, INT32, extendee=".google.protobuf.FileOptions")],
                      deps=["google/protobuf/descriptor.proto"]))
    assert "extend google.protobuf.FileOptions {\n  int32 x = 50000;\n}" in ext.text


def test_note_comments_start_with_the_marker():
    rendered = render(file("a.proto", syntax="editions", edition=7))
    assert rendered.text.splitlines()[0].startswith(COMMENT)


def test_extendee_and_rpc_types_are_written_for_protocs_lookup_of_any_symbol():
    # protoc resolves an extendee and an rpc's types with LOOKUP_ALL: the field Holder.Base and the method
    # S.Ping shadow the messages of those names, so the short names would not compile
    data = file("a.proto", package="pkg", messages=[
        message("Ping"), message("Pong"), message("Base", ranges=[(100, 200)]),
        message("Holder", [field("Base", 1, INT32, OPTIONAL)],
                extensions=[field("ext", 100, INT32, OPTIONAL, extendee=".pkg.Base")])],
        services=[service("S", [method("Ping", ".pkg.Ping", ".pkg.Pong")])])
    text = render(data).text
    assert "  extend pkg.Base {" in text and "extend Base {" not in text
    assert "rpc Ping(pkg.Ping) returns (Pong);" in text


def test_file_options_are_written_for_the_package_scope():
    # protoc interprets file options inside package + ".dummy": the message a.b.a shadows the package a
    opts = file("opts.proto", package="a", extensions=[
        field("opt", 50000, INT32, OPTIONAL, extendee=".google.protobuf.FileOptions")])
    main = file("main.proto", package="a.b", deps=["opts.proto"], options=varint_field(50000, 7),
                messages=[message("a", [field("x", 1, INT32, OPTIONAL)])])
    text = render(main, opts).text
    assert "option (.a.opt) = 7;" in text and "option (a.opt)" not in text
    plain = file("main.proto", package="a.b", deps=["opts.proto"], options=varint_field(50000, 7),
                 messages=[message("m", [field("x", 1, INT32, OPTIONAL)])])
    assert "option (a.opt) = 7;" in render(plain, opts).text


def test_extension_group_bodies_keep_the_message_order_protoc_recorded():
    # protoc records a group's body where its extend block stands: message_type [Foo, A, ExtGroup, B, M] and
    # M.nested_type [N, Inner, P]; printing the blocks last moved ExtGroup and Inner to the end on recompiling
    data = file("g.proto", package="p", syntax="proto2", messages=[
        message("Foo", ranges=[(100, 200)]), message("A"), message("ExtGroup", [field("x", 1, INT32)]), message("B"),
        message("M", [field("a", 1, INT32)], nested=[message("N"), message("Inner", [field("y", 1, INT32)]),
                                                     message("P")],
                extensions=[field("inner", 101, GROUP, OPTIONAL, ".p.M.Inner", extendee=".p.Foo"),
                            field("plain", 102, INT32, OPTIONAL, extendee=".p.Foo")])],
        extensions=[field("before", 103, INT32, OPTIONAL, extendee=".p.Foo"),
                    field("extgroup", 100, GROUP, OPTIONAL, ".p.ExtGroup", extendee=".p.Foo"),
                    field("after", 104, INT32, OPTIONAL, extendee=".p.Foo")])
    text = render(data).text
    order = [text.index(marker) for marker in (
        "message Foo {", "message A {",
        "extend Foo {\n  optional int32 before = 103;\n  optional group ExtGroup = 100 {",
        "message B {", "message M {", "  message N {", "  extend Foo {\n    optional group Inner = 101 {",
        "  message P {", "  extend Foo {\n    optional int32 plain = 102;",
        "extend Foo {\n  optional int32 after = 104;")]
    assert order == sorted(order), text
    for once in ("group ExtGroup", "group Inner", "before = 103", "after = 104", "plain = 102"):
        assert text.count(once) == 1, once


def test_custom_options_take_the_definition_the_file_imports():
    # two files define field option 50000 (Go's "warn" registration conflict policy lets a binary hold both);
    # the one this file imports names the option, whichever was registered first
    first = file("a_opts.proto", package="a", deps=["google/protobuf/descriptor.proto"],
                 extensions=[field("x", 50000, STRING, OPTIONAL, extendee=".google.protobuf.FieldOptions")])
    second = file("b_opts.proto", package="b", deps=["google/protobuf/descriptor.proto"],
                  extensions=[field("y", 50000, INT32, OPTIONAL, extendee=".google.protobuf.FieldOptions")])
    user = file("use_b.proto", package="u", deps=["b_opts.proto"],
                messages=[message("M", [field("f", 1, INT32, OPTIONAL, options=varint_field(50000, 5))])])
    files = [decoded(d) for d in (first, second, user)]
    registry = Registry(files)
    rendered = render_file(files[2], registry)
    assert "optional int32 f = 1 [(b.y) = 5];" in rendered.text and rendered.warnings == ()
    assert registry.extension("google.protobuf.FieldOptions", 50000).full_name == "a.x"  # the first, without a view
    assert registry.extension(".google.protobuf.FieldOptions", 50000, {"b_opts.proto"}).full_name == "b.y"
    assert registry.extension("google.protobuf.FieldOptions", 50000, set()).full_name == "a.x"
    assert registry.extension("google.protobuf.FieldOptions", 50001, {"b_opts.proto"}) is None
    neither = file("use_none.proto", package="n", messages=[message("M", [field("f", 1, INT32, OPTIONAL,
                                                                             options=varint_field(50000, 5))])])
    alone = render_file(decoded(neither), Registry(files + [decoded(neither)]))
    assert "option (a.x) is defined in a_opts.proto, which this file does not import" in alone.warnings


def test_a_proto2_string_default_that_is_not_utf8_is_written_as_its_bytes():
    # descriptor.proto is proto2: protoc and the runtimes keep such a default as raw bytes
    data = file("u.proto", package="u", syntax="proto2", options=len_field(11, b"ex.com/\xff;u"), messages=[
        message("M", [field("s", 1, STRING, OPTIONAL, default=b"\xff\xfe"), field("t", 2, STRING, OPTIONAL)])])
    rendered = render(data)
    assert 'optional string s = 1 [default = "\\377\\376"];' in rendered.text
    assert "optional string t = 2;" in rendered.text and 'option go_package = "ex.com/\\377;u";' in rendered.text
    assert rendered.text.isascii() and rendered.warnings == ()


def code_braces(text: str) -> list:
    """The ``{`` and ``}`` of ``text`` outside comments and string literals, in order."""
    found = []
    for line in text.split("\n"):
        if line.lstrip().startswith("//"):
            continue
        quote, escaped = "", False
        for char in line:
            if quote:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == quote:
                    quote = ""
            elif char in "'\"":
                quote = char
            elif char in "{}":
                found.append(char)
    return found


def test_output_cut_at_any_point_stays_within_its_budget_and_closes_its_blocks(monkeypatch, fixture_registry):
    files, registry = fixture_registry
    for name in FIXTURE_FILES:
        full = render_file(files[name], registry).text
        step = max(1, len(full) // 50)
        for limit in range(len(TRUNCATED) + 30, len(full) + step, step):
            monkeypatch.setattr(emit_module, "output_budget", lambda size, limit=limit: limit)
            rendered = render_file(files[name], registry)
            assert len(rendered.text) <= max(limit, len(full)), (name, limit)
            if rendered.text == full:
                continue
            assert len(rendered.text) <= limit and rendered.text.rstrip("\n").split("\n")[-1].lstrip("} ") in (
                "", TRUNCATED), (name, limit)
            assert TRUNCATED in rendered.text and any("output was truncated" in w for w in rendered.warnings)
            depth = 0
            for brace in code_braces(rendered.text):
                depth += 1 if brace == "{" else -1
                assert depth >= 0, (name, limit)
            assert depth == 0, (name, limit)


def test_long_notes_are_cut_short():
    unknown = b"".join(varint_field(1000 + number, 1) for number in range(400))
    rendered = render(file("a.proto", messages=[message("M", extra=unknown)]))
    [note] = [w for w in rendered.warnings if "does not know" in w]
    assert len(note) <= emit_module.MAX_NOTE + 30 and note.endswith(" characters)") and "(1000, 1001, " in note
