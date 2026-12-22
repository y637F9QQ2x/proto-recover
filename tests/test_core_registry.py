from __future__ import annotations

from proto_recover.core.message import decode_message
from proto_recover.core.registry import ENUM, ENUM_VALUE, EXTENSION, FIELD, MESSAGE, METHOD, ONEOF, PACKAGE, SERVICE, \
    Registry

from protofixtures import enum, field, file, message, method, service


def decoded(data):
    return decode_message(data, "FileDescriptorProto")


def sample():
    a = decoded(file("a.proto", package="a.b", messages=[
        message("Msg", [field("value", 1, 5), field("choice", 2, 9, oneof=0)],
                nested=[message("Inner")], enums=[enum("Kind", [("KIND_A", 0)])],
                extensions=[field("nested_ext", 100, 5, extendee="Other")],
                oneofs=[b"\x0a\x01c"]),
        message("Other", ranges=[(100, 200)])],
        enums=[enum("Top", [("TOP_A", 0)])], services=[service("Svc", [method("Do", ".a.b.Msg", ".a.b.Msg")])],
        extensions=[field("top_ext", 101, 5, extendee=".a.b.Other")]))
    b = decoded(file("b.proto", package="a", deps=["a.proto"], public=[0], messages=[message("B")]))
    c = decoded(file("c.proto", package="c", deps=["b.proto"], option_deps=["opt.proto"]))
    return Registry([a, b, c], builtins=False)


def test_symbols_and_kinds():
    reg = sample()
    kinds = {name: sym.kind for name, sym in reg.symbols.items()}
    assert kinds["a"] == PACKAGE and kinds["a.b"] == PACKAGE and kinds["c"] == PACKAGE
    assert kinds["a.b.Msg"] == MESSAGE and kinds["a.b.Msg.Inner"] == MESSAGE and kinds["a.b.Msg.value"] == FIELD
    assert kinds["a.b.Msg.c"] == ONEOF and kinds["a.b.Msg.Kind"] == ENUM and kinds["a.b.Msg.KIND_A"] == ENUM_VALUE
    assert kinds["a.b.TOP_A"] == ENUM_VALUE and kinds["a.b.Svc"] == SERVICE and kinds["a.b.Svc.Do"] == METHOD
    assert kinds["a.b.top_ext"] == EXTENSION and kinds["a.b.Msg.nested_ext"] == EXTENSION
    assert reg.find(".a.b.Msg").file == "a.proto" and reg.find("nope") is None
    assert reg.node("a.b.Msg", MESSAGE).get("name") == "Msg" and reg.node("a.b.Msg", ENUM) is None


def test_protoc_lookup_rules():
    reg = sample()
    assert reg.resolve("Inner", "a.b.Msg.value").full_name == "a.b.Msg.Inner"
    assert reg.resolve("Msg", "a.b.Svc.Do").full_name == "a.b.Msg"
    assert reg.resolve("b.Msg", "a.b.Msg.value").full_name == "a.b.Msg"
    assert reg.resolve("a.b.Msg", "c.X").full_name == "a.b.Msg"
    assert reg.resolve(".a.b.Other", "anything").full_name == "a.b.Other"
    # a compound name whose first part resolves to an aggregate must continue inside it
    assert reg.resolve("Msg.Missing", "a.b.Msg.value") is None
    # fields are not aggregates: their name does not capture the first part of a compound name
    assert reg.resolve("value.X", "a.b.Msg.value") is None
    # a single name skips symbols that are not types when looking for a type
    assert reg.resolve("value", "a.b.Msg.Inner.x", types_only=True) is None
    assert reg.resolve("value", "a.b.Msg.Inner.x").kind == FIELD
    assert reg.resolve_type("Kind", "a.b.Msg.value").kind == ENUM
    assert reg.resolve_type("Svc", "a.b.Msg.value") is None


def test_extensions_resolve_relative_extendees():
    reg = sample()
    table = reg.extensions()
    assert table[("a.b.Other", 100)].full_name == "a.b.Msg.nested_ext"
    assert table[("a.b.Other", 101)].full_name == "a.b.top_ext"
    assert reg.extension(".a.b.Other", 101).full_name == "a.b.top_ext" and reg.extension("x", 1) is None
    assert reg.extensions() is table


def test_visibility_and_missing_dependencies():
    reg = sample()
    assert reg.visible_files("c.proto") == {"c.proto", "b.proto", "a.proto", "opt.proto"}
    assert reg.visible_files("b.proto") == {"b.proto", "a.proto"}
    assert reg.visible_files("unknown.proto") == {"unknown.proto"}
    assert reg.missing_dependencies("c.proto") == ["opt.proto"]
    assert reg.missing_dependencies("nope.proto") == []
    bad_index = decoded(file("d.proto", deps=["a.proto"], public=[5]))
    reg.add_file(bad_index)
    assert reg.visible_files("d.proto") == {"d.proto", "a.proto"}


def test_conflicts_are_recorded():
    reg = Registry([decoded(file("a.proto", package="p", messages=[message("M")])),
                    decoded(file("b.proto", package="p", messages=[message("M")]))], builtins=False)
    assert reg.conflicts == ["p.M is defined in a.proto and b.proto"]
    assert reg.add_file(decoded(file("a.proto", package="q"))) is False
    assert "recovered more than once" in reg.conflicts[-1]
    empty = Registry([decoded(file("x.proto", messages=[message("")]))], builtins=False)
    assert "" not in empty.symbols


def test_builtins_cover_protoc_files_unless_recovered():
    reg = Registry([decoded(file("a.proto", package="p"))])
    assert reg.find("google.protobuf.Timestamp").builtin and reg.find("google.protobuf.Timestamp").kind == MESSAGE
    assert reg.find("google.protobuf").kind == PACKAGE
    assert reg.find("google.protobuf.Field.Kind").kind == ENUM
    assert reg.find("google.protobuf.FieldDescriptorProto.Type").kind == ENUM
    assert reg.find("google.protobuf.FileOptions").file == "google/protobuf/descriptor.proto"
    assert reg.find("pb.CppFeatures.StringType").kind == ENUM and reg.find("pb.cpp").kind == EXTENSION
    assert reg.find("pb.file").kind == PACKAGE
    own = decoded(file("google/protobuf/timestamp.proto", package="google.protobuf",
                       messages=[message("Timestamp", [field("seconds", 1, 3)])]))
    reg = Registry([own])
    assert not reg.find("google.protobuf.Timestamp").builtin and reg.find("google.protobuf.Timestamp.seconds")
    assert reg.find("google.protobuf.Any").builtin


def test_conflict_records_follow_the_listed_conflicts(monkeypatch):
    from proto_recover.core import registry as registry_module

    reg = Registry([decoded(file("a.proto", package="p", messages=[message("M"), message("N")])),
                    decoded(file("b.proto", package="p", messages=[message("M"), message("N")]))], builtins=False)
    assert reg.conflict_records == [("p.M is defined in a.proto and b.proto", "p.M", "a.proto", "b.proto"),
                                    ("p.N is defined in a.proto and b.proto", "p.N", "a.proto", "b.proto")]
    assert reg.add_file(decoded(file("a.proto", package="q"))) is False
    assert len(reg.conflict_records) == 2  # only "defined in two files" conflicts have a record
    monkeypatch.setattr(registry_module, "MAX_CONFLICTS", 1)
    capped = Registry([decoded(file("a.proto", package="p", messages=[message("M"), message("N")])),
                       decoded(file("b.proto", package="p", messages=[message("M"), message("N")]))], builtins=False)
    assert len(capped.conflicts) == 2 and capped.conflicts[-1].startswith("more conflicts follow")
    assert [r[1] for r in capped.conflict_records] == ["p.M"]  # a conflict that is not listed has no record
    long_name = "L" * 1200
    cut = Registry([decoded(file("a.proto", package="p", messages=[message(long_name)])),
                    decoded(file("b.proto", package="p", messages=[message(long_name)]))], builtins=False)
    assert cut.conflict_records[0][0] == cut.conflicts[0] and cut.conflicts[0].endswith("...")
