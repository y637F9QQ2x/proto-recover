"""Behavior found on real binaries: empty method bodies, guessed lengths, gogo-style registrations."""

from __future__ import annotations

import gzip
import io

from proto_recover.core.emit import render_file
from proto_recover.core.image import MemoryImage, Region
from proto_recover.core.locate import locate
from proto_recover.core.message import decode_message
from proto_recover.core.recover import analyze_image, export_plan
from proto_recover.core.registry import Registry
from proto_recover.core.report import export_json, markdown_report, plaintext_report
from proto_recover.core.wire import len_field, varint_field

from protofixtures import field, file, marshal_bytes, message, method, service


def gz(data: bytes) -> bytes:
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0) as handle:
        handle.write(data)
    return out.getvalue()


def test_empty_method_options_keep_an_empty_body():
    data = file("s.proto", package="s", syntax="proto3", messages=[message("M")], services=[
        service("S", [method("A", ".s.M", ".s.M", options=b""), method("B", ".s.M", ".s.M")])])
    raw = bytearray(data)
    # method A carries an empty options message (protoc writes one for "rpc A(M) returns (M) {}")
    decoded = decode_message(bytes(raw), "FileDescriptorProto")
    a = next(decoded.messages("service")).list("method")[0]
    a.values["options"] = decode_message(b"", "MethodOptions")
    text = render_file(decoded, Registry([decoded])).text
    assert "rpc A(M) returns (M) {}" in text and "rpc B(M) returns (M);" in text


def test_a_whole_gzip_stream_must_be_a_strictly_plausible_proto_file():
    good = file("a.proto", package="a", syntax="proto3")
    assert [f.method for f in locate(MemoryImage([Region(0, gz(good))])).found] == ["gzip"]
    # an OpenAPI document whose first field happens to look like a name (kubectl embeds one gzipped)
    openapi = len_field(1, "2.0") + len_field(2, b"\n\nKubernetes\x12\x07v1.21.2") + len_field(3, "host")
    assert locate(MemoryImage([Region(0, gz(openapi))])).found == ()
    not_proto = file("2.0", package="a", syntax="proto3")
    assert locate(MemoryImage([Region(0, gz(not_proto))])).found == ()


def test_marshal_lengths_are_guesses_and_checked_strictly():
    sloppy = file("m.proto", package="bad package", syntax="proto3")
    found = locate(MemoryImage([Region(0, marshal_bytes(sloppy))])).found
    assert found == ()


def gogo_like():
    gogo = file("gogo.proto", package="gogoproto", syntax="proto2", deps=["google/protobuf/descriptor.proto"],
                extensions=[field("getters_all", 63001, 8, extendee=".google.protobuf.FileOptions")])
    private_descriptor = file("descriptor.proto", package="google.protobuf", syntax="proto2",
                              messages=[message("FileOptions")])
    user = file("api/user.proto", package="api", syntax="proto3",
                deps=["github.com/gogo/protobuf/gogoproto/gogo.proto"], options=varint_field(63001, 0),
                messages=[message("User", [field("id", 1, 3)])])
    return [gogo, private_descriptor, user]


def test_imports_by_a_longer_path_resolve_to_the_registered_file():
    files = [decode_message(d, "FileDescriptorProto") for d in gogo_like()]
    registry = Registry(files)
    assert registry.import_alias("github.com/gogo/protobuf/gogoproto/gogo.proto") == "gogo.proto"
    assert registry.import_alias("gogo.proto") == "gogo.proto" and registry.import_alias("x/other.proto") is None
    assert "gogo.proto" in registry.visible_files("api/user.proto")
    assert registry.missing_dependencies("api/user.proto") == []
    assert registry.aliased_dependencies("api/user.proto") == [("github.com/gogo/protobuf/gogoproto/gogo.proto",
                                                                "gogo.proto")]
    assert registry.aliased_dependencies("nope.proto") == []
    text = render_file(files[2], registry).text
    assert "option (gogoproto.getters_all) = false;" in text


def test_the_most_specific_suffix_wins_and_ties_are_not_aliases():
    files = [decode_message(file(n, package=p, syntax="proto3"), "FileDescriptorProto")
             for n, p in (("a/x.proto", "a"), ("b/a/x.proto", "b"), ("c/x.proto", "c"), ("d/x.proto", "d"))]
    registry = Registry(files)
    assert registry.import_alias("z/b/a/x.proto") == "b/a/x.proto"
    assert registry.import_alias("z/a/x.proto") == "a/x.proto"
    assert registry.import_alias("q/x.proto") is None


def test_export_writes_registered_files_where_they_are_imported_from():
    image = MemoryImage([Region(0, b"\x00".join(gogo_like()))])
    recovery = analyze_image(image)
    paths = {item.name: item.path for item in export_plan(recovery)}
    assert paths == {"gogo.proto": "github.com/gogo/protobuf/gogoproto/gogo.proto",
                     "api/user.proto": "api/user.proto"}
    with_protoc_files = {item.name for item in export_plan(recovery, include_well_known=True)}
    assert "descriptor.proto" in with_protoc_files
    assert recovery.file("descriptor.proto").protoc_provided and not recovery.file("gogo.proto").protoc_provided
    user = recovery.file("api/user.proto")
    assert user.aliases and not user.missing
    markdown = markdown_report(recovery, "t", "x")
    assert "## Imports recovered under another name" in markdown and "registered as gogo.proto" in markdown
    assert "registered as gogo.proto" in plaintext_report(recovery, "t", "x")
    entry = next(f for f in export_json(recovery)["files"] if f["name"] == "api/user.proto")
    assert entry["aliased_imports"] == [["github.com/gogo/protobuf/gogoproto/gogo.proto", "gogo.proto"]]


def test_a_file_imported_by_its_own_name_stays_there():
    extra = file("other.proto", package="o", syntax="proto3", deps=["gogo.proto"])
    image = MemoryImage([Region(0, b"\x00".join(gogo_like() + [extra]))])
    paths = {item.name: item.path for item in export_plan(analyze_image(image))}
    assert paths["gogo.proto"] == "gogo.proto"
