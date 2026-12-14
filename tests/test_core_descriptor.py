from __future__ import annotations

import pytest

from proto_recover.core import descriptor as d
from proto_recover.core.errors import ParseError
from proto_recover.core.message import decode_message
from proto_recover.core.wire import len_field, varint_field

from protofixtures import FIXTURE_FILES, blob_bytes, descriptor_blobs, enum, field, file, message, service


def simple(name: str = "a.proto", **kwargs) -> bytes:
    return file(name, package="pkg", syntax="proto3", messages=[message("M", [field("x", 1, 5)])], **kwargs)


def test_descriptor_set_of_the_fixtures():
    blobs = descriptor_blobs()
    assert [b.name for b in blobs] == list(FIXTURE_FILES)
    assert all(b.exact and not b.warnings for b in blobs)


@pytest.mark.parametrize("name", FIXTURE_FILES)
def test_scan_finds_the_exact_end_of_each_fixture(name):
    raw = blob_bytes(name)
    blob = d.read_file_descriptor(raw + b"\x12\x03abc")
    assert (blob.start, blob.end, blob.exact, blob.name) == (0, len(raw), False, name)
    assert blob.size == len(raw)


@pytest.mark.parametrize("separator", [b"", b"\x00", b"\x00" * 15])
def test_back_to_back_blobs_split_where_the_next_name_starts(separator):
    raws = [blob_bytes(n) for n in FIXTURE_FILES]
    buffer = separator.join(raws)
    pos, found = 0, []
    while pos < len(buffer):
        if buffer[pos] != 0x0A:
            pos += 1
            continue
        blob = d.read_file_descriptor(buffer, pos)
        found.append((blob.name, blob.size))
        pos = blob.end
    assert found == [(n, len(r)) for n, r in zip(FIXTURE_FILES, raws)]


@pytest.mark.parametrize("tail, kept", [
    (varint_field(2, 1), "package"),                  # known field with the wrong wire type
    (len_field(2, "1bad"), "package"),               # implausible package
    (len_field(3, "a\x01b"), "dependency"),          # control character in a file name
    (len_field(12, "proto4"), "syntax"),             # unknown syntax
    (len_field(4, len_field(1, "bad name")), "message"),  # not an identifier
    (len_field(4, varint_field(1, 3)), "message"),   # not a message
    (varint_field(60, 1), "unknown field"),          # unknown top-level field
    (len_field(2, "late"), "out of order"),          # field 2 after field 12
    (len_field(12, "proto2"), "second syntax"),      # singular field repeated
    (b"\x80", "truncated"),
])
def test_scan_stops_before_implausible_trailing_bytes(tail, kept):
    raw = simple()
    blob = d.read_file_descriptor(raw + tail)
    assert blob.end == len(raw), kept


def test_scan_requires_more_than_a_name():
    with pytest.raises(ParseError, match="nothing but a name"):
        d.read_file_descriptor(len_field(1, "com.example.proto") + len_field(8, b"FooProto"))
    with pytest.raises(ParseError, match="no file name"):
        d.read_file_descriptor(len_field(2, "pkg") + len_field(12, "proto3"))
    with pytest.raises(ParseError, match="no file name"):
        d.read_file_descriptor(b"\x0a\x00\x12\x01p")


def test_exact_reads_and_their_warnings():
    raw = simple()
    blob = d.read_file_descriptor(raw, length=len(raw))
    assert blob.exact and blob.end == len(raw)
    odd = file("x.proto", package="9pkg", syntax="proto9", messages=[message("1M")], extra=varint_field(60, 1))
    blob = d.read_file_descriptor(odd, length=len(odd))
    assert blob.file.unknown and len(blob.warnings) == 3
    assert any("syntax" in w for w in blob.warnings) and any("package" in w for w in blob.warnings)
    editions = file("e.proto", syntax="editions")
    assert "without an edition" in d.read_file_descriptor(editions, length=len(editions)).warnings[0]
    with pytest.raises(ParseError, match="no file name"):
        d.read_file_descriptor(len_field(2, "p"), length=3)
    with pytest.raises(ParseError, match="implausible"):
        d.read_file_descriptor(len_field(1, "a\x00b"), length=5)
    with pytest.raises(ParseError, match="does not fit"):
        d.read_file_descriptor(raw, length=len(raw) + 1)
    with pytest.raises(ParseError, match="does not fit"):
        d.read_file_descriptor(raw, length=0)
    with pytest.raises(ParseError):
        d.read_file_descriptor(raw + b"\xff", length=len(raw) + 1)


def test_start_must_be_inside_the_buffer():
    with pytest.raises(ParseError, match="outside the buffer"):
        d.read_file_descriptor(b"\x0a\x01a", 3)
    with pytest.raises(ParseError):
        d.read_file_descriptor(b"\x0a\x01a", 0, 5)


def test_scan_never_reads_past_max_blob(monkeypatch):
    monkeypatch.setattr(d, "MAX_BLOB", 8)
    raw = simple()
    with pytest.raises(ParseError):
        d.read_file_descriptor(raw)


def test_package_names_longer_than_a_file_name_are_implausible():
    longest = file("a.proto", package="a" * d.MAX_NAME, syntax="proto3", messages=[message("M")])
    assert d.read_file_descriptor(longest).file.get("package") == "a" * d.MAX_NAME
    raw = file("a.proto", package="a" * (d.MAX_NAME + 1), syntax="proto3", messages=[message("M")])
    with pytest.raises(ParseError, match="nothing but a name"):  # the scan ends before the package
        d.read_file_descriptor(raw)
    with pytest.raises(ParseError, match="invalid package name"):
        d.read_file_descriptor(raw, length=len(raw), strict=True)
    blob = d.read_file_descriptor(raw, length=len(raw))
    assert blob.exact and any("invalid package name" in w and len(w) < 120 for w in blob.warnings)


def test_strict_scan_of_editions_without_edition():
    with pytest.raises(ParseError, match="editions file without an edition"):
        d.read_file_descriptor(file("e.proto", syntax="editions", package="p"))


def test_parse_descriptor_set_errors():
    with pytest.raises(ParseError, match="not a FileDescriptorSet"):
        d.parse_descriptor_set(varint_field(1, 3))
    with pytest.raises(ParseError, match="not a FileDescriptorSet"):
        d.parse_descriptor_set(len_field(2, simple()))
    with pytest.raises(ParseError, match="not a FileDescriptorSet"):
        d.parse_descriptor_set(len_field(1, b""))
    assert d.parse_descriptor_set(b"") == []


def test_helpers():
    p3 = decode_message(simple(), "FileDescriptorProto")
    assert d.file_syntax(p3) == "proto3" and d.edition_label(p3) is None
    p2 = decode_message(file("a.proto"), "FileDescriptorProto")
    assert d.file_syntax(p2) == "proto2"
    for number, label in ((1000, "2023"), (1001, "2024"), (1002, "2026"), (9999, "UNSTABLE"), (5, None)):
        ed = decode_message(file("e.proto", syntax="editions", edition=number), "FileDescriptorProto")
        assert d.file_syntax(ed) == "editions" and d.edition_label(ed) == label
    bad = decode_message(file("b.proto", syntax="weird"), "FileDescriptorProto")
    assert d.file_syntax(bad) == "proto2"
    assert d.well_known("google/protobuf/any.proto") and not d.well_known("google/api/http.proto")
    assert d.is_identifier("_a1") and not d.is_identifier("1a") and not d.is_identifier(None)
    assert d.default_json_name("foo_bar_baz") == "fooBarBaz" and d.default_json_name("__x_") == "X"
    assert d.default_json_name("Weird_Name") == "WeirdName"


def test_message_order_and_counts():
    entry = message("MEntry", [field("key", 1, 9), field("value", 2, 5)], options=varint_field(7, 1))
    data = file("o.proto", package="ord", messages=[
        message("A", [field("m", 1, 11, 3, ".ord.A.MEntry")],
                nested=[message("A1", nested=[message("A11")], enums=[enum("EA11", [("X", 0)])]), message("A2"),
                        entry], enums=[enum("EA", [("EA0", 0)])],
                extensions=[field("ext", 100, 5, extendee=".ord.B")]),
        message("B", nested=[message("B1")], enums=[enum("EB", [("EB0", 0)])], ranges=[(100, 200)])],
        enums=[enum("E", [("E0", 0)])], services=[service("S")], extensions=[field("top", 101, 5, extendee=".ord.B")])
    f = decode_message(data, "FileDescriptorProto")
    pre = [full for full, _m, _p in d.iter_messages(f)]
    post = [full for full, _m, _p in d.iter_messages(f, order="post")]
    assert pre == ["ord.A", "ord.A.A1", "ord.A.A1.A11", "ord.A.A2", "ord.A.MEntry", "ord.B", "ord.B.B1"]
    assert post == ["ord.A.A1.A11", "ord.A.A1", "ord.A.A2", "ord.A.MEntry", "ord.A", "ord.B.B1", "ord.B"]
    assert [full for full, _e, _p in d.iter_enums(f)] == ["ord.E", "ord.A.EA", "ord.A.A1.EA11", "ord.B.EB"]
    assert d.is_map_entry(next(m for full, m, _p in d.iter_messages(f) if full == "ord.A.MEntry"))
    assert d.file_counts(f) == {"messages": 6, "enums": 4, "services": 1, "methods": 0, "extensions": 2, "fields": 1}


@pytest.mark.parametrize("tail, field_name", [
    (b"Protocol error", "public_dependency"),  # 'P' = field 10, 'r' = 114: an import index out of range
    (b"Xenial", "weak_dependency"),  # 'X' = field 11, 'e' = 101
    (b"proto3 stuff", "edition"),  # 'p' = field 14, 'r' = 114 on a file that is not an editions file
])
def test_scan_does_not_read_an_adjacent_string_as_more_fields(tail, field_name):
    blob = file("app/a.proto", package="app", deps=["app/dep.proto"], messages=[message("A", [field("x", 1)])])
    found, _examined = d.scan_file_descriptor(b"\0" * 16 + blob + tail + b"\0" * 16, 16)
    assert found is not None and found.size == len(blob) and not found.file.has(field_name)


def test_scan_does_not_read_an_adjacent_string_as_an_option_import():
    blob = file("a.proto", package="app", syntax="proto3", messages=[message("A", [field("x", 1)])])
    tail = b"zlib: invalid stored block lengths; zlib: invalid distance too far back" * 2
    found, _examined = d.scan_file_descriptor(blob + tail, 0)
    assert found is not None and found.size == len(blob) and not found.file.has("option_dependency")


def test_scan_keeps_import_indexes_editions_and_option_imports_that_fit():
    blob = file("a.proto", package="app", deps=["b.proto", "c.proto"], public=[0, 1], weak=[1],
                messages=[message("A", [field("x", 1)])])
    found, _examined = d.scan_file_descriptor(blob + b"\0" * 8, 0)
    assert found.size == len(blob) and found.file.list("public_dependency") == [0, 1]
    assert found.file.list("weak_dependency") == [1]
    edition_2023 = file("e.proto", package="app", syntax="editions", edition=1000, messages=[message("A")])
    found, _examined = d.scan_file_descriptor(edition_2023 + b"\0" * 8, 0)
    assert found.size == len(edition_2023) and found.file.get("edition") == 1000
    edition_2024 = file("f.proto", package="app", syntax="editions", edition=d.EDITION_2024,
                        option_deps=["opts.proto"], messages=[message("A")])
    found, _examined = d.scan_file_descriptor(edition_2024 + b"\0" * 8, 0)
    assert found.size == len(edition_2024) and found.file.list("option_dependency") == ["opts.proto"]
    too_early = file("g.proto", package="app", syntax="editions", edition=1000, option_deps=["opts.proto"],
                     messages=[message("A")])
    found, _examined = d.scan_file_descriptor(too_early + b"\0" * 8, 0)
    assert found.size < len(too_early) and not found.file.has("option_dependency")


def test_invalid_names_give_one_warning_per_kind():
    body = len_field(1, b"x.proto") + len_field(2, b"p") + b"\x22\x00" * 50000 + len_field(5, b"\x0a\x021E")
    blob = d.read_file_descriptor(body, 0, length=len(body))
    assert blob.warnings == ("invalid message type names (50000), such as None", "invalid enum type name '1E'")
