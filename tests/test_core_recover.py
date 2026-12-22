from __future__ import annotations

import gzip
import io
import re
import zlib
from pathlib import Path

import pytest

from proto_recover.core import recover as recover_module
from proto_recover.core.descriptor import parse_descriptor_set
from proto_recover.core.emit import EmitOptions, render_file
from proto_recover.core.errors import AnalysisCancelled
from proto_recover.core.image import MemoryImage, Region
from proto_recover.core.locate import decode_at
from proto_recover.core.recover import (RecoverOptions, analyze_file, analyze_image, blob_label, descriptor_set,
                                        descriptor_set_left_out, descriptor_set_warning, export_plan, recover_one,
                                        safe_relative_path)
from proto_recover.core.wire import varint_field

from protofixtures import (BINARIES, FIXTURE_FILES, binary_bytes, blob_bytes, cpp_table_image, expected, field, file,
                           golden, loaded, message)


def analysis(key, **kwargs):
    binary = loaded(key)
    return analyze_image(binary.image, binary.sections, binary.symbols, **kwargs)


@pytest.mark.parametrize("key", sorted(BINARIES))
def test_each_fixture_binary_is_recovered_as_recorded(key):
    recovery = analysis(key)
    wanted = expected(key)["files"]
    assert {f.name for f in recovery.files} == set(wanted)
    for item in recovery.files:
        record = wanted[item.name]
        assert (item.found.address, item.found.size, item.found.method, item.flavor, item.label,
                len(item.copies)) == (record["address"], record["size"], record["method"], record["flavor"],
                                      record["label"], record["copies"])


@pytest.mark.parametrize("key", ["cpp36", "cpp321", "mingw", "go", "golegacy", "pyc", "pyz", "macho"])
def test_recovered_files_render_like_the_goldens(key):
    recovery = analysis(key)
    for item in recovery.files:
        if item.name.startswith("google/protobuf/"):
            continue
        assert item.name in FIXTURE_FILES
        rendered = render_file(item.file, recovery.registry, EmitOptions())
        if all(dep in [f.name for f in recovery.files] or dep.startswith("google/protobuf/")
               for dep in item.file.list("dependency")):
            assert rendered.text == golden(item.name), (key, item.name)
            assert not rendered.warnings
        else:  # custom options defined in a file the binary does not contain become comments
            assert all("extension definition was not recovered" in w for w in rendered.warnings)


def test_well_known_files_in_the_go_binary_render_without_warnings():
    recovery = analysis("go")
    assert "google/protobuf/empty.proto" in {f.name for f in recovery.files}
    for item in recovery.files:
        rendered = render_file(item.file, recovery.registry, EmitOptions())
        assert not rendered.warnings, item.name
    well_known = recovery.file("google/protobuf/empty.proto")
    assert well_known.protoc_provided and not recovery.file("fixtures/p3.proto").protoc_provided
    text = render_file(well_known.file, recovery.registry).text
    assert 'syntax = "proto3";' in text and "package google.protobuf;" in text and "message Empty {" in text


def test_cpp_labels_point_where_the_symbols_are():
    recovery = analysis("cpp36", options=RecoverOptions(symbols=False))
    labels = expected("cpp36")["labels"]
    for item in recovery.files:
        [table] = item.cpp_tables
        assert table.table.address == labels[item.name]["table"] and table.symbol == labels[item.name]["table_symbol"]
        assert [i.address for i in table.instances] == [row[0] for row in labels[item.name]["instances"]]


def test_go_types_labels_point_where_the_symbols_are():
    recovery = analysis("go")
    labels = expected("go")["labels"]
    for item in recovery.files:
        if item.go_types is None:
            assert "go_types" not in labels[item.name]
            continue
        assert item.go_types.header == labels[item.name]["go_types"]
        assert labels[item.name]["go_types_symbol"].endswith(item.go_types_label)


def test_options_switch_steps_off():
    assert all(not f.cpp_tables for f in analysis("cpp36", options=RecoverOptions(tables=False)).files)
    nothing = analysis("cpp36", options=RecoverOptions(sections=False, filenames=False, symbols=False))
    assert nothing.empty
    legacy = analysis("golegacy", options=RecoverOptions(compressed=False, symbols=False))
    assert legacy.empty


def test_data_refs_are_used_for_tables():
    binary = loaded("cpp36")
    seen = []

    def refs(address):
        seen.append(address)
        return [address]  # not a table: ignored, and the pointer scan still finds the real one

    recovery = analyze_image(binary.image, binary.sections, (), data_refs=refs)
    assert seen and all(len(f.cpp_tables) == 1 for f in recovery.files)


def test_progress_and_cancel():
    binary = loaded("cpp36")
    messages = []
    analyze_image(binary.image, binary.sections, progress=messages.append)
    assert any("Relating" in m for m in messages)
    calls = []

    def cancel_late():
        calls.append(1)
        return len(calls) > 3

    with pytest.raises(AnalysisCancelled):
        analyze_image(binary.image, binary.sections, should_cancel=cancel_late,
                      options=RecoverOptions(filenames=False, compressed=False))


def test_cancelling_while_tables_are_related(monkeypatch):
    img = cpp_table_image(file("t.proto", package="p", syntax="proto3", messages=[message("M")]), "t.proto", 1,
                          tables=4)
    relating = []
    real = recover_module.find_tables

    def find_tables(*args, **kwargs):
        relating.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(recover_module, "find_tables", find_tables)
    assert len(analyze_image(img).files[0].cpp_tables) == 4
    relating.clear()
    with pytest.raises(AnalysisCancelled):  # one descriptor: only the checks inside relate() can stop it
        analyze_image(img, should_cancel=lambda: bool(relating))
    with pytest.raises(AnalysisCancelled):
        export_plan(analysis("cpp36"), should_cancel=lambda: True)


def test_analyze_file_and_raw_bytes():
    recovery = analyze_file(binary_bytes("pyc"))
    assert [f.flavor for f in recovery.files] == ["python"]
    raw = analyze_file(b"\x00" * 16 + blob_bytes("ten1.proto"))
    assert [(f.name, f.flavor, f.label) for f in raw.files] == [("ten1.proto", "unknown",
                                                                 "protobuf_descriptor_ten1_2eproto")]
    assert raw.file("ten1.proto") is raw.files[0] and raw.file("nope") is None


def test_hints_only_when_nothing_was_found():
    lite = analyze_file(b"google/protobuf/message_lite.h\x00wire_format_lite\x00")
    assert lite.empty and [h.runtime for h in lite.hints] == ["protobuf-lite"]
    pyi = analyze_file(blob_bytes("ten1.proto") + b"MEI\x0c\x0b\x0a\x0b\x0e", RecoverOptions(compressed=False))
    assert not pyi.empty and [h.runtime for h in pyi.hints] == ["pyinstaller"]
    assert analyze_file(blob_bytes("ten1.proto") + b"MEI\x0c\x0b\x0a\x0b\x0e").hints == ()


def test_flavors_and_labels():
    f = parse_descriptor_set(file_set()).pop().file
    assert blob_label(f, "cpp") == "descriptor_table_protodef_a_2eproto"
    assert blob_label(f, "go") == "example.com.file_a_proto_rawDesc"
    assert blob_label(f, "go-legacy").startswith("example.com.fileDescriptor_")
    assert blob_label(f, "python") == "serialized_pb_a_2eproto"
    bare = parse_descriptor_set(file_set(go_package=False)).pop().file
    assert blob_label(bare, "go") == "file_a_proto_rawDesc" and blob_label(bare, "unknown").startswith("protobuf_")


def file_set(go_package=True):
    from protofixtures import descriptor_set
    options = b"\x5a\x0bexample.com" if go_package else b""
    return descriptor_set([file("a.proto", package="a", syntax="proto3", options=options)])


def test_go_flavor_from_build_info():
    img = MemoryImage([Region(0x1000, blob_bytes("ten1.proto") + b"\xff Go buildinf:\x08\x02")])
    assert analyze_image(img).files[0].flavor == "go"


def test_safe_relative_paths():
    assert safe_relative_path("a/b.proto") == "a/b.proto"
    assert safe_relative_path("a\\b.proto") == "a/b.proto"
    assert safe_relative_path("/abs/./x.proto") == "abs/x.proto"
    assert safe_relative_path("C:/x.proto") == "C_/x.proto"
    assert safe_relative_path("a/con.proto") == "a/_con.proto"
    assert safe_relative_path("a/LPT1") == "a/_LPT1"
    # superscript port numbers, the console handles and a space before the extension name devices too
    assert safe_relative_path("COM¹.proto") == "_COM¹.proto"
    assert safe_relative_path("x/conin$.proto") == "x/_conin$.proto"
    assert safe_relative_path("nul .proto") == "_nul .proto"
    assert safe_relative_path("com10.proto") == "com10.proto" and safe_relative_path("console.proto") == "console.proto"
    assert safe_relative_path('we<ird>|"name?*.proto ') == "we_ird___name__.proto"
    assert safe_relative_path("../x.proto") is None and safe_relative_path("a/../../x") is None
    assert safe_relative_path("") is None and safe_relative_path("a/ ./b") is None
    assert safe_relative_path("x" * 300) is None


def test_the_readme_describes_the_output_paths_the_code_writes():
    # the README once said absolute paths and device names were written as _renamed/file_<n>.proto: they are
    # cleaned instead, and only the cases it lists now fall back
    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
    bullet = readme.split("- Names come from the binary", 1)[1].split("\n- ", 1)[0]
    examples = re.findall(r"`([^`]+)`\s+is\s+written\s+as\s+`([^`]+)`", bullet)
    assert sorted(examples) == [("/abs/x.proto", "abs/x.proto"), ("C:/x.proto", "C_/x.proto"),
                                ("con.proto", "_con.proto")]
    for name, path in examples:
        assert safe_relative_path(name) == path
        [item] = export_plan(analyze_image(MemoryImage([Region(0x1000, bytes(8) + file(name, package="p")
                                                               + bytes(8))])))
        assert (item.name, item.path) == (name, path)
    assert "is written as `_renamed/file_<n>.proto`" in " ".join(bullet.split())
    # the listed fallbacks: a component of only spaces and dots other than "." (".." too), no component, more
    # than 200 characters once cleaned, a component longer than 255 UTF-8 bytes
    for name in ("a/../b.proto", "a/ ./b.proto", "a/.../b.proto", "", "/./", "x" * 201, "é" * 128):
        assert safe_relative_path(name) is None, name
    assert safe_relative_path("a/./b.proto") == "a/b.proto" and safe_relative_path("a\\b.proto") == "a/b.proto"
    assert safe_relative_path("x" * 200) == "x" * 200 and safe_relative_path("a/\x01b?.proto ") == "a/_b_.proto"


def test_path_components_longer_than_linux_and_macos_allow_fall_back():
    # 136 characters pass the 200-character path limit, but 266 UTF-8 bytes exceed the 255 a component may hold
    # on ext4 and APFS: writing the file failed there with "File name too long"
    long = "é" * 130 + ".proto"
    assert len(long) <= recover_module.MAX_PATH and safe_relative_path(long) is None
    fits = "a/" + "é" * 124 + "x.proto"  # 255 bytes in its last component
    assert safe_relative_path(fits) == fits and safe_relative_path("é" * 125 + ".proto") is None
    assert safe_relative_path("con." + "é" * 125) == "_con." + "é" * 125  # 255 bytes with the prefix
    assert safe_relative_path("con." + "é" * 125 + "x") is None  # 256 bytes with the device-name prefix
    blob = file(long, package="p", syntax="proto3")
    [item] = export_plan(analyze_image(MemoryImage([Region(0x1000, bytes(8) + blob + bytes(8))])))
    assert item.name == long and item.path == "_renamed/file_0.proto"


def test_export_plan():
    recovery = analysis("go")
    plan = export_plan(recovery, source="gobin")
    assert {p.name for p in plan} == {n for n in expected("go")["files"] if not n.startswith("google/")}
    item = next(p for p in plan if p.name == "fixtures/p3.proto")
    assert item.path == "fixtures/p3.proto" and item.text.startswith("// Recovered by proto-recover")
    assert "in gobin at 0x" in item.text.splitlines()[0]
    assert item.text.split("\n\n", 1)[1] == golden("fixtures/p3.proto")
    with_wkt = export_plan(recovery, include_well_known=True, short_names=False)
    assert len(with_wkt) == len(recovery.files)
    assert next(p for p in with_wkt if p.name == "fixtures/p3.proto").text.split("\n\n", 1)[1] == \
        golden("fixtures/p3.proto", qualified=True)


def test_export_plan_handles_conflicts_and_bad_names():
    first = file("x.proto", package="one", syntax="proto3")
    second = file("x.proto", package="two", syntax="proto3")
    third = file("../evil.proto", package="three", syntax="proto3")
    stream = io.BytesIO()
    with gzip.GzipFile(fileobj=stream, mode="wb", mtime=0) as handle:
        handle.write(first)
    img = MemoryImage([Region(0x1000, b"\x00" + first + b"\x00" + second + b"\x00" + third + b"\x00"
                              + stream.getvalue())])
    recovery = analyze_image(img)
    assert len(recovery.files) == 3 and sum(f.conflict for f in recovery.files) == 2
    paths = sorted(p.path for p in export_plan(recovery))
    assert paths[0].startswith("_conflicts/") and paths[0].endswith("/x.proto")
    assert "_renamed/file_0.proto" in paths and "x.proto" in paths
    assert any("recovered more than once" in w for w in recovery.warnings)
    assert len(next(f for f in recovery.files if f.name == "x.proto" and len(f.copies) == 2).copies) == 2


def test_export_paths_stay_distinct():
    copies = [file("a.proto", package=f"p{index}", syntax="proto3") for index in range(3)]
    stream = zlib.compress(b"\x00".join(copies) + b"\x00", 9)
    recovery = analyze_image(MemoryImage([Region(0x1000, b"\x00" * 4 + stream + b"\x00" * 4)]))
    assert [f.name for f in recovery.files] == ["a.proto"] * 3
    assert {f.found.address for f in recovery.files} == {0x1004}  # one stream: one address for all three
    assert sorted(p.path for p in export_plan(recovery)) == ["_conflicts/1004/a.proto", "_conflicts/1004_1/a.proto",
                                                             "a.proto"]
    named = file("proto-recover.json", package="x", syntax="proto3")  # exact blobs need no .proto name
    img = MemoryImage([Region(0x1000, named)])
    single = recover_one(img, decode_at(img, 0x1000, length=len(named)))
    assert [p.path for p in export_plan(single)] == ["proto-recover.json"]
    [item] = export_plan(single, reserved=("descriptor_set.binpb", "Proto-Recover.JSON"))
    assert item.path == "_conflicts/1000/proto-recover.json"


def test_a_second_file_of_one_name_uses_its_own_imports():
    opt = file("opt.proto", package="o", deps=["google/protobuf/descriptor.proto"],
               extensions=[field("myopt", 50000, 5, extendee=".google.protobuf.FileOptions")])
    first = file("a.proto", package="one", deps=["x.proto"], syntax="proto2")
    second = file("a.proto", package="two", deps=["opt.proto", "y.proto"], options=varint_field(50000, 7),
                  syntax="proto2")
    recovery = analyze_image(MemoryImage([Region(0x1000, b"\x00" + first + b"\x00" + second + b"\x00" + opt
                                                 + b"\x00")]))
    one, two = sorted((f for f in recovery.files if f.name == "a.proto"), key=lambda f: f.found.address)
    assert one.package == "one" and two.package == "two" and one.conflict and two.conflict
    assert one.missing == ("x.proto",) and two.missing == ("y.proto",)
    assert "option (o.myopt) = 7;" in render_file(two.file, recovery.registry).text
    assert "myopt" not in render_file(one.file, recovery.registry).text


def test_descriptor_set_orders_dependencies_first():
    recovery = analysis("cpp36")
    data = descriptor_set(recovery)
    names = [b.name for b in parse_descriptor_set(data)]
    assert set(names) == set(expected("cpp36")["files"])
    assert names.index("fixtures/opts.proto") < names.index("fixtures/p2.proto")
    assert names.index("fixtures/base.proto") < names.index("fixtures/p2.proto")
    go = analysis("go")
    without = [b.name for b in parse_descriptor_set(descriptor_set(go, include_well_known=False))]
    assert not any(n.startswith("google/") for n in without)


def test_dependency_cycles_do_not_loop():
    a = file("a.proto", package="a", deps=["b.proto"], syntax="proto3")
    b = file("b.proto", package="b", deps=["a.proto"], syntax="proto3")
    recovery = analyze_image(MemoryImage([Region(0, a + b"\x00" + b)]))
    assert sorted(x.name for x in parse_descriptor_set(descriptor_set(recovery))) == ["a.proto", "b.proto"]


def test_recover_one():
    binary = loaded("cpp36")
    full = analyze_image(binary.image, binary.sections)
    p2 = full.file("fixtures/p2.proto")
    found = decode_at(binary.image, p2.found.address)
    single = recover_one(binary.image, found, binary.sections, [f.file for f in full.files])
    [item] = single.files
    assert item.flavor == "cpp" and item.cpp_tables and item.missing == ()
    alone = recover_one(binary.image, found)
    assert alone.files[0].missing == ("fixtures/opts.proto", "fixtures/base.proto")


def test_the_go_check_and_runtime_hints_poll_cancellation(monkeypatch):
    # a large image without descriptors: the Go check and the runtime fingerprints search all of it
    image = MemoryImage([Region(0x1000, b"x" * (3 << 20))])
    nothing = RecoverOptions(filenames=False, compressed=False, symbols=False, sections=False)
    assert analyze_image(image, options=nothing, should_cancel=lambda: False).files == ()
    polls: list = []

    def stop() -> None:
        polls.append(1)
        raise AnalysisCancelled("analysis cancelled")

    monkeypatch.setattr(recover_module, "cancel_poll", lambda should_cancel, *args, **kwargs: stop)
    with pytest.raises(AnalysisCancelled):
        analyze_image(image, options=nothing, should_cancel=lambda: False)
    assert polls
    with pytest.raises(AnalysisCancelled):
        recover_module.runtime_hints(image, tick=stop)


def two_files_of_one_name(count: int = 2) -> MemoryImage:
    blobs = [file("x.proto", package=f"p{index}", syntax="proto3") for index in range(count)]
    other = file("y.proto", package="y", syntax="proto3")
    return MemoryImage([Region(0x1000, b"\x00" + b"\x00".join(blobs + [other]) + b"\x00")])


def test_descriptor_set_says_which_files_of_a_shared_name_it_left_out():
    recovery = analyze_image(two_files_of_one_name())
    assert sorted(f.name for f in recovery.files) == ["x.proto", "x.proto", "y.proto"]
    names = [blob.name for blob in parse_descriptor_set(descriptor_set(recovery))]
    assert sorted(names) == ["x.proto", "y.proto"]  # protoc rejects a second file of one name
    [left_out] = descriptor_set_left_out(recovery)
    kept = next(f for f in recovery.files if f.name == "x.proto" and f is not left_out)
    assert left_out.name == "x.proto" and left_out.found.data not in descriptor_set(recovery)
    assert kept.found.data in descriptor_set(recovery)
    warning = descriptor_set_warning(recovery)
    assert warning == ("descriptor set: 1 files with a duplicate name were not included (protoc rejects duplicate "
                       "names): 'x.proto'")
    clean = analyze_image(MemoryImage([Region(0x1000, b"\x00" + file("y.proto", package="y") + b"\x00")]))
    assert descriptor_set_left_out(clean) == [] and descriptor_set_warning(clean) == ""


def test_descriptor_set_warning_counts_every_left_out_file_and_lists_a_few_names():
    blobs = [file(f"n{index}.proto", package=f"p{index}{copy}", syntax="proto3")
             for index in range(recover_module.MAX_LEFT_OUT_NAMES + 2) for copy in range(3)]
    recovery = analyze_image(MemoryImage([Region(0x1000, b"\x00" + b"\x00".join(blobs) + b"\x00")]))
    names = recover_module.MAX_LEFT_OUT_NAMES + 2
    left_out = descriptor_set_left_out(recovery)
    assert len(left_out) == 2 * names
    warning = descriptor_set_warning(recovery)
    assert warning.startswith(f"descriptor set: {len(left_out)} files with a duplicate name were not included")
    assert warning.endswith(" and 2 more") and warning.count(".proto'") == recover_module.MAX_LEFT_OUT_NAMES
    assert len(parse_descriptor_set(descriptor_set(recovery))) == names


@pytest.mark.parametrize("key", sorted(BINARIES))
def test_fixture_binaries_load_without_loader_warnings(key):
    assert loaded(key).warnings == ()
    assert not analysis(key).truncated
