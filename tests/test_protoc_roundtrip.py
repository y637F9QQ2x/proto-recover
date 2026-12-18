"""Opt-in: compile the recovered .proto files with a real protoc and compare the descriptors it builds.

Set ``PROTO_RECOVER_PROTOC`` to a protoc executable (its ``include`` directory
next to ``bin`` supplies the google/protobuf imports, or set
``PROTO_RECOVER_PROTOC_INCLUDE``).  Every fixture binary is analyzed, its
recovered files are written out, compiled together, and each rebuilt
descriptor must equal the recovered one (json_name entries that only repeat
the default are ignored: protoc adds them to descriptor sets).  The goldens
in tests/data were verified this way before they were bundled.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from proto_recover.core.descriptor import default_json_name, parse_descriptor_set
from proto_recover.core.image import MemoryImage, Region
from proto_recover.core.recover import analyze_image, export_plan

from protofixtures import BINARIES, field, file, loaded, message

PROTOC = os.environ.get("PROTO_RECOVER_PROTOC")
pytestmark = pytest.mark.skipif(not PROTOC, reason="opt-in: set PROTO_RECOVER_PROTOC to a protoc executable")


def _include() -> str:
    configured = os.environ.get("PROTO_RECOVER_PROTOC_INCLUDE")
    if configured:
        return configured
    return str(Path(PROTOC).resolve().parent.parent / "include")


def _normalized(value, name=None):
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if key == "json_name" and item == default_json_name(str(value.get("name", ""))):
                continue
            out[key] = _normalized(item)
        return out
    if isinstance(value, list):
        return [_normalized(v) for v in value]
    return value


@pytest.mark.parametrize("key", sorted(BINARIES))
@pytest.mark.parametrize("short", [True, False])
def test_recovered_files_compile_to_the_same_descriptors(key, short, tmp_path):
    binary = loaded(key)
    recovery = analyze_image(binary.image, binary.sections, binary.symbols)
    plan = export_plan(recovery, short_names=short)
    names = [item.name for item in recovery.files]
    complete = [item for item in plan
                if all(d in names or d.startswith("google/protobuf/") for d in recovery.file(item.name).file.list(
                    "dependency"))]
    if not complete:
        pytest.skip("no recovered file has all its imports")
    for item in plan:
        target = tmp_path / "src" / item.path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(item.text, encoding="utf-8")
    out = tmp_path / "rebuilt.binpb"
    command = [PROTOC, f"-I{tmp_path / 'src'}", f"-I{_include()}", f"--descriptor_set_out={out}"]
    command += [item.path for item in complete]
    result = subprocess.run(command, capture_output=True, text=True, cwd=tmp_path / "src", timeout=120)
    assert result.returncode == 0, result.stderr
    rebuilt = {b.name: b.file for b in parse_descriptor_set(out.read_bytes())}
    for item in complete:
        original = recovery.file(item.name).file
        assert _normalized(rebuilt[item.name].to_dict()) == _normalized(original.to_dict()), item.name


def test_extension_groups_compile_back_in_their_recorded_order(tmp_path):
    """Extension group bodies sit where their extend blocks stood: message_type and nested_type keep their order."""
    group, int32 = 10, 5
    blob = file("g.proto", package="p", messages=[
        message("Foo", ranges=[(100, 200)]), message("A"), message("ExtGroup", [field("x", 1, int32)]),
        message("B"), message("M", [field("a", 1, int32)], nested=[
            message("N"), message("Inner", [field("y", 1, int32)]), message("P")],
            extensions=[field("inner", 101, group, 1, ".p.M.Inner", extendee=".p.Foo")])],
        extensions=[field("extgroup", 100, group, 1, ".p.ExtGroup", extendee=".p.Foo")])
    recovery = analyze_image(MemoryImage([Region(0x1000, bytes(8) + blob + bytes(8))]))
    [item] = export_plan(recovery)
    (tmp_path / "g.proto").write_text(item.text, encoding="utf-8")
    out = tmp_path / "g.binpb"
    result = subprocess.run([PROTOC, f"-I{tmp_path}", f"--descriptor_set_out={out}", "g.proto"], capture_output=True,
                            text=True, cwd=tmp_path, timeout=120)
    assert result.returncode == 0, result.stderr
    [rebuilt] = parse_descriptor_set(out.read_bytes())
    assert _normalized(rebuilt.file.to_dict()) == _normalized(recovery.files[0].file.to_dict())


def test_fields_that_share_one_map_entry_compile_as_maps_of_their_own(tmp_path):
    """Only a crafted descriptor lets two map fields share an entry: each is written as a map, which protoc accepts."""
    string, int32, message_type, repeated = 9, 5, 11, 3
    entry = message("EEntry", [field("key", 1, string), field("value", 2, int32)], options=b"\x38\x01")  # map_entry
    blob = file("c.proto", messages=[message("M", [field("e", 1, message_type, repeated, ".M.EEntry"),
                                                   field("other", 7, message_type, repeated, ".M.EEntry")],
                                             nested=[entry])])
    recovery = analyze_image(MemoryImage([Region(0x1000, bytes(8) + blob + bytes(8))]))
    [item] = export_plan(recovery)
    assert "field 'other' uses the map entry M.EEntry of an earlier field" in item.text
    (tmp_path / "c.proto").write_text(item.text, encoding="utf-8")
    out = tmp_path / "c.binpb"
    result = subprocess.run([PROTOC, f"-I{tmp_path}", f"--descriptor_set_out={out}", "c.proto"], capture_output=True,
                            text=True, cwd=tmp_path, timeout=120)
    assert result.returncode == 0, result.stderr
    [rebuilt] = parse_descriptor_set(out.read_bytes())
    [outer] = rebuilt.file.messages("message_type")
    assert [nested.get("name") for nested in outer.messages("nested_type")] == ["EEntry", "OtherEntry"]
