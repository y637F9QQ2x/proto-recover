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
from proto_recover.core.recover import analyze_image, export_plan

from protofixtures import BINARIES, loaded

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
