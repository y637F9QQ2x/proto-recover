"""Opt-in checks against real binaries (skipped unless asked for).

What is installed differs between machines, so these never run by default;
the bundled fixtures cover the code.  ``PROTO_RECOVER_SAMPLES=<dir>`` checks
every ELF/PE/Mach-O file (and ``.pyc``) below a directory, and
``PROTO_RECOVER_REAL_BINARIES=1`` adds programs commonly installed on
developer machines that embed descriptors (Docker Desktop's Go tools).
Every file must analyze without an exception, and every recovered descriptor
must render as safe ``.proto`` text.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from proto_recover.core.recover import analyze_file, export_plan

MAX_SAMPLE = 512 * 1024 * 1024
_MAGICS = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce",
           b"\xca\xfe\xba\xbe")


def _known_locations():
    for env in ("ProgramFiles", "ProgramW6432"):
        root = os.environ.get(env)
        if root:
            yield from sorted((Path(root) / "Docker" / "Docker" / "resources" / "bin").glob("*.exe"))
    for path in ("/usr/local/bin/docker", "/usr/bin/docker", "/usr/bin/containerd", "/usr/local/bin/containerd"):
        yield Path(path)


def _samples():
    found = []
    if os.environ.get("PROTO_RECOVER_REAL_BINARIES"):
        found += [p for p in _known_locations() if p.is_file()]
    root = os.environ.get("PROTO_RECOVER_SAMPLES")
    if root and Path(root).is_dir():
        for path in sorted(Path(root).rglob("*")):
            if path.is_file() and 0 < path.stat().st_size <= MAX_SAMPLE:
                with path.open("rb") as handle:
                    head = handle.read(4)
                if head.startswith(_MAGICS) or path.suffix == ".pyc":
                    found.append(path)
    unique = []
    for path in found:
        if path.resolve() not in {p.resolve() for p in unique}:
            unique.append(path)
    return unique


SAMPLES = _samples()
pytestmark = pytest.mark.skipif(not SAMPLES, reason="opt-in: reads uncontrolled system binaries (set "
                                                     "PROTO_RECOVER_REAL_BINARIES=1 or PROTO_RECOVER_SAMPLES=<dir>)")


@pytest.mark.parametrize("path", SAMPLES, ids=lambda p: p.name)
def test_real_binary(path):
    recovery = analyze_file(path.read_bytes())
    for item in export_plan(recovery, include_well_known=True):
        assert item.text.endswith("\n")
        for line in item.text.split("\n"):
            assert all(ord(c) >= 0x20 for c in line)
    for item in recovery.files:
        assert item.found.size > 0 and item.name
