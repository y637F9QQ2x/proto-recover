"""Mutation fuzzing: malformed input only ever raises ParseError, and nothing printed can break out of syntax."""

from __future__ import annotations

import random
import zlib

import pytest

from proto_recover.core import schema
from proto_recover.core.binfmt import load_binary
from proto_recover.core.descriptor import parse_descriptor_set, read_file_descriptor
from proto_recover.core.emit import EmitOptions, render_file
from proto_recover.core.errors import ParseError
from proto_recover.core.golang import GoTypeEntry, match_go_types
from proto_recover.core.image import MemoryImage, Region
from proto_recover.core.locate import LocateOptions, locate
from proto_recover.core.message import decode_message
from proto_recover.core.recover import analyze_image, export_plan
from proto_recover.core.registry import Registry
from proto_recover.core.wire import encode_varint

from protofixtures import (FIXTURE_FILES, binary_bytes, blob_bytes, cpp_table_image, descriptor_set_bytes, file,
                           go_types_candidates, group_tower, message)

ITERATIONS = 2500
#: Mutations of each crafted shape of test_core_hostile (on top of the per-parser runs).
HOSTILE_ROUNDS = ITERATIONS // 10


def mutate(rng: random.Random, data: bytes) -> bytes:
    buf = bytearray(data)
    for _ in range(rng.randint(1, 6)):
        choice = rng.random()
        if not buf:
            buf += bytes([rng.randrange(256)])
        position = rng.randrange(len(buf))
        if choice < 0.35:
            buf[position] ^= 1 << rng.randrange(8)
        elif choice < 0.55:
            buf[position] = rng.choice((0x00, 0x0A, 0x12, 0x22, 0x80, 0xFF, rng.randrange(256)))
        elif choice < 0.7:
            del buf[position:position + rng.randint(1, 8)]
        elif choice < 0.85:
            buf[position:position] = encode_varint(rng.choice((0, 1, 127, 128, 2**31, 2**64 - 1, rng.randrange(1 << 20))))
        else:
            del buf[rng.randrange(len(buf)):]
    return bytes(buf)


def outside_literals(line: str) -> str:
    """``line`` without the contents of its ``"`` and ``'`` literals (backslash escapes included)."""
    out = []
    quote = ""
    escaped = False
    for char in line:
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
            continue
        if char in "'\"":
            quote = char
        out.append(char)
    return "".join(out)


def check_rendering(text: str) -> None:
    for line in text.split("\n"):
        assert all(ord(c) >= 0x20 or c == "\t" for c in line), repr(line)
        if line.lstrip().startswith("//"):
            continue
        assert line.replace("\\\\", "").replace('\\"', "").count('"') % 2 == 0, line
        code = outside_literals(line)
        assert "/*" not in code and "//" not in code, line  # a comment would hide the rest of the line


@pytest.mark.parametrize("seed", range(5))
def test_mutated_descriptors_raise_only_parse_errors_and_render_safely(seed):
    rng = random.Random(seed)
    sources = [blob_bytes(name) for name in FIXTURE_FILES]
    decoded = 0
    for _ in range(ITERATIONS // 5):
        data = mutate(rng, rng.choice(sources))
        for length in (None, len(data)):
            try:
                blob = read_file_descriptor(data, 0, length=length) if data else None
            except ParseError:
                continue
            if blob is None:
                continue
            decoded += 1
            rendered = render_file(blob.file, Registry([blob.file]), EmitOptions(short_names=rng.random() < 0.7))
            check_rendering(rendered.text)
    assert decoded > 0


def test_random_messages_of_every_type():
    rng = random.Random(99)
    types = sorted(schema.MESSAGES)
    for _ in range(ITERATIONS):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 48)))
        try:
            decode_message(data, rng.choice(types))
        except ParseError:
            pass


def test_locate_on_noisy_images_with_mutated_and_compressed_blobs():
    rng = random.Random(7)
    sources = [blob_bytes(name) for name in FIXTURE_FILES]
    for _ in range(ITERATIONS):
        parts = []
        for _part in range(rng.randint(1, 2)):
            blob = rng.choice(sources)
            if rng.random() < 0.5:
                blob = mutate(rng, blob)
            if rng.random() < 0.2:
                blob = zlib.compress(blob)
            parts.append(bytes(rng.randrange(256) for _ in range(rng.randint(0, 16))) + blob)
        image = MemoryImage([Region(0x10000, b"".join(parts))])
        result = locate(image, options=LocateOptions(max_streams=64))
        for found in result.found:
            again = read_file_descriptor(found.data, 0, length=len(found.data))
            assert again.name == found.name
        recovery = analyze_image(image)
        for item in export_plan(recovery, include_well_known=True):
            check_rendering(item.text)


def test_mutated_descriptor_sets_raise_only_parse_errors():
    rng = random.Random(11)
    original = descriptor_set_bytes()
    parsed = 0
    for _ in range(ITERATIONS):
        try:
            blobs = parse_descriptor_set(mutate(rng, original))
        except ParseError:
            continue
        parsed += 1
        assert all(blob.exact for blob in blobs)
    assert parsed > 0


@pytest.mark.parametrize("key", ["macho", "mingw", "cpp36"])
def test_mutated_binary_headers_never_escape_as_other_errors(key):
    rng = random.Random(len(key))
    original = binary_bytes(key)
    head = original[:4096]
    for _ in range(ITERATIONS):
        data = mutate(rng, head) + original[4096:] if rng.random() < 0.8 else mutate(rng, original[:rng.randint(4, 600)])
        binary = load_binary(data)
        assert binary.format in ("elf", "pe", "macho", "raw")


def mutated_image(rng: random.Random, image: MemoryImage) -> MemoryImage:
    return MemoryImage([Region(r.start, mutate(rng, r.data), r.name, writable=r.writable) for r in image.regions])


def test_mutated_hostile_shapes_stay_bounded():
    """The crafted shapes of test_core_hostile (shared group bodies, long import paths, tables sharing one
    instance array, goTypes headers sharing one array), mutated: only ParseError escapes and output is safe."""
    rng = random.Random(2027)
    blobs = [group_tower(6), file("d.proto", package="p", syntax="proto3", deps=["a/" * 500 + "x.proto"],
                                  messages=[message("M")])]
    for _ in range(HOSTILE_ROUNDS):
        data = mutate(rng, rng.choice(blobs))
        for length in (None, len(data)):
            try:
                blob = read_file_descriptor(data, 0, length=length) if data else None
            except ParseError:
                continue
            if blob is None:
                continue
            registry = Registry([blob.file])
            registry.missing_dependencies(blob.name, blob.file)
            check_rendering(render_file(blob.file, registry).text)
    shared = cpp_table_image(file("t.proto", package="p", syntax="proto3", messages=[message(f"M{i}")
                                                                                  for i in range(20)]),
                             "t.proto", 20, tables=8)
    headers = go_types_candidates([(22, 20), (5, 20)])
    layout = [GoTypeEntry("message", "p.M")]
    for _ in range(HOSTILE_ROUNDS):
        for item in export_plan(analyze_image(mutated_image(rng, shared)), include_well_known=True):
            check_rendering(item.text)
        match_go_types(mutated_image(rng, headers), layout)
