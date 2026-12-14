"""Mutation fuzzing: malformed input only ever raises ParseError, and nothing printed can break out of syntax."""

from __future__ import annotations

import random
import time
import zlib

import pytest

from proto_recover.core import schema
from proto_recover.core.binfmt import load_binary
from proto_recover.core.descriptor import parse_descriptor_set, read_file_descriptor
from proto_recover.core.emit import EmitOptions, render_file
from proto_recover.core.errors import ParseError
from proto_recover.core.golang import GoTypeEntry, GoTypesBudget, go_types_layout, match_go_types
from proto_recover.core.image import MemoryImage, Region
from proto_recover.core.locate import LocateOptions, locate
from proto_recover.core.message import decode_message
from proto_recover.core.recover import analyze_image, export_plan
from proto_recover.core.registry import Registry
from proto_recover.core.wire import encode_varint

from protofixtures import (FIXTURE_FILES, GO_TRAP_DATA, binary_bytes, blob_bytes, cpp_table_image,
                           descriptor_set_bytes, enum, field, file, go_types_candidates, go_types_trap,
                           go_types_trap_blob, group_tower, message)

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


#: Scalar types whose defaults are checked against a pattern, and the string types (escaped instead).
DEFAULT_TYPES = (1, 2, 3, 4, 5, 6, 7, 8, 13, 14, 15, 16, 17, 18, 9, 12)


def default_value(rng: random.Random) -> str:
    """A default value near (or far from) what protoc writes: digit runs of every length and junk around them."""
    run = "".join(rng.choice("0123456789") for _ in range(rng.choice((0, 1, 3, 24))))
    run += "1" * rng.choice((0, 0, 0, 500, 4090, 4096, 4097, 20000))
    text = rng.choice(("", "", "-", ".", "+")) + run
    text += rng.choice(("", "", ".", ".5", "e", "e+", "e-7", "x", "E10", "..", "inf", "\\377", "\\q"))
    if rng.random() < 0.2:
        text = rng.choice(("inf", "-inf", "nan", "true", "false", "E1", "1x", "0x10", "")) + text[:rng.randint(0, 8)]
    return text


def test_mutated_default_values_render_in_bounded_time():
    """Defaults come from the binary: whatever they hold, rendering stays linear and prints valid syntax."""
    rng = random.Random(56)
    longest = 0.0
    written = 0
    for round_ in range(ITERATIONS):
        fields = [field(f"f{i}", i + 1, rng.choice(DEFAULT_TYPES), type_name=".p.E", default=default_value(rng))
                  for i in range(rng.randint(1, 3))]
        raw = file("d.proto", package="p", syntax=rng.choice(("proto2", "proto2", "proto3")),
                   messages=[message("M", fields)], enums=[enum("E", [("E0", 0), ("E1", 1)])])
        mutated = rng.random() < 0.3
        if mutated:
            raw = mutate(rng, raw)
        try:
            blob = read_file_descriptor(raw, 0, length=len(raw))
        except ParseError:
            continue
        started = time.process_time()
        rendered = render_file(blob.file, Registry([blob.file]))
        if round_ % 50 == 0:
            for item in export_plan(analyze_image(MemoryImage([Region(0x1000, bytes(8) + raw + bytes(8))])),
                                    include_well_known=True):
                check_rendering(item.text)
        longest = max(longest, time.process_time() - started)
        check_rendering(rendered.text)
        if not mutated:  # the value is quoted cut short, however long it is
            assert all(len(w) < 300 for w in rendered.warnings if "cannot be written" in w)
        written += "[default = " in rendered.text
    assert written > 100
    assert longest < 5  # one render of a 20000-digit default took seconds to minutes with the old pattern


def test_mutated_go_types_traps_stay_within_the_element_budget():
    """Crafted goTypes headers and arrays, mutated and with inflated header fields: the search ends normally
    (or with ParseError-free None) and never checks more elements than its budget allows."""
    rng = random.Random(58)
    base = go_types_trap(20, 20)
    layout = go_types_layout(decode_message(go_types_trap_blob(20), "FileDescriptorProto"))
    data_index = next(i for i, r in enumerate(base.regions) if r.writable)
    for _ in range(ITERATIONS):
        regions = list(base.regions)
        data = bytearray(regions[data_index].data)
        for _edit in range(rng.randint(0, 3)):  # inflate or redirect header fields
            header = 24 * rng.randrange(20) + 8 * rng.randrange(3)
            value = rng.choice((0, 1, 21, 22, 1 << 20, 2**63 - 1, 2**64 - 1, GO_TRAP_DATA + rng.randrange(1, 1200)))
            data[header:header + 8] = value.to_bytes(8, "little")
        regions[data_index] = Region(GO_TRAP_DATA, bytes(data), ".data", writable=True)
        image = MemoryImage(regions)
        if rng.random() < 0.5:
            image = mutated_image(rng, image)
        budget = GoTypesBudget(rng.choice((0, 7, 100, 500, None)))
        match_go_types(image, layout, budget=budget)
        assert 0 <= budget.used <= budget.total and budget.left >= 0
        recovery = analyze_image(image)
        assert len(recovery.files) <= 1
