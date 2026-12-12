from __future__ import annotations

import gzip
import io
import random
import struct
import types
import zlib

import pytest

from proto_recover.core import image as image_module, locate as locate_module
from proto_recover.core.errors import AnalysisCancelled, ParseError
from proto_recover.core.image import MemoryImage, Region, SectionHint, SymbolHint
from proto_recover.core.locate import LocateOptions, decode_at, inflate, locate, symbol_kind, unique_files
from proto_recover.core.wire import len_field

from protofixtures import blob_bytes, file, marshal_bytes

P3 = "fixtures/p3.proto"
TEN = "ten1.proto"
LONG = ("fixtures/deeply/nested/directory_with_a_rather_long_name_to_force_two_byte_lengths/"
        "and_some_more_padding_here_xxxxxxxx/long.proto")


def gz(data: bytes) -> bytes:
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0) as handle:
        handle.write(data)
    return out.getvalue()


def junk(size: int, seed: int = 0) -> bytes:
    rng = random.Random(seed)
    return bytes(rng.randrange(256) for _ in range(size))


def image(*chunks: bytes, start: int = 0x1000, writable: bool = False) -> MemoryImage:
    return MemoryImage([Region(start, b"".join(chunks), ".rodata", writable=writable)])


def test_symbol_kinds():
    assert symbol_kind("descriptor_table_protodef_a_2eproto") == "cpp"
    assert symbol_kind("_descriptor_table_protodef_a_2eproto") == "cpp"
    assert symbol_kind("ns::descriptor_table_protodef_x") == "cpp"
    assert symbol_kind("github.com/x/y.file_y_proto_rawDesc") == "go"
    assert symbol_kind("file_y_proto_rawDesc") == "go"
    assert symbol_kind("example.com/a/b.fileDescriptor_0123456789abcdef") == "go-legacy"
    assert symbol_kind("fileDescriptor_00") == "go-legacy"
    assert symbol_kind("main.main") is None and symbol_kind("file_x_proto_goTypes") is None


def test_dedicated_section_with_noise_between_blobs():
    blobs = [blob_bytes(n) for n in (P3, TEN, LONG)]
    noise = b"\x0a\x00\x00\x00\x0a\x05\x00\x00\x00\x1c\x00" + bytes(13)
    data = noise + blobs[0] + b"\x00" + noise + blobs[1] + bytes(7) + blobs[2] + b"\x00"
    img = image(b"\x0a\x09xxxxxxxxx", data, start=0x2000)
    start = 0x2000 + 11
    found = locate(img, [SectionHint("protodesc_cold", start, start + len(data)), SectionHint(".text", 0, 1)]).found
    assert [(f.name, f.method, f.region) for f in found] == [(P3, "section", "protodesc_cold"),
                                                             (TEN, "section", "protodesc_cold"),
                                                             (LONG, "section", "protodesc_cold")]
    assert found[0].address == start + len(noise) and found[0].data == blobs[0] and found[0].span[1] - \
        found[0].span[0] == len(blobs[0])


def test_section_hint_spanning_two_regions():
    a, b = blob_bytes(P3), blob_bytes(TEN)
    img = MemoryImage([Region(0x1000, a), Region(0x1000 + len(a), b)])
    found = locate(img, [SectionHint("protodesc_cold", 0x1000, 0x1000 + len(a) + len(b))],
                   options=LocateOptions(filenames=False)).found
    assert [f.name for f in found] == [P3, TEN]


def test_cpp_symbol_points_at_the_blob():
    raw = blob_bytes(P3)
    img = image(b"\x00" * 16, raw, b"\x00")
    found = locate(img, symbols=[SymbolHint("descriptor_table_protodef_fixtures_2fp3_2eproto", 0x1010),
                                 SymbolHint("unrelated", 0x1010), SymbolHint("file_gone_proto_rawDesc", 0x9000)],
                   options=LocateOptions(filenames=False, compressed=False)).found
    assert [(f.method, f.symbol, f.address) for f in found] == [
        ("symbol", "descriptor_table_protodef_fixtures_2fp3_2eproto", 0x1010)]


def test_go_symbol_with_a_slice_header():
    raw = blob_bytes(TEN)
    header = struct.pack("<QQQ", 0x5000, len(raw), len(raw))
    img = MemoryImage([Region(0x4000, header, ".data", writable=True), Region(0x5000, raw + b"rest")])
    found = locate(img, symbols=[SymbolHint("example.com/ten.file_ten1_proto_rawDesc", 0x4000)],
                   options=LocateOptions(filenames=False, compressed=False)).found
    assert [(f.address, f.size, f.exact, f.method) for f in found] == [(0x5000, len(raw), True, "symbol")]
    bad = MemoryImage([Region(0x4000, struct.pack("<QQQ", 0x5000, 0, 0)), Region(0x5000, raw)])
    assert not locate(bad, symbols=[SymbolHint("file_ten1_proto_rawDesc", 0x4000)],
                      options=LocateOptions(filenames=False, compressed=False)).found
    wrong = MemoryImage([Region(0x4000, struct.pack("<QQQ", 0x5000, 5, 5)), Region(0x5000, b"\x0a\x03abc" + raw)])
    assert not locate(wrong, symbols=[SymbolHint("file_ten1_proto_rawDesc", 0x4000)],
                      options=LocateOptions(filenames=False, compressed=False)).found


def test_go_legacy_symbol_gzip_directly_and_through_a_slice():
    stream = gz(blob_bytes(P3))
    direct = image(stream, b"\x00" * 8)
    found = locate(direct, symbols=[SymbolHint("pkg.fileDescriptor_abcdef0123456789", 0x1000)],
                   options=LocateOptions(filenames=False, compressed=False)).found
    assert [(f.method, f.stream_size, f.symbol) for f in found] == [("gzip", len(stream),
                                                                     "pkg.fileDescriptor_abcdef0123456789")]
    header = struct.pack("<QQQ", 0x8000, len(stream), len(stream))
    sliced = MemoryImage([Region(0x7000, header, writable=True), Region(0x8000, stream)])
    found = locate(sliced, symbols=[SymbolHint("pkg.fileDescriptor_abcdef0123456789", 0x7000)],
                   options=LocateOptions(filenames=False, compressed=False)).found
    assert [(f.address, f.method) for f in found] == [(0x8000, "gzip")]
    nothing = image(b"\x00" * 64)
    assert not locate(nothing, symbols=[SymbolHint("pkg.fileDescriptor_abcdef0123456789", 0x1000)],
                      options=LocateOptions(filenames=False, compressed=False)).found


@pytest.mark.parametrize("name", [P3, TEN, LONG])
def test_file_name_scan_in_random_surroundings(name):
    raw = blob_bytes(name)
    img = image(junk(333, len(name)), raw, junk(77, 5))
    found = locate(img).found
    assert [(f.name, f.address, f.size, f.method) for f in found] == [(name, 0x1000 + 333, len(raw), "filename")]


def test_ten_byte_name_whose_length_byte_is_the_tag_byte():
    raw = file("abcd.proto", package="t", syntax="proto3")
    assert raw[:2] == b"\x0a\x0a"
    found = locate(image(b"\x0a\x0a\x0a", raw)).found
    assert [(f.name, f.address) for f in found] == [("abcd.proto", 0x1003)]


def test_two_byte_name_length_containing_0x0a():
    name = ("d" * 1270) + "/x.proto"
    assert len(name) == 1278 and encode_len(len(name))[1:] == b"\x09"
    name = ("d" * 1280) + "/y.proto"
    assert encode_len(len(name))[1:] == b"\x0a"
    raw = file(name, package="t", syntax="proto3")
    found = locate(image(b"\x01\x02", raw)).found
    assert [(f.name, f.address) for f in found] == [(name, 0x1002)]


def encode_len(value: int) -> bytes:
    from proto_recover.core.wire import encode_varint
    return encode_varint(value)


def test_names_inside_a_blob_are_not_searched_again():
    options = len_field(1, "com.example.proto") + len_field(8, "Outer")
    raw = file("a.proto", package="p", deps=["dep/other.proto"], options=options, syntax="proto2")
    found = locate(image(raw)).found
    assert [f.name for f in found] == ["a.proto"]


def test_candidates_that_do_not_decode_are_skipped():
    img = image(b"\x0a\x07x.proto\x00", b"\x0a\x09\x00\x00x.proto", b"\x0a\x07y.proto\xff\xff")
    assert locate(img).found == ()


def test_python_marshal_prefix_makes_the_blob_exact():
    raw = blob_bytes(P3)
    found = locate(image(b"\xe3\x00", marshal_bytes(raw), b"\x29\x02")).found
    assert [(f.method, f.exact, f.size) for f in found] == [("marshal", True, len(raw))]
    flagged = b"\xf3" + marshal_bytes(raw)[1:]
    assert locate(image(flagged)).found[0].method == "marshal"
    lying = b"s" + (len(raw) + 3).to_bytes(4, "little") + raw + b"\x00\x00\x00"
    [item] = locate(image(lying)).found
    assert item.method == "filename" and item.size == len(raw)


def test_gzip_stream_holding_one_descriptor():
    stream = gz(blob_bytes(TEN))
    found = locate(image(junk(40, 1), stream, junk(40, 2))).found
    assert [(f.method, f.address, f.exact, f.stream_size, f.inner_offset) for f in found] == [
        ("gzip", 0x1000 + 40, True, len(stream), 0)]
    assert found[0].compressed and found[0].span == (0x1028, 0x1028 + len(stream))


def test_gzip_stream_with_a_descriptor_inside_other_data():
    stream = gz(b"head" + marshal_bytes(blob_bytes(TEN)) + b"tail")
    [item] = locate(image(stream)).found
    assert item.method == "gzip" and item.inner_offset == 9 and item.exact


def test_zlib_stream_with_descriptors_inside():
    payload = b"\xe3" + marshal_bytes(blob_bytes(P3)) + b"..." + blob_bytes(TEN) + b"\x00"
    stream = zlib.compress(payload, 9)
    found = locate(image(b"\x00" * 3, stream, b"\x00" * 3)).found
    assert [(f.name, f.method, f.inner_offset, f.stream_size) for f in found] == [
        (P3, "zlib", 6, len(stream)), (TEN, "zlib", 6 + len(marshal_bytes(blob_bytes(P3))) - 5 + 3, len(stream))]


def test_streams_without_descriptors_and_broken_streams():
    img = image(zlib.compress(b"nothing here" * 10), gz(b"plain text"), b"\x78\x9c\x00\x01\x02", b"\x1f\x8b\x08junk")
    result = locate(img)
    assert result.found == () and result.stats["streams_tried"] == 4 and result.stats["streams_inflated"] == 2


def test_inflate_limits():
    stream = zlib.compress(b"a" * 100000)
    assert inflate(stream, 0, gzip=False, limit=200000) == (b"a" * 100000, len(stream))
    assert inflate(stream, 0, gzip=False, limit=1000) is None
    assert inflate(stream[:-3], 0, gzip=False, limit=200000) is None
    assert inflate(stream, 0, gzip=True, limit=200000) is None
    big = zlib.compress(junk(200000, 3), 0)
    assert len(big) > 64 << 10
    assert inflate(big, 0, gzip=False, limit=300000)[1] == len(big)
    assert inflate(big, 0, gzip=False, limit=300000, max_input=1000) is None


def test_stream_limits_and_warnings():
    stream = gz(blob_bytes(TEN))
    img = image(stream, stream)
    result = locate(img, options=LocateOptions(max_streams=1))
    assert len(result.found) == 1 and "stopped after trying 1 compressed streams" in result.warnings
    result = locate(img, options=LocateOptions(max_total_output=10))
    assert len(result.found) == 1 and any("MiB of output" in w for w in result.warnings)
    result = locate(image(zlib.compress(b"x" * 5000)), options=LocateOptions(max_stream_output=100))
    assert result.stats["streams_inflated"] == 0


def test_limit_warnings_are_given_once():
    stream = gz(blob_bytes(TEN))
    img = MemoryImage([Region(0x1000, stream + stream), Region(0x9000, stream)])
    result = locate(img, options=LocateOptions(max_streams=1))
    assert result.warnings == ("stopped after trying 1 compressed streams",)


def test_blob_limit():
    raws = [blob_bytes(n) for n in (P3, TEN, LONG)]
    result = locate(image(*raws), options=LocateOptions(max_blobs=2))
    assert len(result.found) == 2 and result.warnings == ("stopped after 2 descriptors",)
    zipped = image(zlib.compress(raws[0] + raws[1]))
    result = locate(zipped, options=LocateOptions(max_blobs=1))
    assert len(result.found) == 1


def test_disabled_steps():
    raw = blob_bytes(TEN)
    img = image(raw, gz(blob_bytes(P3)))
    hint = [SectionHint("protodesc_cold", 0x1000, 0x1000 + len(raw))]
    none = LocateOptions(sections=False, symbols=False, filenames=False, compressed=False)
    assert locate(img, hint, [SymbolHint("descriptor_table_protodef_x", 0x1000)], none).found == ()
    assert [f.method for f in locate(img, hint).found] == ["section", "gzip"]


def test_unreadable_regions_are_skipped():
    img = MemoryImage([Region(0x1000, blob_bytes(TEN), readable=False)])
    assert locate(img).found == ()


def test_cancel_and_progress():
    raw = blob_bytes(TEN)
    img = image(raw)
    messages = []
    locate(img, progress=messages.append)
    assert any(".proto names" in m for m in messages) and any("compressed" in m for m in messages)
    with pytest.raises(AnalysisCancelled):
        locate(image(raw * 600), should_cancel=lambda: True)
    section = [SectionHint("protodesc_cold", 0x1000, 0x1000 + 600 * len(raw))]
    with pytest.raises(AnalysisCancelled):
        locate(image(raw * 600), section, should_cancel=lambda: True)
    with pytest.raises(AnalysisCancelled):
        locate(image(gz(raw) * 70), options=LocateOptions(filenames=False), should_cancel=lambda: True)
    with pytest.raises(AnalysisCancelled):
        locate(img, symbols=[SymbolHint("x", 0)] * 300, should_cancel=lambda: True)


def test_cancellation_is_polled_by_time_not_only_by_count(monkeypatch):
    clock = [0.0]

    def monotonic():
        clock[0] += 0.1  # every stream takes a tenth of a second
        return clock[0]

    monkeypatch.setattr(locate_module, "time", types.SimpleNamespace(monotonic=monotonic))
    tried = []
    real = locate_module._inflate
    monkeypatch.setattr(locate_module, "_inflate", lambda *args: tried.append(1) or real(*args))
    asked = []

    def cancel():
        asked.append(len(tried))
        return bool(tried)

    stream = gz(blob_bytes(TEN))
    with pytest.raises(AnalysisCancelled):
        locate(image(*(stream + b"\x00" for _ in range(10))), options=LocateOptions(filenames=False),
               should_cancel=cancel)
    assert len(tried) == 1 and asked[-1] == 1  # asked after the first stream, not after 64 of them
    monkeypatch.setattr(image_module, "SEARCH_WINDOW", 7)
    with pytest.raises(AnalysisCancelled):  # a long byte search asks between its windows
        locate(image(bytes(200)), options=LocateOptions(compressed=False), should_cancel=lambda: True)


def test_covered_ranges_merge_when_they_overlap():
    covered = locate_module._Covered()
    covered.add(0, 100)
    covered.add(10, 20)  # inside the first: it used to hide the rest of the first range
    assert 50 in covered and 99 in covered and 100 not in covered and -1 not in covered
    rng = random.Random(5)
    for _ in range(20):
        covered, spans = locate_module._Covered(), []
        for _ in range(50):  # 1000 adds in all
            start = rng.randrange(1000)
            end = start + rng.randrange(60)
            covered.add(start, end)
            spans.append((start, end))
        assert covered.starts == sorted(covered.starts)
        for addr in range(-1, 1100):
            assert (addr in covered) == any(s <= addr < e for s, e in spans), (addr, spans)


def test_decode_at():
    raw = blob_bytes(P3)
    img = image(b"\x00" * 4, raw)
    found = decode_at(img, 0x1004)
    assert (found.method, found.size, found.exact, found.name) == ("manual", len(raw), False, P3)
    assert decode_at(img, 0x1004, length=len(raw)).exact
    with pytest.raises(ParseError, match="not mapped"):
        decode_at(img, 0x10)
    with pytest.raises(ParseError):
        decode_at(img, 0x1000)


def test_unique_files_groups_copies_best_method_first():
    raw = blob_bytes(TEN)
    other = file(TEN, package="different", syntax="proto3")
    img = image(raw, b"\x00", gz(raw), b"\x00", other)
    found = locate(img, [SectionHint("protodesc_cold", 0x1000, 0x1000 + len(raw))]).found
    groups = unique_files(found)
    assert len(groups) == 2
    (first, copies), (second, others) = groups
    assert first.method == "section" and [c.method for c in copies] == ["section", "gzip"]
    assert first.name == second.name and first.digest != second.digest and len(others) == 1
