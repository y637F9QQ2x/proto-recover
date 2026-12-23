"""goTypes tables of the same shape: ties settled by the Go type names, and why a table was not labeled."""

from __future__ import annotations

import random
import struct
from typing import Dict, List, Optional, Sequence, Tuple

import pytest

from proto_recover.core import golang
from proto_recover.core import recover as recover_module
from proto_recover.core.image import MemoryImage, Region
from proto_recover.core.message import decode_message
from proto_recover.core.recover import analyze_image
from proto_recover.core.report import export_json, markdown_report, plaintext_report
from proto_recover.core.wire import len_field

from protofixtures import enum, file, message

RODATA = 0x1000
TYPES = RODATA  # where moduledata.types starts in these images
RTYPES = 0x1400
NAMES = 0x1C00
BLOBS = 0x3000
DATA = 0x20000


def go_file(name: str, package: str, go_package: str, messages: Sequence[str] = (), enums: Sequence[str] = ()) -> bytes:
    return file(name, package=package, syntax="proto3", options=len_field(11, go_package),
                messages=[message(m) for m in messages], enums=[enum(e, [(e.upper() + "_ZERO", 0)]) for e in enums])


def name_record(text: str, old: bool = False) -> bytes:
    raw = text.encode("utf-8")
    return b"\x01" + (len(raw).to_bytes(2, "big") if old else bytes([len(raw)])) + raw


def go_image(blobs: Sequence[bytes], tables: Sequence[Sequence[Tuple[str, str]]], *, old: bool = False,
             headers: Optional[Sequence[int]] = None) -> Tuple[MemoryImage, List[int]]:
    """A Go image: ``blobs`` in read-only data and one goTypes slice per table.

    Each table element is ``(kind, type name)``: ``P`` a message pointer (nil
    data) or ``E`` an enum (data points at a zero word).  Every type
    descriptor names its type through ``str`` relative to :data:`TYPES`.
    ``headers`` gives how many slice headers point at each table (1 each by
    default).  Returns the image and the first header address of each table.
    """
    rtypes = bytearray()
    names = bytearray()
    arrays = bytearray()
    zero = DATA  # 16 zero bytes the enum elements point at
    arrays += bytes(16)
    array_at = []
    for table in tables:
        array_at.append(DATA + len(arrays))
        for kind, type_name in table:
            rtype = RTYPES + len(rtypes)
            record = NAMES + len(names)
            names += name_record("*" + type_name, old)
            head = bytearray(0x40)
            head[23] = 5 if kind == "E" else 22
            struct.pack_into("<i", head, 40, record - TYPES)
            rtypes += head
            arrays += struct.pack("<QQ", rtype, zero if kind == "E" else 0)
    header_at = []
    header_bytes = bytearray()
    first = DATA + len(arrays) + 16
    for index, table in enumerate(tables):
        count = headers[index] if headers is not None else 1
        header_at.append(first + len(header_bytes))
        header_bytes += struct.pack("<QQQ", array_at[index], len(table), len(table)) * count
    rodata = bytearray(b"\xff Go buildinf:".ljust(RTYPES - RODATA, b"\x00"))
    rodata += rtypes.ljust(NAMES - RTYPES, b"\x00")
    rodata += names.ljust(BLOBS - NAMES, b"\x00")
    for blob in blobs:
        rodata += blob + bytes(8)
    data = bytes(arrays) + bytes(16) + bytes(header_bytes)
    return MemoryImage([Region(RODATA, bytes(rodata), ".rodata"), Region(DATA, data, ".data", writable=True)]), \
        header_at


ANCHOR = go_file("a.proto", "pa", "example.com/pa;pa", ["First", "second_msg"])
ANY = go_file("t1.proto", "t1", "example.com/t1", ["Any"])
DURATION = go_file("t2.proto", "t2", "example.com/x/t2", ["Duration"])


def by_name(recovery) -> Dict[str, object]:
    return {item.name: item for item in recovery.files}


def test_go_names_follow_protoc_gen_go():
    assert golang.go_camel_case("second_msg") == "SecondMsg" and golang.go_camel_case("Outer.inner") == "OuterInner"
    assert golang.go_camel_case("Outer.Inner") == "Outer_Inner" and golang.go_camel_case("_x") == "XX"
    assert golang.go_camel_case("a.b2c_9") == "AB2C_9" and golang.go_camel_case("\u00e9") == "\u00e9"
    assert golang.go_camel_case("x_y") == "XY" and golang.go_camel_case("A._b") == "A_XB"
    decoded = decode_message(ANCHOR, "FileDescriptorProto")
    assert golang.go_package_name(decoded) == "pa"
    assert golang.go_package_name(decode_message(DURATION, "FileDescriptorProto")) == "t2"
    assert golang.go_package_name(decode_message(go_file("q.proto", "q", "example.com/my-pkg/"),
                                                 "FileDescriptorProto")) == "my_pkg"
    assert golang.go_package_name(decode_message(file("n.proto", package="n"), "FileDescriptorProto")) == ""
    layout = golang.go_types_layout(decoded)
    assert golang.go_type_names(decoded, layout) == ("pa.First", "pa.SecondMsg")
    plain = decode_message(file("n.proto", package="n", messages=[message("M")]), "FileDescriptorProto")
    assert golang.go_type_names(plain, golang.go_types_layout(plain)) == (None,)
    foreign = [golang.GoTypeEntry("dependency message", "x.D"), golang.GoTypeEntry("message", "other.M")]
    assert golang.go_type_names(decoded, foreign) == (None, None)


@pytest.mark.parametrize("old", [False, True])
def test_ties_are_settled_by_the_type_names_of_an_anchored_base(old):
    image, headers = go_image([ANCHOR, ANY, DURATION], [
        [("P", "pa.First"), ("P", "pa.SecondMsg")], [("P", "t2.Duration")], [("P", "t1.Any")]], old=old)
    recovery = analyze_image(image)
    items = by_name(recovery)
    anchor, any_, duration = items["a.proto"], items["t1.proto"], items["t2.proto"]
    assert anchor.go_types.header == headers[0] and not anchor.go_types.chosen_by_names
    assert any_.go_types is not None and any_.go_types.header == headers[2] and any_.go_types.chosen_by_names
    assert duration.go_types is not None and duration.go_types.header == headers[1]
    assert any_.go_types.kinds_checked and any_.go_types_miss == "" and any_.go_types_label.endswith("_goTypes")
    report = markdown_report(recovery, "t", "app")
    assert "chosen among several by the Go type names" in report
    exported = {f["name"]: f for f in export_json(recovery)["files"]}
    assert exported["t1.proto"]["go_types"]["chosen_by_names"] is True
    assert exported["a.proto"]["go_types"]["chosen_by_names"] is False


def test_a_near_miss_stays_unlabeled_and_says_why():
    image, headers = go_image([ANCHOR, ANY, DURATION], [
        [("P", "pa.First"), ("P", "pa.SecondMsg")], [("P", "t2.Durations")], [("P", "t1.Any")]])
    recovery = analyze_image(image)
    items = by_name(recovery)
    assert items["t1.proto"].go_types.header == headers[2]
    duration = items["t2.proto"]
    assert duration.go_types is None and duration.go_types_miss == "ambiguous: 2 tables fit"
    text = markdown_report(recovery, "t", "app")
    assert "Go goTypes of t2.proto not labeled: ambiguous: 2 tables fit" in text
    assert "Go goTypes of t2.proto not labeled" in plaintext_report(recovery, "t", "app")
    exported = {f["name"]: f for f in export_json(recovery)["files"]}
    assert exported["t2.proto"]["go_types_miss"] == "ambiguous: 2 tables fit"
    assert "go_types_miss" not in exported["t1.proto"]


def test_two_tables_with_the_same_names_stay_ambiguous():
    image, _headers = go_image([ANCHOR, ANY, DURATION], [
        [("P", "pa.First"), ("P", "pa.SecondMsg")], [("P", "t1.Any")], [("P", "t1.Any")]])
    items = by_name(analyze_image(image))
    assert items["t1.proto"].go_types is None and items["t2.proto"].go_types is None
    assert items["t1.proto"].go_types_miss.startswith("ambiguous")


def test_a_matching_array_with_two_headers_is_not_chosen():
    image, _headers = go_image([ANCHOR, ANY, DURATION], [
        [("P", "pa.First"), ("P", "pa.SecondMsg")], [("P", "t2.Duration")], [("P", "t1.Any")]],
        headers=[1, 1, 2])
    items = by_name(analyze_image(image))
    assert items["t1.proto"].go_types is None and items["t1.proto"].go_types_miss == "ambiguous: 3 tables fit"
    assert items["t2.proto"].go_types is not None  # its own table has one header


def test_without_an_anchor_two_names_find_the_base_themselves():
    right = go_file("r.proto", "r", "example.com/r", ["C"], ["Mode"])
    # r.proto's layout is (enum, message); l.proto has the same shape, so both tables fit both files
    left = go_file("l.proto", "l", "example.com/l", ["B"], ["Kindness"])
    image, headers = go_image([left, right], [[("E", "r.Mode"), ("P", "r.C")], [("E", "l.Kindness"), ("P", "l.B")]])
    items = by_name(analyze_image(image))
    assert items["l.proto"].go_types.header == headers[1] and items["l.proto"].go_types.chosen_by_names
    assert items["r.proto"].go_types.header == headers[0]
    # names of equal lengths laid out alike make a wrong candidate offer a base that fits too: then nothing is chosen
    left = go_file("l.proto", "l", "example.com/l", ["B"], ["Kind"])
    image, _headers = go_image([left, right], [[("E", "r.Mode"), ("P", "r.C")], [("E", "l.Kind"), ("P", "l.B")]])
    items = by_name(analyze_image(image))
    assert items["l.proto"].go_types is None and items["l.proto"].go_types_miss == "ambiguous: 2 tables fit"


def test_a_single_name_without_an_anchor_decides_nothing():
    image, _headers = go_image([ANY, DURATION], [[("P", "t2.Duration")], [("P", "t1.Any")]])
    items = by_name(analyze_image(image))
    assert items["t1.proto"].go_types is None and items["t1.proto"].go_types_miss == "ambiguous: 2 tables fit"


def test_miss_reasons_for_no_table_and_a_spent_budget(monkeypatch):
    lone = go_file("z.proto", "z", "example.com/z", ["Z"])
    image, _headers = go_image([lone], [[("P", "z.Z"), ("P", "z.Y")]])
    [item] = analyze_image(image).files
    assert item.go_types is None and item.go_types_miss == "no table fits"
    image, _headers = go_image([ANY], [[("P", "t1.Any")]])

    class Spent(golang.GoTypesBudget):
        def __init__(self, total=None) -> None:
            super().__init__(0)

    monkeypatch.setattr(recover_module, "GoTypesBudget", Spent)
    [item] = analyze_image(image).files
    assert item.go_types is None and item.go_types_miss == "not searched: the goTypes element budget was spent"


def test_more_ties_than_kept_are_reported_as_at_least(monkeypatch):
    monkeypatch.setattr(golang, "MAX_TIED", 1)
    image, _headers = go_image([ANY, DURATION], [[("P", "t2.Duration")], [("P", "t1.Any")]])
    items = by_name(analyze_image(image))
    assert items["t1.proto"].go_types_miss == "ambiguous: at least 1 tables fit"


def test_unverified_ties_and_layouts_without_types():
    image = MemoryImage([Region(0x1000, bytes(0x40), ".rodata"),
                         Region(0x2000, struct.pack("<QQ", 0x1000, 0) + struct.pack("<QQQ", 0x2000, 1, 1) * 2,
                                ".data", writable=True)])
    layout = [golang.GoTypeEntry("message", "p.M")]
    match, miss = golang.match_go_types_explained(image, layout, names=("p.M",))
    assert match is None and miss == "ambiguous: 2 tables fit"  # kind 0 is not a pointer: unverified, not chosen
    assert golang.match_go_types_explained(image, [golang.GoTypeEntry("map entry", "p.E")]) == (None, "")
    cache: dict = {}
    golang.match_go_types(image, layout, cache)
    assert golang.match_go_types_explained(image, layout, cache) == (None, "no single table fits")


def test_name_reading_is_bounded():
    data = b"\x01\xff\xff\xff\xff\x0f" + bytes(16)
    image = MemoryImage([Region(0x1000, data)])
    assert golang._names_at(image, 0x1000) == []  # an over-long varint and a length past the data
    assert golang._names_at(image, 0x9000) == []
    assert golang._names_at(MemoryImage([Region(0x1000, b"\x01\x80")]), 0x1000) == []
    rtype_off_missing = MemoryImage([Region(0x1000, bytes(8))])
    assert not golang._type_name_matches(rtype_off_missing, 0, 0x1000, b"*p.M")
    budget = golang.GoTypesBudget(3)
    assert golang._charge(budget, 2) and not golang._charge(budget, 2)
    assert budget.capped and budget.left == 0 and budget.used == 3
    assert golang._bases(rtype_off_missing, [0x1000], [(0, b"*p.M")], [0x1000], golang.GoTypesBudget()) == set()


def test_name_checks_charge_the_budget_and_base_searches_are_capped(monkeypatch):
    image, _headers = go_image([ANCHOR, ANY, DURATION], [
        [("P", "pa.First"), ("P", "pa.SecondMsg")], [("P", "t2.Duration")], [("P", "t1.Any")]])
    monkeypatch.setattr(golang, "MAX_BASE_SEARCHES", 0)
    items = by_name(analyze_image(image))
    assert items["t1.proto"].go_types is None  # no search for the name record: no base, no choice
    monkeypatch.setattr(golang, "MAX_BASE_SEARCHES", 32)
    state = golang.GoTypesState()
    budget = golang.GoTypesBudget()
    decoded = {item.name: item.file for item in analyze_image(image).files}
    for name in ("a.proto", "t1.proto"):
        layout = golang.go_types_layout(decoded[name])
        golang.match_go_types(image, layout, {}, budget=budget, names=golang.go_type_names(decoded[name], layout),
                              state=state)
    assert state.types_base == TYPES
    tight = golang.GoTypesBudget(budget.used - 1)  # the same work with one check fewer runs out in the names
    state = golang.GoTypesState()
    for name in ("a.proto", "t1.proto"):
        layout = golang.go_types_layout(decoded[name])
        golang.match_go_types(image, layout, {}, budget=tight, names=golang.go_type_names(decoded[name], layout),
                              state=state)
    assert tight.capped and tight.left == 0


def test_a_tie_the_budget_stopped_says_so_not_ambiguous():
    image, _headers = go_image([ANCHOR, ANY, DURATION], [
        [("P", "pa.First"), ("P", "pa.SecondMsg")], [("P", "t2.Duration")], [("P", "t1.Any")]])
    decoded = {item.name: item.file for item in analyze_image(image).files}
    budget = golang.GoTypesBudget()
    state = golang.GoTypesState()
    for name in ("a.proto", "t1.proto"):
        layout = golang.go_types_layout(decoded[name])
        golang.match_go_types(image, layout, {}, budget=budget, names=golang.go_type_names(decoded[name], layout),
                              state=state)
    tight = golang.GoTypesBudget(budget.used - 1)  # the search fits, the name checks of the tie do not
    state = golang.GoTypesState()
    misses = []
    for name in ("a.proto", "t1.proto"):
        layout = golang.go_types_layout(decoded[name])
        misses.append(golang.match_go_types_explained(image, layout, {}, budget=tight, state=state,
                                                      names=golang.go_type_names(decoded[name], layout))[1])
    assert tight.capped and misses == ["", "not settled: the goTypes element budget was spent"]
    # a budget spent before the types base was found stops the name checks too
    layout = golang.go_types_layout(decoded["t1.proto"])
    search = golang._search(image, golang._shape(layout))
    spent = golang.GoTypesBudget()
    spent.capped = True
    assert golang._choose(image, search, golang.go_type_names(decoded["t1.proto"], layout), len(layout),
                          golang.GoTypesState(), None, spent) == (None, True)


def test_a_go_package_name_after_the_semicolon_is_sanitized():
    dashed = go_file("d.proto", "d", "example.com/x;foo-bar", ["Msg"])
    assert golang.go_package_name(decode_message(dashed, "FileDescriptorProto")) == "foo_bar"
    image, headers = go_image([ANCHOR, ANY, dashed], [
        [("P", "pa.First"), ("P", "pa.SecondMsg")], [("P", "foo_bar.Msg")], [("P", "t1.Any")]])
    items = by_name(analyze_image(image))
    assert items["d.proto"].go_types is not None and items["d.proto"].go_types.header == headers[1]
    assert items["d.proto"].go_types.chosen_by_names


def test_mutated_go_type_names_and_tables_never_raise():
    """Names and tables come from the binary: 2000 mutated images give bounded answers and keep the budget sane."""
    rng = random.Random(1717)
    image, _headers = go_image([ANCHOR, ANY, DURATION], [
        [("P", "pa.First"), ("P", "pa.SecondMsg")], [("P", "t2.Duration")], [("P", "t1.Any")]],
        old=rng.random() < 0.5)
    decoded = [decode_message(blob, "FileDescriptorProto") for blob in (ANCHOR, ANY, DURATION)]
    layouts = [(golang.go_types_layout(f), f) for f in decoded]
    for _ in range(2000):
        regions = []
        for region in image.regions:
            body = bytearray(region.data)
            for _edit in range(rng.randint(0, 4)):
                pos = rng.randrange(len(body))
                body[pos:pos + 1] = bytes([rng.choice((0, 1, 2, 0x7F, 0x80, 0xFF, rng.randrange(256)))])
            regions.append(Region(region.start, bytes(body), region.name, writable=region.writable))
        mutated = MemoryImage(regions)
        state = golang.GoTypesState()
        budget = golang.GoTypesBudget(rng.choice((None, 3, 40, 400)))
        cache: dict = {}
        for layout, decoded_file in layouts:
            match, miss = golang.match_go_types_explained(mutated, layout, cache, budget=budget, state=state,
                                                          names=golang.go_type_names(decoded_file, layout))
            assert (match is None) != (miss == "")
            assert match is None or len(match.entries) == len(layout)
        assert 0 <= budget.used <= budget.total and budget.left >= 0
        assert state.base_searches_left >= 0
