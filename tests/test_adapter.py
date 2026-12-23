from __future__ import annotations

import struct
import zlib

import binaryninja as bn
import pytest

from proto_recover import bn_adapter as adapter
from proto_recover.core import binfmt
from proto_recover.core.errors import AnalysisCancelled
from proto_recover.core.image import MemoryImage, Region
from proto_recover.core.recover import RecoverOptions, analyze_image
from proto_recover.core.wire import len_field

from bnviews import view_from_fixture, view_from_image
from protofixtures import blob_bytes, cpp_table_image, expected, field, file, message


def recovery_of(view, **kwargs):
    return analyze_image(adapter.image_from_view(view), adapter.section_hints(view), adapter.symbol_hints(view),
                         RecoverOptions(**kwargs), data_refs=adapter.data_refs(view))


def test_logging_and_ui_helpers(monkeypatch):
    adapter.log("info", "hello")
    assert bn.LOG[-1] == ("info", "hello", adapter.LOGGER_NAME)
    assert adapter.ui_enabled() is False
    bn.STATE["ui"] = True
    assert adapter.ui_enabled() is True
    monkeypatch.setattr(bn, "core_ui_enabled", lambda: 1 / 0)
    assert adapter.ui_enabled() is False
    monkeypatch.delattr(bn, "core_ui_enabled")
    assert adapter.ui_enabled() is False
    adapter.show_message("T", "x", error=True)
    adapter.show_message("T", "y", warning=True)
    adapter.show_message("T", "z")
    assert [m[3] for m in bn.MESSAGES] == [bn.MessageBoxIcon.ErrorIcon, bn.MessageBoxIcon.WarningIcon,
                                          bn.MessageBoxIcon.InformationIcon]
    view = bn.BinaryView(b"\x00" * 4)
    adapter.show_report(view, "T", "md", "plain")
    adapter.show_report(None, "T2", "md", "plain")
    assert bn.REPORTS[0][0] is view and bn.REPORTS[1][0] is None


def test_view_arch_defaults():
    assert adapter.view_arch(bn.BinaryView(b"", arch=bn.Architecture("ppc", 4, bn.Endianness.BigEndian))) == (4, True)

    class Odd:
        address_size = 3
        arch = None
        endianness = None

    assert adapter.view_arch(Odd()) == (8, False)


def test_image_from_view_reads_readable_segments():
    view = view_from_fixture("cpp36")
    image = adapter.image_from_view(view)
    assert len(image.regions) == len(view.segments)
    assert any(r.writable for r in image.regions) and any(r.executable for r in image.regions)
    flat = bn.BinaryView(b"abc", start=0x10, segments=[])
    flat._segments = []
    assert [(r.start, r.data) for r in adapter.image_from_view(flat).regions] == [(0x10, b"abc")]
    hidden = bn.BinaryView(b"abcd", start=0, segments=[bn.Segment(0, 4, 0)])
    assert adapter.image_from_view(hidden).regions == ()
    capped = adapter.image_from_view(view, max_bytes=10)
    assert capped.regions == () and any("not searched" in t for _l, t, _g in bn.LOG)


def test_unbacked_segment_ranges_get_capped_zero_fill(monkeypatch):
    monkeypatch.setattr(binfmt, "MAX_FILL", 0x1000)
    monkeypatch.setattr(binfmt, "MAX_TOTAL_FILL", 0x2800)
    flags = bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentWritable
    # six 1 GiB segments (.bss style) whose file backs 0x10 bytes each
    view = bn.BinaryView(b"\x01" * 0xC000, start=0,
                         segments=[bn.Segment(index * 0x2000, 1 << 30, flags, data_length=0x10) for index in range(6)])
    image = adapter.image_from_view(view)
    assert [len(r.data) for r in image.regions] == [0x1010, 0x1010, 0x810, 0x10, 0x10, 0x10]
    assert view.reads == [(index * 0x2000, 0x10) for index in range(6)]  # only the backed bytes are read
    assert sum(len(r.data) - 0x10 for r in image.regions) <= binfmt.MAX_TOTAL_FILL
    assert all(r.data[:0x10] == b"\x01" * 0x10 and not r.data[0x10:].strip(b"\x00") for r in image.regions)


def test_section_and_symbol_hints():
    view = view_from_fixture("cpp36")
    sections = adapter.section_hints(view)
    assert "protodesc_cold" in {s.name for s in sections}
    symbols = adapter.symbol_hints(view)
    assert symbols and all("descriptor_table_protodef_" in s.name for s in symbols)
    go = view_from_fixture("golegacy")
    assert [s.name.rsplit(".", 1)[-1] for s in adapter.symbol_hints(go)] == ["fileDescriptor_e536998f61b2aaca"]

    class NoSymbols:
        pass

    class Broken:
        def get_symbols(self):
            raise RuntimeError("nope")

    assert adapter.symbol_hints(NoSymbols()) == [] and adapter.symbol_hints(Broken()) == []
    with pytest.raises(AnalysisCancelled):
        adapter.symbol_hints(view, lambda: True)
    assert adapter.symbol_hints(view, lambda: False) == symbols


def test_data_refs():
    view = bn.BinaryView(b"\x00" * 64, start=0x1000)
    view.analysis_data_refs.append((0x1010, 0x1020))
    refs = adapter.data_refs(view)
    assert refs(0x1020) == [0x1010] and refs(0x1030) == []

    class Broken:
        def get_data_refs(self, addr, length=None, max_items=None):
            raise RuntimeError("no analysis")

    assert adapter.data_refs(Broken())(1) == [] and adapter.data_refs(object())(1) == []


@pytest.mark.parametrize("key", ["cpp36", "cpp321", "mingw"])
def test_apply_labels_a_stripped_cpp_build(key):
    view = view_from_fixture(key, symbols=False)
    recovery = recovery_of(view)
    summary = adapter.apply_recovery(view, recovery)
    labels = expected(key)["labels"]
    assert summary.errors == 0 and summary.blobs_typed == len(recovery.files)
    assert summary.tables == len(recovery.files) and summary.types_defined == 2
    for item in recovery.files:
        assert view.get_symbol_at(item.found.address).name == item.label
        assert view.get_data_var_at(item.found.address).type.text == f"char[{item.found.size:#x}]"
        assert view.get_comment_at(item.found.address).startswith("[proto-recover] protobuf descriptor of")
        table = labels[item.name]["table"]
        assert view.get_symbol_at(table).name == labels[item.name]["table_symbol"]
        assert view.get_data_var_at(table).type.text == "struct protobuf_DescriptorTable"
        for address, cls, rtti, _symbol in labels[item.name]["instances"]:
            ns, _sep, simple = cls.rpartition("::")
            assert view.get_symbol_at(address).name == f"{ns}::_{simple}_default_instance_"
    assert summary.instances == sum(len(v["instances"]) for v in labels.values()) == summary.vtables
    stored = view.query_metadata("proto_recover.state")
    assert adapter.METADATA_KEY == "proto_recover.state"
    assert stored["format"] == "proto-recover-state" and stored["version"] == 1
    assert stored["files"] == len(recovery.files) and stored["cpp_tables"] == len(recovery.files)
    rows = dict(summary.rows())
    assert rows["Descriptor blobs typed"] == str(len(recovery.files)) and "C++ vtables named" in rows


LEGACY = {"files": 2, "descriptors": [{"name": "a.proto", "address": 4096}], "cpp_tables": 1, "go_types": 0,
          "hints": []}


def test_a_summary_under_the_old_key_is_carried_over():
    view = view_from_fixture("cpp36", symbols=False)
    view.store_metadata(adapter.LEGACY_METADATA_KEY, LEGACY)
    current = dict(LEGACY, format="proto-recover-state", version=1)
    assert adapter.stored_state(view) == current  # reading converts it and changes nothing
    assert view.query_metadata(adapter.LEGACY_METADATA_KEY) == LEGACY
    assert adapter.migrate_state(view) and adapter.stored_state(view) == current
    assert view.query_metadata(adapter.METADATA_KEY) == current
    assert view.get_metadata(adapter.LEGACY_METADATA_KEY) is None
    assert not adapter.migrate_state(view)  # once
    view.store_metadata(adapter.LEGACY_METADATA_KEY, LEGACY)
    assert adapter.migrate_state(view)  # a newer summary under the current key is kept; the old entry goes
    assert view.query_metadata(adapter.METADATA_KEY) == current
    assert view.get_metadata(adapter.LEGACY_METADATA_KEY) is None
    view.store_metadata(adapter.LEGACY_METADATA_KEY, LEGACY)
    recovery = recovery_of(view)
    adapter.apply_recovery(view, recovery)  # labeling stores its own summary and leaves no old entry behind
    assert view.get_metadata(adapter.LEGACY_METADATA_KEY) is None
    assert adapter.stored_state(view)["files"] == len(recovery.files) == 9
    assert any("moved the summary" in t for _l, t, _g in bn.LOG)


def test_stored_summaries_that_are_missing_corrupt_or_newer_are_absent(monkeypatch):
    view = bn.BinaryView(b"\x00" * 16)
    assert adapter.stored_state(view) is None and not adapter.migrate_state(view)
    for value in ("text", [1, 2], {"format": "other", "version": 1},
                  {"format": "proto-recover-state", "version": 2}, {"format": "proto-recover-state", "version": True},
                  {"format": "proto-recover-state"}):
        view.store_metadata(adapter.METADATA_KEY, value)
        assert adapter.stored_state(view) is None, value
    view.remove_metadata(adapter.METADATA_KEY)
    for value in (["not", "ours"], {"files": "2", "descriptors": []}, {"files": True, "descriptors": []},
                  {"files": 2}, dict(LEGACY, version=1)):
        view.store_metadata(adapter.LEGACY_METADATA_KEY, value)
        assert adapter.stored_state(view) is None and not adapter.migrate_state(view), value
        assert view.query_metadata(adapter.LEGACY_METADATA_KEY) == value  # an entry the plugin did not write stays
    view.store_metadata(adapter.LEGACY_METADATA_KEY, LEGACY)
    view.store_metadata(adapter.METADATA_KEY, {"format": "proto-recover-state", "version": 2})
    assert adapter.stored_state(view) is None  # a newer summary is not mistaken for the old one

    class NoMetadata:
        pass

    class Broken:
        def query_metadata(self, key):
            raise RuntimeError("no metadata here")

    assert adapter.stored_state(NoMetadata()) is None and adapter.stored_state(Broken()) is None
    assert not adapter.migrate_state(Broken())
    failing = bn.BinaryView(b"\x00" * 16)
    failing.store_metadata(adapter.LEGACY_METADATA_KEY, LEGACY)
    monkeypatch.setattr(failing, "remove_metadata", lambda key: 1 / 0)
    assert not adapter.migrate_state(failing)
    assert any("could not move the stored summary" in t for level, t, _g in bn.LOG if level == "debug")


def test_vtable_symbols_sit_at_the_vtable_start():
    view = view_from_fixture("cpp36", symbols=False)
    recovery = recovery_of(view)
    adapter.apply_recovery(view, recovery)
    symbols = {s.address: s.name for s in view_from_fixture("cpp36").get_symbols()}
    named = [s for s in view.get_symbols() if s.name.startswith("vtable for ")]
    assert named and all(symbols[s.address].startswith("_ZTV") for s in named)


def test_apply_keeps_existing_names_and_user_types():
    view = view_from_fixture("cpp36")
    recovery = recovery_of(view)
    first = recovery.files[0]
    view.define_user_data_var(first.found.address, bn.Type.int(4, False))
    summary = adapter.apply_recovery(view, recovery)
    assert summary.symbols_named < summary.names_kept and summary.blobs_typed == len(recovery.files) - 1
    assert view.get_data_var_at(first.found.address).type.text == "uint32_t"
    again = adapter.apply_recovery(view, recovery)
    assert again.comments == 0


def test_apply_go_tables():
    view = view_from_fixture("go", symbols=False)
    recovery = recovery_of(view)
    summary = adapter.apply_recovery(view, recovery)
    matched = [f for f in recovery.files if f.go_types is not None]
    assert summary.go_tables == len(matched) > 0 and summary.errors == 0
    p3 = next(f for f in matched if f.name == "fixtures/p3.proto")
    assert view.get_symbol_at(p3.go_types.header).name == "example.com/fixtures/p3.file_fixtures_p3_proto_goTypes"
    assert view.get_data_var_at(p3.go_types.array).type.text == "struct go_eface[0xc]"
    assert view.get_comment_at(p3.go_types.array + 16 * 4) == "[proto-recover] goTypes[4]: fixtures.p3.Outer (message)"
    assert view.get_symbol_at(p3.found.address).name == "example.com/fixtures/p3.file_fixtures_p3_proto_rawDesc"


def test_apply_compressed_and_copies():
    view = view_from_fixture("golegacy", symbols=False)
    recovery = recovery_of(view)
    adapter.apply_recovery(view, recovery)
    [item] = recovery.files
    assert view.get_data_var_at(item.found.address).type.text == f"uint8_t[{item.found.stream_size:#x}]"
    assert "inside this compressed stream" in view.get_comment_at(item.found.address)
    data = bytes(view.read(item.found.address, item.found.stream_size))
    doubled = bn.BinaryView(data + b"\x00" * 16 + data, start=0x1000)
    recovery = recovery_of(doubled)
    adapter.apply_recovery(doubled, recovery)
    [item] = recovery.files
    copy = item.copies[1]
    assert doubled.get_symbol_at(copy.address).name.endswith(f".copy_{copy.address:x}")


def test_apply_reports_errors_without_stopping(monkeypatch):
    view = view_from_fixture("cpp36", symbols=False)
    recovery = recovery_of(view)

    def fail(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(view, "define_user_symbol", fail)
    monkeypatch.setattr(view, "set_comment_at", fail)
    monkeypatch.setattr(view, "define_user_data_var", fail)
    monkeypatch.setattr(view, "parse_types_from_string", fail)
    monkeypatch.setattr(view, "store_metadata", fail)
    summary = adapter.apply_recovery(view, recovery)
    assert summary.errors > adapter.MAX_LOGGED_ERRORS and summary.blobs_typed == 0
    warnings = [t for level, t, _g in bn.LOG if level == "warn"]
    assert len([w for w in warnings if "boom" in w]) == adapter.MAX_LOGGED_ERRORS
    assert any("more errors follow" in w for w in warnings)


def test_named_types_that_do_not_parse(monkeypatch):
    view = view_from_fixture("cpp36", symbols=False)
    recovery = recovery_of(view)
    monkeypatch.setattr(view, "parse_type_string", lambda text, import_dependencies=True: 1 / 0)
    summary = adapter.apply_recovery(view, recovery)
    assert summary.tables == 0 and summary.instances > 0


def test_cancel_reverts_the_run():
    view = view_from_fixture("cpp36", symbols=False)
    recovery = recovery_of(view)
    calls = []

    def cancel():
        calls.append(1)
        return len(calls) > 2

    summary = adapter.apply_recovery(view, recovery, cancelled=cancel)
    assert summary.cancelled and summary.reverted and view.reverted == 1
    assert view.get_symbol_at(recovery.files[0].found.address) is None
    with pytest.raises(KeyError):
        view.query_metadata(adapter.METADATA_KEY)


def test_undo_without_transactions(monkeypatch):
    view = view_from_fixture("cpp36", symbols=False)
    recovery = recovery_of(view)
    monkeypatch.setattr(type(view), "undoable_transaction", None)
    adapter.apply_recovery(view, recovery, adapter.ApplyOptions(tables=False))
    assert view.undo_groups == 1 and view.open_undo is None
    summary = adapter.apply_recovery(view, recovery, cancelled=lambda: True)
    assert summary.cancelled and summary.reverted
    monkeypatch.setattr(type(view), "revert_undo_actions", None)
    summary = adapter.apply_recovery(view, recovery, cancelled=lambda: True)
    assert summary.cancelled and not summary.reverted
    assert any("changes made so far are kept" in t for _l, t, _g in bn.LOG)


def test_apply_options_and_rows():
    view = view_from_fixture("cpp36", symbols=False)
    recovery = recovery_of(view)
    summary = adapter.apply_recovery(view, recovery, adapter.ApplyOptions(blobs=False, tables=True),
                                     progress=lambda text: None)
    assert summary.blobs_typed == 0 and summary.tables
    rows = dict(summary.rows(adapter.ApplyOptions(blobs=False, tables=False)))
    assert "Descriptor blobs typed" not in rows and "C++ descriptor tables typed" not in rows


def test_tables_that_share_instances_name_each_instance_once():
    count, tables = 2000, 64
    blob = file("t.proto", package="p", syntax="proto3", messages=[message(f"M{i}") for i in range(count)])
    view = view_from_image(cpp_table_image(blob, "t.proto", count, tables=tables))
    recovery = recovery_of(view)
    assert len(recovery.files[0].cpp_tables) == tables
    summary = adapter.apply_recovery(view, recovery)
    assert summary.errors == 0 and summary.tables == tables and summary.instances == count  # not tables * count
    defined = [s.name for s in view.get_symbols() if s.name.endswith("_default_instance_")]
    assert len(defined) == len(set(defined)) == count


def go_view_with_control_characters():
    """A Go-flavored view whose descriptor carries newlines in a nested name, a type name and go_package."""
    blob = file("a.proto", package="p", syntax="proto3", options=len_field(11, "ex.com/p\nx"),
                messages=[message("M", [field("d", 1, 11, 1, ".q.D\nE")], nested=[message("A\nB")])])
    rodata = bytearray(0x40)
    rodata[23] = 22  # a Go type descriptor of kind pointer, as *Message types have
    rodata += b"\xff Go buildinf:" + bytes(8) + blob + bytes(8)
    data = bytearray(0x100)
    struct.pack_into("<QQQ", data, 0x10, 0x4100, 3, 3)  # the goTypes slice: p.M, p.M.A\nB and q.D\nE
    data += struct.pack("<QQ", 0x1000, 0) * 3
    return view_from_image(MemoryImage([Region(0x1000, bytes(rodata), ".rodata"),
                                        Region(0x4000, bytes(data), ".data", writable=True)]))


def cpp_view_with_control_characters():
    blob = file("c.proto", package="p", syntax="proto3", messages=[message("M", nested=[message("A\nB")])])
    return view_from_image(cpp_table_image(blob, "c.proto", 2))


def printable(text: str) -> bool:
    return all(0x20 <= ord(c) != 0x7F for c in text)


@pytest.mark.parametrize("make", [go_view_with_control_characters, cpp_view_with_control_characters])
def test_names_from_the_binary_reach_the_view_escaped(make):
    view = make()
    recovery = recovery_of(view)
    [item] = recovery.files
    assert item.go_types is not None or item.cpp_tables[0].instances
    summary = adapter.apply_recovery(view, recovery)
    assert summary.errors == 0
    names = [s.name for s in view.get_symbols()]
    assert names and all(printable(n) for n in names) and any("\\x0a" in n for n in names)
    for text in view.comments.values():
        assert all(line.startswith("[proto-recover]") and printable(line) for line in text.split("\n")), text
    assert any("\\x0a" in text for text in view.comments.values())
    assert adapter.remove_comments(view) > 0 and not any(view.comments.values())


def test_descriptors_in_one_stream_keep_all_their_comment_lines():
    stream = zlib.compress(blob_bytes("fixtures/p3.proto") + b"\x00" + blob_bytes("ten1.proto") + b"\x00", 9)
    view = bn.BinaryView(b"\x00" * 16 + stream + b"\x00" * 16, start=0x1000)
    address = 0x1010
    view.set_comment_at(address, "mine")
    recovery = recovery_of(view)
    assert [f.found.address for f in recovery.files] == [address, address]
    adapter.apply_recovery(view, recovery)
    lines = view.get_comment_at(address).split("\n")
    assert lines[0] == "mine" and len(lines) == 3
    assert [line.split(" inside this", 1)[0] for line in lines[1:]] == [
        "[proto-recover] protobuf descriptor of fixtures/p3.proto", "[proto-recover] protobuf descriptor of ten1.proto"]
    first = view.get_comment_at(address)
    adapter.apply_recovery(view, recovery)
    assert view.get_comment_at(address) == first  # a second run leaves the same lines


def test_many_descriptors_in_one_stream_write_one_bounded_comment(monkeypatch):
    count = 5000
    blobs = b"".join(file(f"f{i}.proto", package="p", syntax="proto3", messages=[message("M")]) + b"\x00"
                     for i in range(count))
    view = bn.BinaryView(b"\x00" * 16 + zlib.compress(blobs, 9) + b"\x00" * 16, start=0x1000)
    address = 0x1010
    view.set_comment_at(address, "mine")
    recovery = recovery_of(view)
    assert len(recovery.files) == count and {f.found.address for f in recovery.files} == {address}
    gets: list = []
    sets: list = []
    real_get, real_set = view.get_comment_at, view.set_comment_at
    monkeypatch.setattr(view, "get_comment_at", lambda addr: gets.append(addr) or real_get(addr))
    monkeypatch.setattr(view, "set_comment_at",
                        lambda addr, text: sets.append((addr, len(text))) or real_set(addr, text))
    summary = adapter.apply_recovery(view, recovery)
    # one read and one write of about 32 lines, not count writes of up to count lines each
    assert gets == [address] and [a for a, _n in sets] == [address]
    assert sum(n for _a, n in sets) <= (adapter.MAX_COMMENT_LINES + 2) * 1100
    assert summary.comments == 1 and summary.errors == 0
    # one stream: one variable and one symbol, counted once (not 5000 blobs and 4999 "existing names kept")
    assert summary.blobs_typed == 1 and summary.symbols_named == 1 and summary.names_kept == 0
    text = real_get(address)
    lines = text.split("\n")
    assert lines[0] == "mine" and len(lines) == adapter.MAX_COMMENT_LINES + 2
    assert [line.split(" inside this", 1)[0] for line in lines[1:-1]] == [
        f"[proto-recover] protobuf descriptor of {item.name}" for item in recovery.files[:adapter.MAX_COMMENT_LINES]]
    assert lines[-1] == (f"[proto-recover] and {count - adapter.MAX_COMMENT_LINES} more descriptors or entries at "
                         "this address (see the report)")
    again = adapter.apply_recovery(view, recovery)
    assert again.comments == 0 and real_get(address) == text and len(sets) == 1  # a second run changes nothing
    monkeypatch.undo()
    assert adapter.remove_comments(view) == 1 and view.get_comment_at(address) == "mine"


def test_cancelling_while_default_instances_are_named_stops_the_loop(monkeypatch):
    count = 3000  # instances of one table: more than one poll of the labeling covers
    blob = file("t.proto", package="p", syntax="proto3", messages=[message(f"M{i}") for i in range(count)])
    view = view_from_image(cpp_table_image(blob, "t.proto", count))
    recovery = recovery_of(view)
    defined: list = []
    real = view.define_user_symbol
    monkeypatch.setattr(view, "define_user_symbol", lambda symbol: defined.append(symbol) or real(symbol))
    summary = adapter.apply_recovery(view, recovery, cancelled=lambda: len(defined) > 10)
    assert summary.cancelled and summary.reverted
    assert len(defined) <= adapter._FLUSH_POLL + 10  # the loop polled; it did not name all 3000 instances first
    assert not any(s.name.endswith("_default_instance_") for s in view.get_symbols())


def test_cancelling_while_comments_are_written_reverts_them(monkeypatch):
    count = 1500  # more addresses than one poll of the comment writing covers
    blob = file("t.proto", package="p", syntax="proto3", messages=[message(f"M{i}") for i in range(count)])
    view = view_from_image(cpp_table_image(blob, "t.proto", count))
    recovery = recovery_of(view)
    written: list = []
    real = view.set_comment_at
    monkeypatch.setattr(view, "set_comment_at", lambda addr, text: written.append(addr) or real(addr, text))
    summary = adapter.apply_recovery(view, recovery, cancelled=lambda: bool(written))
    assert summary.cancelled and summary.reverted
    assert len(written) == 1024  # labeling finished, then the poll after the first 1024 comments stopped it
    assert not any("[proto-recover]" in text for text in view.comments.values())
    assert view.get_symbol_at(recovery.files[0].found.address) is None
    with pytest.raises(KeyError):
        view.query_metadata(adapter.METADATA_KEY)
    done = adapter.apply_recovery(view, recovery)
    assert done.comments == count + 2 and done.instances == count  # the blob, the table and every instance


def test_comment_read_failures_are_reported_per_label(monkeypatch):
    view = view_from_fixture("cpp36", symbols=False)
    recovery = recovery_of(view)

    def fail(addr):
        raise RuntimeError("unreadable")

    monkeypatch.setattr(view, "get_comment_at", fail)
    summary = adapter.apply_recovery(view, recovery)
    assert summary.comments == 0 and summary.errors > 0 and not view.comments
    assert any("could not comment" in t and "unreadable" in t for _l, t, _g in bn.LOG)


def test_merge_and_remove_comments():
    assert adapter.merge_comment("user\n[proto-recover] old", "[proto-recover] new") == "user\n[proto-recover] new"
    assert adapter.merge_comment(None, "[proto-recover] x") == "[proto-recover] x"
    view = view_from_fixture("cpp36", symbols=False)
    adapter.apply_recovery(view, recovery_of(view))
    func = view.add_fake_function(view.start)
    func.set_comment_at(view.start, "keep\n[proto-recover] gone")
    view.set_comment_at(view.start + 1, "only mine")
    messages = []
    count = adapter.remove_comments(view, progress=messages.append)
    assert count > 9 and func.get_comment_at(view.start) == "keep" and view.get_comment_at(view.start + 1) == "only mine"
    assert all("[proto-recover]" not in text for text in view.comments.values())
    assert adapter.remove_comments(view) == 0
    many = bn.BinaryView(b"\x00" * 8)
    for address in range(2049):
        many.add_fake_function(address)
    adapter.remove_comments(many, progress=messages.append)
    assert any("Removing comments" in m for m in messages)
    with pytest.raises(AnalysisCancelled):
        adapter.remove_comments(many, cancelled=lambda: True)


def test_removing_many_address_comments_polls_and_reports_progress():
    # every comment the plugin writes is an address comment: that loop is most of the work
    view = bn.BinaryView(b"\x00" * 16)
    count = 3 * adapter._FLUSH_POLL + 7
    for address in range(count):
        view.set_comment_at(address, f"mine {address}\n[proto-recover] line {address}")
    before = dict(view.comments)
    asked: list = []
    with pytest.raises(AnalysisCancelled):
        adapter.remove_comments(view, cancelled=lambda: asked.append(1) or len(asked) > 2)
    assert len(asked) == 3 and view.comments == before and view.reverted == 1  # the run was undone
    with pytest.raises(AnalysisCancelled):  # asked before anything is listed or changed
        adapter.remove_comments(view, cancelled=lambda: True)
    assert view.comments == before
    messages: list = []
    assert adapter.remove_comments(view, progress=messages.append, cancelled=lambda: False) == count
    assert messages == [f"Removing comments ({index * adapter._FLUSH_POLL}/{count} addresses)" for index in (1, 2, 3)]
    assert view.comments == {address: f"mine {address}" for address in range(count)}


def test_view_notes_say_what_the_image_left_out(monkeypatch):
    view = view_from_fixture("cpp36")
    image, notes = adapter.image_and_notes_from_view(view)
    assert notes == [] and [r.start for r in image.regions] == [r.start for r in adapter.image_from_view(view).regions]
    capped, notes = adapter.image_and_notes_from_view(view, max_bytes=10)
    assert capped.regions == () and len(notes) == len(view.segments)
    assert all("is not searched" in note for note in notes)
    monkeypatch.setattr(binfmt, "MAX_FILL", 0x1000)
    monkeypatch.setattr(binfmt, "MAX_TOTAL_FILL", 0x2800)
    flags = bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentWritable
    big = bn.BinaryView(b"\x01" * 0x4000, start=0,
                        segments=[bn.Segment(index * 0x2000, 0x10000, flags, data_length=0x10) for index in range(2)])
    _image, notes = adapter.image_and_notes_from_view(big)
    dropped = 2 * (0x10000 - 0x10) - 0x2000
    assert notes == [f"at least {dropped} bytes of zero fill (.bss) not mapped: the fill is capped at 4096 bytes per "
                     "segment and 10240 per view"]
    assert any(note in t for _l, t, _g in bn.LOG for note in notes)


def test_symbols_are_listed_per_segment_window(monkeypatch):
    view = view_from_fixture("cpp36")
    calls = []
    real = view.get_symbols

    def ranged(start=None, length=None, namespace=None):
        calls.append((start, length))
        return real(start, length)

    monkeypatch.setattr(view, "get_symbols", ranged)
    monkeypatch.setattr(adapter, "SYMBOL_WINDOW", 0x100)
    symbols = adapter.symbol_hints(view)
    assert symbols and all(start is not None for start, _length in calls)  # never the whole list at once
    assert all(length <= 0x100 for _start, length in calls)
    assert sum(length for _start, length in calls) == sum(s.end - s.start for s in view.segments)
    windows = len(calls)
    polls = []
    adapter.symbol_hints(view, lambda: polls.append(1) or False)
    assert len(polls) >= windows  # once per window at least
    calls.clear()
    asked = []
    with pytest.raises(AnalysisCancelled):
        adapter.symbol_hints(view, lambda: asked.append(1) or len(asked) > 3)
    assert 0 < len(calls) < windows  # stopped between two windows, long before the last


def test_a_huge_segment_lists_symbols_at_once_instead_of_window_by_window():
    calls = []

    class Huge:
        segments = [bn.Segment(0x1000, 1 << 40)]  # 65536 windows of 16 MiB

        def get_symbols(self, start=None, length=None):
            calls.append(start)
            return [bn.CoreSymbol(bn.SymbolType.DataSymbol, 0x1000, "x.file_a_proto_rawDesc")]

    assert [s.name for s in adapter.symbol_hints(Huge())] == ["x.file_a_proto_rawDesc"]
    assert calls == [None]  # one unranged call, no window loop
    assert any(level == "warn" and "listing every symbol at once" in text for level, text, _g in bn.LOG)


def test_symbol_windows_are_counted_before_they_are_built():
    class Crafted:
        segments = [bn.Segment(0, 1 << 56)]  # 2^32 windows: never built

    assert adapter._symbol_windows(Crafted()) is None
    within = adapter.MAX_SYMBOL_WINDOWS * adapter.SYMBOL_WINDOW

    class Edge:
        segments = [bn.Segment(0, within)]

    assert len(adapter._symbol_windows(Edge())) == adapter.MAX_SYMBOL_WINDOWS


def test_symbols_seen_by_two_windows_are_given_once_and_old_apis_fall_back():
    class Overlapping:
        segments = [bn.Segment(0x1000, 0x100), bn.Segment(0x1080, 0x100)]

        def get_symbols(self, start=None, length=None):
            symbol = bn.CoreSymbol(bn.SymbolType.DataSymbol, 0x1090, "descriptor_table_protodef_a_2eproto")
            return [symbol] if start is None or start <= 0x1090 < start + length else []

    assert [s.address for s in adapter.symbol_hints(Overlapping())] == [0x1090]

    class Unranged:
        segments = [bn.Segment(0x1000, 0x100)]

        def get_symbols(self):
            return [bn.CoreSymbol(bn.SymbolType.DataSymbol, 0x1000, "x.file_a_proto_rawDesc")]

    assert [s.name for s in adapter.symbol_hints(Unranged())] == ["x.file_a_proto_rawDesc"]

    class BrokenLater:
        segments = [bn.Segment(0x1000, 0x100), bn.Segment(0x2000, 0x100)]

        def get_symbols(self, start=None, length=None):
            if start == 0x2000:
                raise TypeError("bad symbol")
            return [bn.CoreSymbol(bn.SymbolType.DataSymbol, 0x1000, "x.file_a_proto_rawDesc")]

    assert adapter.symbol_hints(BrokenLater()) == []  # a failure after the windows worked is logged, not retried
