from __future__ import annotations

import binaryninja as bn
import pytest

from proto_recover import bn_adapter as adapter
from proto_recover.core.errors import AnalysisCancelled
from proto_recover.core.recover import RecoverOptions, analyze_image

from bnviews import view_from_fixture
from protofixtures import expected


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
    stored = view.query_metadata(adapter.METADATA_KEY)
    assert stored["files"] == len(recovery.files) and stored["cpp_tables"] == len(recovery.files)
    rows = dict(summary.rows())
    assert rows["Descriptor blobs typed"] == str(len(recovery.files)) and "C++ vtables named" in rows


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
