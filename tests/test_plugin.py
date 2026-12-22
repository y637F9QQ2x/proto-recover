from __future__ import annotations

import dataclasses
import functools
import json
import zlib

import binaryninja as bn
import pytest

from proto_recover import plugin
from proto_recover.core import errors, golang
from proto_recover.core.descriptor import parse_descriptor_set
from proto_recover.core.image import MemoryImage, Region

from bnviews import view_from_fixture, view_from_image
from protofixtures import GO_TRAP_BLOB, blob_bytes, expected, file, go_types_trap, golden


@pytest.fixture(autouse=True)
def _settings():
    plugin._register_settings()
    plugin._RUNNING.clear()
    yield
    plugin._RUNNING.clear()


def set_bool(name, value):
    bn.Settings().set_bool(plugin._key(name), value)


def test_options_from_settings(monkeypatch):
    options = plugin.Options.from_settings()
    assert options == plugin.Options()
    set_bool("scanCompressed", False)
    set_bool("shortTypeNames", False)
    options = plugin.Options.from_settings()
    assert not options.scan_compressed and not options.short_type_names
    recover = options.recover_options()
    assert not recover.compressed and recover.filenames and recover.tables
    bn.Settings.reset()
    assert plugin.Options.from_settings() == plugin.Options()
    plugin._register_settings()
    monkeypatch.setattr(bn.Settings, "get_bool", lambda self, key, resource=None: 1 / 0)
    assert plugin.Options.from_settings() == plugin.Options()


def test_settings_registration_failure_is_logged(monkeypatch):
    bn.Settings.reset()
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    plugin._register_settings()
    assert sum("could not be registered" in t for _l, t, _g in bn.LOG) == len(plugin.SETTINGS)


def test_recover_files_writes_protos_descriptor_set_and_json(tmp_path):
    view = view_from_fixture("cpp36", symbols=False)
    bn.queue_response("get_directory_name_input", str(tmp_path))
    task = plugin.recover_files(view)
    assert task.completed and task.summary.errors == 0
    names = set(expected("cpp36")["files"])
    assert set(task.written) == names | {plugin.DESCRIPTOR_SET_NAME, plugin.JSON_NAME}
    p3 = (tmp_path / "fixtures" / "p3.proto").read_text(encoding="utf-8")
    assert p3.startswith("// Recovered by proto-recover") and p3.split("\n\n", 1)[1] == golden("fixtures/p3.proto")
    descriptors = parse_descriptor_set((tmp_path / plugin.DESCRIPTOR_SET_NAME).read_bytes())
    assert {b.name for b in descriptors} == names
    data = json.loads((tmp_path / plugin.JSON_NAME).read_text(encoding="utf-8"))
    assert len(data["files"]) == len(names)
    _view, title, markdown, plaintext = bn.REPORTS[-1]
    assert title == "Protobuf Descriptor Recovery: cpp36" and "## Written files" in markdown
    assert "## Changes to the view" in markdown and "Written files:" in plaintext
    assert view.get_symbol_at(task.recovery.files[0].found.address) is not None


def test_recover_files_without_extras_and_with_well_known(tmp_path):
    view = view_from_fixture("go", symbols=False)
    set_bool("writeExtras", False)
    set_bool("exportWellKnown", True)
    set_bool("showReport", False)
    bn.queue_response("get_directory_name_input", str(tmp_path))
    task = plugin.recover_files(view)
    assert "message Empty {" in (tmp_path / "google" / "protobuf" / "empty.proto").read_text(encoding="utf-8")
    assert "google/protobuf/empty.proto" in task.written
    assert plugin.DESCRIPTOR_SET_NAME not in task.written and not bn.REPORTS
    assert any(f"files written to {tmp_path}" in t for level, t, _g in bn.LOG if level == "info")


def test_written_paths_are_distinct_and_leave_the_extras_alone(tmp_path, monkeypatch):
    copies = [file("a.proto", package=f"p{index}", syntax="proto3") for index in range(3)]
    stream = zlib.compress(b"\x00".join(copies) + b"\x00", 9)
    named = file(plugin.JSON_NAME, package="x", syntax="proto3")  # a section blob needs no .proto name
    view = bn.BinaryView(b"\x00" * 16 + named + b"\x00" * 16 + stream + b"\x00" * 16, start=0x1000,
                         sections=[bn.Section("protodesc_cold", 0x1010, len(named))])
    paths = []
    real = plugin.write_files

    def write_files(directory, outputs):
        paths.extend(path for path, _data in outputs)
        return real(directory, outputs)

    monkeypatch.setattr(plugin, "write_files", write_files)
    bn.queue_response("get_directory_name_input", str(tmp_path))
    task = plugin.recover_files(view)
    assert task.completed and len(paths) == len({p.lower() for p in paths}) == 6
    assert json.loads((tmp_path / plugin.JSON_NAME).read_text(encoding="utf-8"))["tool"] == "proto-recover"
    assert parse_descriptor_set((tmp_path / plugin.DESCRIPTOR_SET_NAME).read_bytes())


def test_cancelling_while_writing_writes_nothing(tmp_path, monkeypatch):
    view = view_from_fixture("cpp36", symbols=False)
    writing = []
    real = plugin.export_plan

    def export_plan(*args, **kwargs):
        writing.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(plugin, "export_plan", export_plan)
    monkeypatch.setattr(plugin.RecoverTask, "_cancelled", lambda self: bool(writing))
    bn.queue_response("get_directory_name_input", str(tmp_path))
    task = plugin.recover_files(view)
    assert writing and not task.completed and task.written == []
    assert not any(tmp_path.iterdir()) and not bn.REPORTS


def test_recover_files_cancelled_at_the_prompt():
    view = view_from_fixture("cpp36")
    bn.queue_response("get_directory_name_input", None)
    assert plugin.recover_files(view) is None and not bn.REPORTS


def test_label_and_report_commands():
    view = view_from_fixture("cpp36", symbols=False)
    task = plugin.show_report_command(view)
    assert task.completed and task.summary is None and view.get_symbol_at(task.recovery.files[0].found.address) is None
    assert "9 protobuf descriptors found in cpp36" in bn.REPORTS[-1][2]
    set_bool("showReport", False)
    plugin.show_report_command(view)
    assert len(bn.REPORTS) == 2  # the report command always reports
    task = plugin.label_descriptors(view)
    assert task.completed and task.summary.blobs_typed == 9 and len(bn.REPORTS) == 2


def test_analysis_is_cached_until_the_view_or_settings_change():
    view = view_from_fixture("cpp36")
    first = plugin.label_descriptors(view).recovery
    assert plugin.label_descriptors(view).recovery is first
    set_bool("labelTables", False)
    second = plugin.label_descriptors(view).recovery
    assert second is not first and all(not f.cpp_tables for f in second.files)
    view._segments.append(bn.Segment(view.end, 0))
    assert plugin.label_descriptors(view).recovery is not second


def test_session_store_problems_are_tolerated(monkeypatch):
    view = view_from_fixture("pyc")

    class Locked(dict):
        def __setitem__(self, key, value):
            raise RuntimeError("read only")

    monkeypatch.setattr(type(view), "session_data", property(lambda self: Locked()))
    task = plugin.label_descriptors(view)
    assert task.completed and any("could not cache" in t for _l, t, _g in bn.LOG)
    monkeypatch.setattr(type(view), "session_data", property(lambda self: None))
    assert plugin.label_descriptors(view).completed


def test_nothing_found_is_reported_clearly():
    view = bn.BinaryView(b"\x00" * 32 + b"google/protobuf/message_lite.cc\x00wire_format_lite\x00", start=0x1000,
                         filename="/x/lite.bin")
    bn.STATE["ui"] = True
    task = plugin.label_descriptors(view)
    assert task.completed and task.summary is None
    title, text = bn.MESSAGES[-1][:2]
    assert "No embedded protobuf descriptors were found in lite.bin" in text and "protobuf-lite" in text
    assert "## Protobuf runtimes without descriptors" in bn.REPORTS[-1][2]
    bn.MESSAGES.clear()
    plain = bn.BinaryView(b"\x00" * 64, filename="C:\\samples\\empty.exe")
    plugin.label_descriptors(plain)
    assert "were found in empty.exe; nothing was changed." in bn.MESSAGES[-1][1]


def test_export_descriptor_set_and_json(tmp_path):
    view = view_from_fixture("cpp36")
    target = tmp_path / "out.binpb"
    bn.queue_response("get_save_filename_input", str(target))
    task = plugin.export_descriptor_set(view)
    assert task.completed and len(parse_descriptor_set(target.read_bytes())) == 9
    target = tmp_path / "out.json"
    bn.queue_response("get_save_filename_input", str(target))
    plugin.export_descriptor_set(view)
    assert json.loads(target.read_text(encoding="utf-8"))["tool"] == "proto-recover"
    bn.queue_response("get_save_filename_input", None)
    assert plugin.export_descriptor_set(view) is None
    bn.queue_response("get_save_filename_input", str(tmp_path / "missing" / "x.binpb"))
    assert not plugin.export_descriptor_set(view).completed
    assert any("Could not write" in t for level, t, _g in bn.LOG if level == "error")
    empty = bn.BinaryView(b"\x00" * 64)
    bn.queue_response("get_save_filename_input", str(tmp_path / "none.binpb"))
    assert not plugin.export_descriptor_set(empty).completed and not (tmp_path / "none.binpb").exists()


def test_decode_here():
    view = view_from_fixture("cpp36", symbols=False)
    address = expected("cpp36")["files"]["fixtures/p3.proto"]["address"]
    task = plugin.decode_here(view, address)
    assert task.completed and task.text.split("\n\n", 1)[1].startswith('syntax = "proto3";')
    _view, title, markdown, plaintext = bn.REPORTS[-1]
    assert title.startswith("Protobuf Descriptor Recovery: fixtures/p3.proto at")
    assert "```proto\n// Recovered" in markdown and 'syntax = "proto3";' in plaintext
    assert view.get_symbol_at(address).name == "descriptor_table_protodef_fixtures_2fp3_2eproto"
    plugin.label_descriptors(view)
    assert plugin.decode_here(view, expected("cpp36")["files"]["fixtures/p2.proto"]["address"]).completed
    failed = plugin.decode_here(view, address + 1)
    assert not failed.completed and any("No serialized FileDescriptorProto starts at" in t for _l, t, _g in bn.LOG)
    with pytest.raises(ValueError):
        plugin.decode_here(None, 0)


def test_decode_here_keeps_the_stored_summary():
    view = view_from_fixture("cpp36", symbols=False)
    plugin.label_descriptors(view)
    stored = view.query_metadata("proto_recover.state")
    plugin.decode_here(view, expected("cpp36")["files"]["ten1.proto"]["address"])
    assert view.query_metadata("proto_recover.state") == stored and stored["files"] == 9


def test_decode_here_cancelled_while_labeling_shows_nothing(monkeypatch):
    view = view_from_fixture("cpp36", symbols=False)
    monkeypatch.setattr(plugin.DecodeTask, "_cancelled", lambda self: True)
    task = plugin.decode_here(view, expected("cpp36")["files"]["fixtures/p3.proto"]["address"])
    assert not task.completed and task.text == "" and not bn.REPORTS


def test_decode_here_can_be_cancelled_during_the_go_types_search(monkeypatch):
    view = view_from_image(go_types_trap(3000, 3000))
    monkeypatch.setattr(golang, "cancel_poll", functools.partial(errors.cancel_poll, interval=0))
    checked = []
    real = golang._check
    monkeypatch.setattr(golang, "_check", lambda *args: checked.append(args[1]) or real(*args))
    monkeypatch.setattr(plugin.DecodeTask, "_cancelled", lambda self: bool(checked))
    labeled = []
    monkeypatch.setattr(plugin.adapter, "apply_recovery", lambda *args, **kwargs: labeled.append(args))
    task = plugin.decode_here(view, GO_TRAP_BLOB)
    assert not task.completed and not labeled and not bn.REPORTS
    assert len(checked) == 1  # the search stopped at the next candidate, not after 3000 arrays
    assert any(t == "cancelled" for _l, t, _g in bn.LOG)


def test_a_nanopb_build_is_named_when_nothing_is_found():
    strings = b"\x00".join([b"parent stream too short", b"invalid wire_type", b"end-of-stream", b"array overflow"])
    view = bn.BinaryView(b"\x00" * 16 + strings + b"\x00", start=0x8000, filename="/fw/sensor.elf")
    task = plugin.label_descriptors(view)
    assert task.completed and task.recovery.empty
    assert any("nanopb" in t and "were found in sensor.elf" in t for level, t, _g in bn.LOG if level == "warn")
    assert "**nanopb**" in bn.REPORTS[-1][2]


def test_decode_here_uses_a_longer_fence_when_needed():
    raw = blob_bytes("ten1.proto")
    view = bn.BinaryView(raw, start=0x1000)
    task = plugin.decode_here(view, 0x1000)
    assert "```proto" in bn.REPORTS[-1][2]
    assert plugin._longest_backticks("a ```` b `` c") == 4 and task.completed


def test_remove_comments_command():
    view = view_from_fixture("cpp36", symbols=False)
    plugin.label_descriptors(view)
    bn.STATE["ui"] = True
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.NoButton)
    assert plugin.remove_comments_command(view) is None
    task = plugin.remove_comments_command(view)
    assert task.count > 0 and "Removed the [proto-recover] lines" in bn.MESSAGES[-1][1]
    assert plugin.remove_comments_command(view).count == 0
    assert "No [proto-recover] comment lines" in bn.MESSAGES[-1][1]


def test_only_one_task_per_view():
    view = view_from_fixture("pyc")
    plugin._RUNNING.add(plugin._view_key(view))
    assert plugin.label_descriptors(view) is None
    assert any("already running" in t for _l, t, _g in bn.LOG)
    plugin._RUNNING.clear()
    assert plugin.label_descriptors(view).completed and not plugin._RUNNING


def test_task_failures_are_logged(monkeypatch):
    view = view_from_fixture("pyc")
    bn.STATE["ui"] = True
    monkeypatch.setattr(plugin, "analyze_image", lambda *a, **k: 1 / 0)
    task = plugin.label_descriptors(view)
    assert not task.completed and not plugin._RUNNING
    assert any("RecoverTask failed" in t for level, t, _g in bn.LOG if level == "error")
    assert "The command failed" in bn.MESSAGES[-1][1]


def test_cancelled_tasks(monkeypatch):
    view = view_from_fixture("cpp36", symbols=False)
    task = plugin.RecoverTask(view, label=True)
    task.cancel()
    plugin._launch(view, task)
    assert not task.completed and any(t == "cancelled" for _l, t, _g in bn.LOG)
    plugin.RecoverTask(view, label=False).start()  # fills the cache
    labeled = plugin.RecoverTask(view, label=True)
    monkeypatch.setattr(plugin.RecoverTask, "_cancelled", lambda self: self.progress.endswith("descriptors (0/9)"))
    labeled.start()
    assert labeled.summary is not None and labeled.summary.cancelled and not labeled.completed


def test_launch_failure_releases_the_guard(monkeypatch):
    view = view_from_fixture("pyc")
    task = plugin.RecoverTask(view, label=False)
    monkeypatch.setattr(task, "start", lambda: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        plugin._launch(view, task)
    assert not plugin._RUNNING


def test_write_files_refuses_paths_outside_the_directory(tmp_path):
    written = plugin.write_files(tmp_path, [("ok/a.proto", b"x"), ("../escape.proto", b"y"), ("ok", b"z")])
    assert written == ["ok/a.proto"] and (tmp_path / "ok" / "a.proto").read_bytes() == b"x"
    assert not (tmp_path.parent / "escape.proto").exists()
    errors = [t for level, t, _g in bn.LOG if level == "error"]
    assert any("refusing to write" in t for t in errors) and any("could not write" in t for t in errors)


def test_write_files_survives_paths_that_cannot_be_resolved(tmp_path, monkeypatch):
    original = type(tmp_path).resolve

    def resolve(self, *args, **kwargs):
        if self.name == "bad.proto":
            raise OSError("cannot resolve")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(type(tmp_path), "resolve", resolve)
    assert plugin.write_files(tmp_path, [("bad.proto", b"x"), ("good.proto", b"y")]) == ["good.proto"]
    assert plugin.write_files(tmp_path / "bad.proto", [("good.proto", b"y")]) == []
    errors = [t for level, t, _g in bn.LOG if level == "error"]
    assert any("could not write 'bad.proto'" in t for t in errors)
    assert any("could not use the directory" in t for t in errors)


def test_commands_are_registered_even_when_the_settings_fail(monkeypatch):
    monkeypatch.setattr(bn.Settings, "register_group", lambda self, group, title: 1 / 0)
    plugin._REGISTERED = False
    try:
        plugin.register()
        assert len(bn.PluginCommand.registered) == len(plugin.COMMANDS)
        assert any("settings could not be registered" in t for level, t, _g in bn.LOG if level == "warn")
    finally:
        plugin._REGISTERED = False


def test_wrappers_contain_failures():
    bn.STATE["ui"] = True

    def broken(bv):
        raise RuntimeError("bad")

    assert plugin._safe(broken)(None) is None and bn.MESSAGES[-1][1] == "bad"
    assert plugin._safe_check(lambda bv: 1 / 0)(None) is False
    assert plugin._safe_check(lambda bv: 1)(None) is True


def test_file_names_and_titles():
    assert plugin._file_name(bn.BinaryView(b"", filename="C:\\a\\b.exe")) == "b.exe"
    assert plugin._file_name(bn.BinaryView(b"", filename="/x/y.so")) == "y.so"
    assert plugin._file_name(bn.BinaryView(b"", filename="")) == "view"
    assert plugin._title(bn.BinaryView(b"", filename="/x/y.so")) == "Protobuf Descriptor Recovery: y.so"

    class NoFile:
        pass

    assert plugin._file_name(NoFile()) == "view" and plugin._view_key(NoFile())[0] == "object"


def test_names_come_from_the_display_name(tmp_path, monkeypatch):
    # a library opened from inside an archive: filename is the archive, display_name the library
    view = view_from_fixture("pyc", filename="/x/app.apk")
    view.file.display_name = "libfoo.so"
    assert plugin._file_name(view) == "libfoo.so" and plugin._title(view) == f"{plugin.MENU}: libfoo.so"
    bn.queue_response("get_directory_name_input", str(tmp_path))
    task = plugin.recover_files(view)
    assert bn.PROMPTS[-1] == ("get_directory_name_input", ("Write the recovered .proto files to", "libfoo.so.protos"))
    assert task.completed and bn.REPORTS[-1][1] == f"{plugin.MENU}: libfoo.so"
    written = (tmp_path / "fixtures" / "p3.proto").read_text(encoding="utf-8")
    assert " in libfoo.so at 0x" in written.splitlines()[0] and "app.apk" not in written
    monkeypatch.setattr(type(view.file), "display_name", property(lambda self: 1 / 0))
    assert plugin._file_name(view) == "app.apk"  # a failing core call falls back to the file's own name


def test_writing_polls_cancellation_between_batches_and_reports_each_step(tmp_path, monkeypatch):
    count = 2 * plugin.WRITE_BATCH + 22
    blobs = b"".join(file(f"f{index}.proto", package="p", syntax="proto3") + b"\x00" for index in range(count))
    view = bn.BinaryView(b"\x00" * 16 + zlib.compress(blobs, 9) + b"\x00" * 16, start=0x1000)
    batches: list = []
    real = plugin.write_files
    monkeypatch.setattr(plugin, "write_files",
                        lambda directory, outputs: batches.append(len(outputs)) or real(directory, outputs))
    monkeypatch.setattr(plugin.RecoverTask, "_cancelled", lambda self: bool(batches))
    bn.queue_response("get_directory_name_input", str(tmp_path))
    task = plugin.recover_files(view)
    assert not task.completed and batches == [plugin.WRITE_BATCH]  # the next batch's poll stopped it
    assert len(list(tmp_path.glob("*.proto"))) == plugin.WRITE_BATCH and not (tmp_path / plugin.JSON_NAME).exists()
    assert any(t == "cancelled" for _l, t, _g in bn.LOG)
    steps = [text.split(": ", 1)[1] for text in task.progress_history if text.startswith(plugin.MENU + ": ")]
    total = count + 2  # the .proto files, the descriptor set and the JSON export
    for step in ("Rendering .proto files", "Writing the descriptor set", "Writing the JSON export",
                 f"Writing files (0/{total})"):
        assert step in steps, step
    assert f"Writing files ({plugin.WRITE_BATCH}/{total})" not in steps
    batches.clear()
    monkeypatch.setattr(plugin.RecoverTask, "_cancelled", lambda self: False)
    bn.queue_response("get_directory_name_input", str(tmp_path / "all"))
    task = plugin.recover_files(view)
    assert task.completed and len(task.written) == total and batches == [64, 64, total - 128]
    steps = [text.split(": ", 1)[1] for text in task.progress_history if text.startswith(plugin.MENU + ": ")]
    assert [s for s in steps if s.startswith("Writing files")] == [f"Writing files ({n}/{total})" for n in (0, 64, 128)]


def test_an_unusable_directory_is_reported_once(tmp_path, monkeypatch):
    blobs = b"".join(file(f"f{index}.proto", package="p", syntax="proto3") + b"\x00" for index in range(150))
    view = bn.BinaryView(b"\x00" * 16 + zlib.compress(blobs, 9) + b"\x00" * 16, start=0x1000)
    original = type(tmp_path).resolve

    def resolve(self, *args, **kwargs):
        if self.name == "bad":
            raise OSError("bad name")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(type(tmp_path), "resolve", resolve)
    bn.queue_response("get_directory_name_input", str(tmp_path / "bad"))
    task = plugin.recover_files(view)
    assert task.completed and task.written == []  # three batches of files, one error line
    assert sum("could not use the directory" in t for level, t, _g in bn.LOG if level == "error") == 1


def test_export_reports_its_step_and_polls_cancellation(tmp_path, monkeypatch):
    view = view_from_fixture("cpp36")
    plugin.label_descriptors(view)  # the analysis is cached: the export starts at the writing
    target = tmp_path / "out.binpb"
    task = plugin.ExportTask(view, str(target))
    plugin._launch(view, task)
    assert task.completed and f"{plugin.MENU}: Writing the descriptor set" in task.progress_history
    json_task = plugin.ExportTask(view, str(tmp_path / "out.json"))
    plugin._launch(view, json_task)
    assert json_task.completed and f"{plugin.MENU}: Writing the JSON export" in json_task.progress_history
    late = tmp_path / "late.binpb"
    monkeypatch.setattr(plugin.ExportTask, "_cancelled", lambda self: True)
    cancelled = plugin.ExportTask(view, str(late))
    plugin._launch(view, cancelled)
    assert not cancelled.completed and not late.exists() and any(t == "cancelled" for _l, t, _g in bn.LOG)
    asked: list = []
    monkeypatch.setattr(plugin.ExportTask, "_cancelled", lambda self: asked.append(1) or len(asked) > 1)
    second = plugin.ExportTask(view, str(late))
    plugin._launch(view, second)
    assert not second.completed and not late.exists() and len(asked) == 2  # asked again before writing


def test_register_is_idempotent():
    plugin._REGISTERED = False
    try:
        plugin.register()
        count = len(bn.PluginCommand.registered)
        plugin.register()
        assert len(bn.PluginCommand.registered) == count == len(plugin.COMMANDS)
    finally:
        plugin._REGISTERED = False
    kinds = {c["name"]: c["kind"] for c in bn.PluginCommand.registered}
    assert kinds["Protobuf Descriptor Recovery\\Decode Descriptor Here"] == "address"
    check = bn.PluginCommand.find("Protobuf Descriptor Recovery\\Decode Descriptor Here")["is_valid"]
    assert check(object(), 5) is True and check(None, 5) is False and check(object(), None) is False


def test_write_errors_do_not_stop_the_command(tmp_path, monkeypatch):
    view = view_from_fixture("pyc")
    blocker = tmp_path / "fixtures"
    blocker.write_text("not a directory", encoding="utf-8")
    bn.queue_response("get_directory_name_input", str(tmp_path))
    task = plugin.recover_files(view)
    assert task.completed and "fixtures/p3.proto" not in task.written
    assert any("could not write" in t for level, t, _g in bn.LOG if level == "error")


def duplicate_name_view():
    blobs = [file("x.proto", package=f"p{index}", syntax="proto3") for index in range(2)]
    return view_from_image(MemoryImage([Region(0x1000, b"\x00" + b"\x00".join(blobs) + b"\x00")]))


DUPLICATE_WARNING = "descriptor set: 1 files with a duplicate name were not included (protoc rejects duplicate names)"


def test_files_left_out_of_the_written_descriptor_set_are_logged_and_reported(tmp_path):
    view = duplicate_name_view()
    bn.queue_response("get_directory_name_input", str(tmp_path))
    task = plugin.recover_files(view)
    assert task.completed and plugin.DESCRIPTOR_SET_NAME in task.written
    assert len(parse_descriptor_set((tmp_path / plugin.DESCRIPTOR_SET_NAME).read_bytes())) == 1
    assert any(level == "warn" and DUPLICATE_WARNING in t for level, t, _g in bn.LOG)
    assert task.set_warning.startswith(DUPLICATE_WARNING)
    report = bn.REPORTS[-1]
    assert f"{plugin.DESCRIPTOR_SET_NAME} ({DUPLICATE_WARNING}" in report[3]
    clean = view_from_image(MemoryImage([Region(0x1000, b"\x00" + file("y.proto", package="y") + b"\x00")]))
    bn.LOG.clear()
    bn.queue_response("get_directory_name_input", str(tmp_path / "clean"))
    clean_task = plugin.recover_files(clean)
    assert clean_task.completed and clean_task.set_warning == ""
    assert not any("duplicate name" in t for _l, t, _g in bn.LOG)


def test_exporting_a_descriptor_set_that_leaves_files_out_says_so(tmp_path):
    view = duplicate_name_view()
    target = tmp_path / "out.binpb"
    bn.queue_response("get_save_filename_input", str(target))
    task = plugin.export_descriptor_set(view)
    assert task.completed and len(parse_descriptor_set(target.read_bytes())) == 1
    assert any(level == "warn" and DUPLICATE_WARNING in t for level, t, _g in bn.LOG)
    assert any("Exported 1 descriptors of" in t and DUPLICATE_WARNING in t for _l, t, _g in bn.LOG)
    json_target = tmp_path / "out.json"
    bn.LOG.clear()
    bn.queue_response("get_save_filename_input", str(json_target))
    assert plugin.export_descriptor_set(view).completed
    assert len(json.loads(json_target.read_text(encoding="utf-8"))["files"]) == 2
    assert not any("duplicate name" in t for _l, t, _g in bn.LOG)


def test_the_summary_line_of_a_truncated_search_reads_at_least(monkeypatch):
    view = duplicate_name_view()
    real = plugin.Options.recover_options
    monkeypatch.setattr(plugin.Options, "recover_options",
                        lambda self: dataclasses.replace(real(self), max_blobs=1))
    plugin.label_descriptors(view)
    assert any(t.endswith(": at least 1 protobuf descriptors") for level, t, _g in bn.LOG if level == "info")


def test_what_the_view_left_out_leads_the_warnings(monkeypatch):
    from proto_recover.core import binfmt

    monkeypatch.setattr(binfmt, "MAX_FILL", 0x100)
    blob = file("a.proto", package="p", syntax="proto3")
    flags = bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentWritable
    data = bytes(16) + blob + bytes(16)
    view = bn.BinaryView(data, start=0x1000, segments=[bn.Segment(0x1000, 0x10000, flags, data_length=len(data))],
                         filename="/x/bss.bin")
    task = plugin.show_report_command(view)
    assert task.completed and len(task.recovery.files) == 1
    assert task.recovery.warnings[0].startswith("at least ") and "zero fill (.bss) not mapped" in \
        task.recovery.warnings[0]
    assert "zero fill (.bss) not mapped" in bn.REPORTS[-1][2]
