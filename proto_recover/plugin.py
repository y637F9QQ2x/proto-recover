"""Plugin registration (commands, settings) and the command implementations.

Every command that searches the view runs as a cancellable background task.
The analysis of a view is kept for the session (``bv.session_data``), so a
second command does not search again; it is dropped when the view's
segments change or a setting that affects the search changes.  Only one task
runs per view at a time.
"""

from __future__ import annotations

import dataclasses
import functools
import json
import threading
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple

import binaryninja as bn

from . import bn_adapter as adapter
from .core.errors import AnalysisCancelled, ParseError
from .core.locate import decode_at
from .core.recover import RecoverOptions, Recovery, analyze_image, descriptor_set, descriptor_set_left_out, \
    descriptor_set_warning, export_plan, recover_one
from .core.report import export_json, markdown_report, md_escape, plaintext_report

__all__ = ["MENU", "SETTINGS_GROUP", "DecodeTask", "ExportTask", "Options", "RecoverTask", "RemoveCommentsTask",
           "register"]

MENU = "Protobuf Descriptor Recovery"
SETTINGS_GROUP = "proto_recover"
CACHE_KEY = "proto_recover.analysis"
DESCRIPTOR_SET_NAME = "descriptor_set.binpb"
JSON_NAME = "proto-recover.json"
#: Files written between two cancellation polls (and progress updates) of Recover .proto Files.
WRITE_BATCH = 64

_REGISTERED = False
_RUNNING: Set[object] = set()
_RUNNING_LOCK = threading.Lock()

SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("scanCompressed", {
        "title": "Search compressed streams",
        "type": "boolean",
        "default": True,
        "description": ("Also look inside gzip and zlib streams: golang/protobuf v1 binaries keep gzipped "
                        "descriptors and PyInstaller bundles keep compressed *_pb2 modules."),
    }),
    ("scanNames", {
        "title": "Search .proto file names",
        "type": "boolean",
        "default": True,
        "description": ("Find descriptors outside a protodesc_cold section by backing up from every '.proto' "
                        "file name string (Mach-O and Windows builds, Go and Python programs)."),
    }),
    ("labelTables", {
        "title": "Label generated tables",
        "type": "boolean",
        "default": True,
        "description": ("Find and label the C++ DescriptorTable, default instances and vtables, and the Go goTypes "
                        "table of each descriptor."),
    }),
    ("shortTypeNames", {
        "title": "Short type names",
        "type": "boolean",
        "default": True,
        "description": ("Write type names in .proto files as short as protoc's scoping allows; off writes every "
                        "type fully qualified (.package.Type)."),
    }),
    ("exportWellKnown", {
        "title": "Write google/protobuf files",
        "type": "boolean",
        "default": False,
        "description": ("Also write recovered google/protobuf/*.proto files (protoc ships them, so imports of them "
                        "resolve without the copies)."),
    }),
    ("writeExtras", {
        "title": "Write descriptor set and JSON",
        "type": "boolean",
        "default": True,
        "description": (f"Write {DESCRIPTOR_SET_NAME} (for protoc --descriptor_set_in / --decode) and {JSON_NAME} "
                        "next to the recovered .proto files."),
    }),
    ("showReport", {
        "title": "Show report",
        "type": "boolean",
        "default": True,
        "description": "Show a Markdown report after a command.",
        "ignore": ["SettingsProjectScope", "SettingsResourceScope"],
    }),
)
_DEFAULTS = {name: props["default"] for name, props in SETTINGS}


def _key(name: str) -> str:
    return f"{SETTINGS_GROUP}.{name}"


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, MENU)
    for name, props in SETTINGS:
        if settings.register_setting(_key(name), json.dumps(props)) is False and not settings.contains(_key(name)):
            adapter.log("warn", f"setting {_key(name)} could not be registered; its default is used")


@dataclass(frozen=True)
class Options:
    scan_compressed: bool = True
    scan_names: bool = True
    label_tables: bool = True
    short_type_names: bool = True
    export_well_known: bool = False
    write_extras: bool = True
    show_report: bool = True

    @classmethod
    def from_settings(cls, bv=None) -> "Options":
        settings = bn.Settings()

        def read(name: str) -> bool:
            try:
                if not settings.contains(_key(name)):
                    return bool(_DEFAULTS[name])
                return bool(settings.get_bool(_key(name), bv))
            except Exception:  # API differences: fall back to the default
                return bool(_DEFAULTS[name])

        return cls(scan_compressed=read("scanCompressed"), scan_names=read("scanNames"),
                   label_tables=read("labelTables"), short_type_names=read("shortTypeNames"),
                   export_well_known=read("exportWellKnown"), write_extras=read("writeExtras"),
                   show_report=read("showReport"))

    def recover_options(self) -> RecoverOptions:
        return RecoverOptions(filenames=self.scan_names, compressed=self.scan_compressed, tables=self.label_tables)


def _leaf(raw: object) -> str:
    return str(raw or "").replace("\\", "/").rsplit("/", 1)[-1]


def _file_name(bv) -> str:
    """The name the view is shown under (``FileMetadata.display_name``), else the leaf of its file's path.

    ``filename`` is the physical path: for a library opened from inside an
    archive it names the archive, and for a project file the staged copy.
    """
    metadata = getattr(bv, "file", None)
    try:
        shown = _leaf(getattr(metadata, "display_name", ""))  # a core call: it may fail
    except Exception:
        shown = ""
    return shown or _leaf(getattr(metadata, "filename", "")) or "view"


def _title(bv) -> str:
    return f"{MENU}: {_file_name(bv)}"


def _notify(text: str, *, level: str = "info") -> None:
    adapter.log(level, text)
    if adapter.ui_enabled():
        adapter.show_message(MENU, text, error=level == "error", warning=level == "warn")


# --------------------------------------------------------------------------- per-view state


def _view_key(bv) -> object:
    session = getattr(getattr(bv, "file", None), "session_id", None)
    return ("session", session) if isinstance(session, int) else ("object", id(bv))


def _layout_key(bv, options: Options) -> Tuple:
    segments = tuple((s.start, s.end) for s in (getattr(bv, "segments", None) or []))
    return (getattr(bv, "start", 0), getattr(bv, "end", 0), segments, options.recover_options())


def _session(bv) -> Optional[Dict]:
    data = getattr(bv, "session_data", None)
    return data if isinstance(data, dict) else None


def cached_recovery(bv, options: Options) -> Optional[Recovery]:
    """The analysis of ``bv`` from an earlier command of this session (``None`` if absent or stale)."""
    data = _session(bv)
    entry = data.get(CACHE_KEY) if data is not None else None
    if not entry or entry[0] != _layout_key(bv, options):
        return None
    return entry[1]


def _cache(bv, options: Options, recovery: Recovery) -> None:
    data = _session(bv)
    if data is not None:
        try:
            data[CACHE_KEY] = (_layout_key(bv, options), recovery)
        except Exception as exc:  # the session store is an optimization only
            adapter.log("debug", f"could not cache the analysis: {exc}")


def _launch(bv, task: "_Task") -> Optional["_Task"]:
    """Start ``task`` unless another task of this plugin is running on ``bv``."""
    key = _view_key(bv)
    with _RUNNING_LOCK:
        busy = key in _RUNNING
        if not busy:
            _RUNNING.add(key)
    if busy:
        _notify(f"{MENU} is already running on {_file_name(bv)}. Wait for it to finish (or cancel it in the status "
                "bar) and try again.", level="warn")
        return None
    task.guard = key
    try:
        task.start()
    except Exception:
        with _RUNNING_LOCK:
            _RUNNING.discard(key)
        raise
    return task


class _Task(bn.BackgroundTaskThread):
    """A cancellable background task that reports failures and releases the per-view guard."""

    def __init__(self, bv, label: str, options: Optional[Options] = None) -> None:
        super().__init__(f"{MENU}: {label}", True)
        self.bv = bv
        self.options = options or Options.from_settings(bv)
        self.guard: Optional[object] = None
        self.completed = False
        self.recovery: Optional[Recovery] = None

    def _progress(self, text: str) -> None:
        self.progress = f"{MENU}: {text}"

    def _cancelled(self) -> bool:
        return bool(self.cancelled)

    def _check(self, what: str) -> None:
        """Raise :class:`AnalysisCancelled` when the user cancelled (before ``what``)."""
        if self._cancelled():
            raise AnalysisCancelled(f"cancelled before {what}")

    def run(self) -> None:
        try:
            self._run()
        except AnalysisCancelled:
            adapter.log("warn", "cancelled")
        except Exception:
            adapter.log("error", f"{type(self).__name__} failed:\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, "The command failed; the details are in the log.", error=True)
        finally:
            if self.guard is not None:
                with _RUNNING_LOCK:
                    _RUNNING.discard(self.guard)

    def _run(self) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def _analyze(self) -> Recovery:
        recovery = cached_recovery(self.bv, self.options)
        if recovery is None:
            self._progress("Reading the view")
            image, notes = adapter.image_and_notes_from_view(self.bv)
            recovery = analyze_image(image, adapter.section_hints(self.bv),
                                     adapter.symbol_hints(self.bv, self._cancelled), self.options.recover_options(),
                                     progress=self._progress, should_cancel=self._cancelled,
                                     data_refs=adapter.data_refs(self.bv))
            if notes:  # what the view left out comes first: it can explain what the search missed
                recovery = dataclasses.replace(recovery, warnings=tuple(notes) + recovery.warnings)
            _cache(self.bv, self.options, recovery)
        for warning in recovery.warnings:
            adapter.log("warn", warning)
        self.recovery = recovery
        return recovery

    def _report(self, recovery: Recovery, *, applied=(), exported=()) -> None:
        if not self.options.show_report:
            return
        title = _title(self.bv)
        name = _file_name(self.bv)
        adapter.show_report(self.bv, title, markdown_report(recovery, title, name, applied, exported),
                            plaintext_report(recovery, title, name, applied, exported))

    def _nothing_found(self, recovery: Recovery) -> bool:
        if not recovery.empty:
            return False
        text = f"No embedded protobuf descriptors were found in {_file_name(self.bv)}; nothing was changed."
        if recovery.hints:
            text += " Runtime fingerprints: " + "; ".join(f"{h.runtime}: {h.explanation}" for h in recovery.hints)
        _notify(text, level="warn")
        self._report(recovery)
        self.completed = True
        return True


class RecoverTask(_Task):
    """Search the view; ``label`` applies labels, ``directory`` writes the .proto files there."""

    def __init__(self, bv, *, label: bool, directory: Optional[str] = None, options: Optional[Options] = None) -> None:
        super().__init__(bv, "recovering descriptors", options)
        self.label = label
        self.directory = directory
        self.summary: Optional[adapter.ApplySummary] = None
        self.written: List[str] = []
        #: Why the written descriptor set lacks some files ("" when it has them all).
        self.set_warning = ""

    def _run(self) -> None:
        recovery = self._analyze()
        if self._nothing_found(recovery):
            return
        applied: List[Tuple[str, str]] = []
        if self.label:
            if self._cancelled():
                raise AnalysisCancelled("cancelled before labeling")
            apply = adapter.ApplyOptions(blobs=True, tables=self.options.label_tables)
            self.summary = adapter.apply_recovery(self.bv, recovery, apply, progress=self._progress,
                                                  cancelled=self._cancelled)
            if self.summary.cancelled:
                return
            applied = self.summary.rows(apply)
        if self.directory is not None:
            self.written = self._write(recovery, Path(self.directory))
        at_least = "at least " if recovery.truncated else ""
        text = f"{_file_name(self.bv)}: {at_least}{len(recovery.files)} protobuf descriptors"
        if self.directory is not None:
            text += f"; {len(self.written)} files written to {self.directory}"
        if self.directory is not None and not self.options.show_report:
            _notify(text + ".")  # without a report, say where the files went
        else:
            adapter.log("info", text)
        exported = [f"{path} ({self.set_warning})" if path == DESCRIPTOR_SET_NAME and self.set_warning else path
                    for path in self.written]
        self._report(recovery, applied=applied, exported=exported)
        self.completed = True

    def _write(self, recovery: Recovery, directory: Path) -> List[str]:
        """Render and write the files, polling cancellation between the steps and every :data:`WRITE_BATCH` files."""
        reserved = (DESCRIPTOR_SET_NAME, JSON_NAME) if self.options.write_extras else ()
        self._progress("Rendering .proto files")
        plan = export_plan(recovery, short_names=self.options.short_type_names,
                           include_well_known=self.options.export_well_known, source=_file_name(self.bv),
                           reserved=reserved, should_cancel=self._cancelled)
        outputs: List[Tuple[str, bytes]] = [(item.path, item.text.encode("utf-8")) for item in plan]
        if self.options.write_extras:
            self._check("writing the descriptor set")
            self._progress("Writing the descriptor set")
            outputs.append((DESCRIPTOR_SET_NAME, descriptor_set(recovery)))
            self.set_warning = descriptor_set_warning(recovery)
            if self.set_warning:
                adapter.log("warn", self.set_warning)
            self._check("writing the JSON export")
            self._progress("Writing the JSON export")
            outputs.append((JSON_NAME, json_bytes(recovery)))
        if _root(directory) is None:
            return []
        written: List[str] = []
        for start in range(0, len(outputs), WRITE_BATCH):
            self._check("writing the remaining files")
            self._progress(f"Writing files ({start}/{len(outputs)})")
            written += write_files(directory, outputs[start:start + WRITE_BATCH])
        return written


def json_bytes(recovery: Recovery) -> bytes:
    """The JSON export of ``recovery`` as UTF-8."""
    return (json.dumps(export_json(recovery), indent=1, ensure_ascii=False) + "\n").encode("utf-8")


def _root(directory: Path) -> Optional[Path]:
    """``directory`` resolved, or ``None`` (logged) when the name cannot be used."""
    try:
        return directory.resolve()
    except (OSError, RuntimeError) as exc:  # an unusable directory name
        adapter.log("error", f"could not use the directory {directory}: {exc}")
        return None


def write_files(directory: Path, outputs: List[Tuple[str, bytes]]) -> List[str]:
    """Write ``(relative path, bytes)`` below ``directory``; returns the paths written (errors are logged)."""
    written: List[str] = []
    root = _root(directory)
    if root is None:
        return written
    for relative, data in outputs:
        try:
            target = (root / relative).resolve()
        except (OSError, RuntimeError) as exc:
            adapter.log("error", f"could not write {relative!r}: {exc}")
            continue
        if root != target and root not in target.parents:
            adapter.log("error", f"refusing to write {relative!r} outside {root}")
            continue
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            written.append(relative)
        except OSError as exc:
            adapter.log("error", f"could not write {target}: {exc}")
    return written


class ExportTask(_Task):
    """Save the descriptors as one FileDescriptorSet (``.json`` names: the JSON export)."""

    def __init__(self, bv, path: str, options: Optional[Options] = None) -> None:
        super().__init__(bv, "exporting", options)
        self.path = path

    def _run(self) -> None:
        recovery = self._analyze()
        if recovery.empty:
            _notify(f"No embedded protobuf descriptors were found in {_file_name(self.bv)}; nothing was exported.",
                    level="warn")
            return
        target = Path(self.path)
        self._check("exporting")
        count, note = len(recovery.files), ""
        if target.suffix.lower() == ".json":
            self._progress("Writing the JSON export")
            data = json_bytes(recovery)
        else:
            self._progress("Writing the descriptor set")
            data = descriptor_set(recovery)
            count -= len(descriptor_set_left_out(recovery))
            note = descriptor_set_warning(recovery)
            if note:
                adapter.log("warn", note)
        self._check("writing the export")
        try:
            target.write_bytes(data)
        except OSError as exc:
            _notify(f"Could not write {target}: {exc}", level="error")
            return
        _notify(f"Exported {count} descriptors of {_file_name(self.bv)} to {target}." + (f" {note}." if note else ""))
        self.completed = True


class DecodeTask(_Task):
    """Decode the descriptor at ``address``, label it and show its .proto source."""

    def __init__(self, bv, address: int, options: Optional[Options] = None) -> None:
        super().__init__(bv, "decoding", options)
        self.address = address
        self.text = ""

    def _run(self) -> None:
        image = adapter.image_from_view(self.bv)
        try:
            found = decode_at(image, self.address)
        except ParseError as exc:
            _notify(f"No serialized FileDescriptorProto starts at {self.address:#x}: {exc}", level="warn")
            return
        cached = cached_recovery(self.bv, self.options)
        others = [f.file for f in cached.files] if cached is not None else []
        recovery = recover_one(image, found, adapter.section_hints(self.bv), others, self.options.recover_options(),
                               adapter.data_refs(self.bv), should_cancel=self._cancelled)
        apply = adapter.ApplyOptions(blobs=True, tables=self.options.label_tables)
        summary = adapter.apply_recovery(self.bv, recovery, apply, cancelled=self._cancelled, store=False)
        if summary.cancelled or self._cancelled():
            return
        plan = export_plan(recovery, short_names=self.options.short_type_names, include_well_known=True,
                           source=_file_name(self.bv))
        self.text = plan[0].text if plan else ""
        fence = "`" * max(3, _longest_backticks(self.text) + 1)
        title = f"{MENU}: {found.name} at {found.address:#x}"
        markdown = (markdown_report(recovery, title, _file_name(self.bv), summary.rows(apply))
                    + f"\n## {md_escape(found.name)}\n\n{fence}proto\n{self.text}{fence}\n")
        adapter.show_report(self.bv, title, markdown,
                            plaintext_report(recovery, title, _file_name(self.bv), summary.rows(apply)) + "\n" + self.text)
        self.completed = True


def _longest_backticks(text: str) -> int:
    longest = current = 0
    for char in text:
        current = current + 1 if char == "`" else 0
        longest = max(longest, current)
    return longest


class RemoveCommentsTask(_Task):
    def __init__(self, bv, options: Optional[Options] = None) -> None:
        super().__init__(bv, "removing comments", options)
        self.count = 0

    def _run(self) -> None:
        self.count = adapter.remove_comments(self.bv, progress=self._progress, cancelled=self._cancelled)
        name = _file_name(self.bv)
        if self.count:
            _notify(f"Removed the [proto-recover] lines of {self.count} comments in {name}.")
        else:
            _notify(f"No [proto-recover] comment lines were found in {name}; nothing was removed.")
        self.completed = True


# --------------------------------------------------------------------------- commands


def _safe(action: Callable) -> Callable:
    @functools.wraps(action)
    def wrapper(*args):
        try:
            return action(*args)
        except Exception as exc:
            adapter.log("error", f"{action.__name__} failed: {exc}\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, str(exc), error=True)
            return None
    return wrapper


def _safe_check(check: Callable) -> Callable:
    @functools.wraps(check)
    def wrapper(*args) -> bool:
        try:
            return bool(check(*args))
        except Exception:
            return False
    return wrapper


def recover_files(bv) -> Optional[RecoverTask]:
    """Command: ask for a directory, then label the view and write the recovered .proto files there."""
    default = f"{_file_name(bv)}.protos"
    directory = bn.get_directory_name_input("Write the recovered .proto files to", default)
    if not directory:
        return None
    return _launch(bv, RecoverTask(bv, label=True, directory=str(directory)))  # type: ignore[return-value]


def label_descriptors(bv) -> Optional[RecoverTask]:
    """Command: type, name and comment the descriptors and their generated tables."""
    return _launch(bv, RecoverTask(bv, label=True))  # type: ignore[return-value]


def show_report_command(bv) -> Optional[RecoverTask]:
    """Command: search and report without changing the view."""
    task = RecoverTask(bv, label=False, options=_force_report(Options.from_settings(bv)))
    return _launch(bv, task)  # type: ignore[return-value]


def _force_report(options: Options) -> Options:
    return dataclasses.replace(options, show_report=True)


def export_descriptor_set(bv) -> Optional[ExportTask]:
    """Command: save a FileDescriptorSet (or the JSON export) of every recovered descriptor."""
    default = f"{_file_name(bv)}.{DESCRIPTOR_SET_NAME}"
    path = bn.get_save_filename_input("Export descriptors to", "Descriptor set (*.binpb *.pb *.protoset);;JSON (*.json)",
                                      default)
    if not path:
        return None
    return _launch(bv, ExportTask(bv, str(path)))  # type: ignore[return-value]


def decode_here(bv, address) -> Optional[DecodeTask]:
    """Command: decode the serialized FileDescriptorProto that starts at the selected address."""
    if bv is None or address is None:
        raise ValueError("Decode Descriptor Here needs a view and an address")
    return _launch(bv, DecodeTask(bv, int(address)))  # type: ignore[return-value]


def remove_comments_command(bv) -> Optional[RemoveCommentsTask]:
    """Command: remove the plugin's comment lines (asks first in the UI; one undo step)."""
    if adapter.ui_enabled():
        answer = bn.show_message_box(MENU, "Remove every [proto-recover] comment line from this view? Other comment "
                                     "text is kept, and Undo restores the lines.",
                                     bn.MessageBoxButtonSet.YesNoButtonSet, bn.MessageBoxIcon.QuestionIcon)
        if answer != bn.MessageBoxButtonResult.YesButton:
            return None
    return _launch(bv, RemoveCommentsTask(bv))  # type: ignore[return-value]


def _has_view(bv) -> bool:
    return bv is not None


def _has_address(bv, address) -> bool:
    return bv is not None and address is not None


COMMANDS = (
    ("register", "Recover .proto Files...", "Find embedded protobuf descriptors, label them and write .proto files",
     recover_files, _has_view),
    ("register", "Label Descriptors", "Type, name and comment the descriptors and their C++/Go tables",
     label_descriptors, _has_view),
    ("register", "Show Report (No Changes)", "List the embedded protobuf descriptors without changing the view",
     show_report_command, _has_view),
    ("register", "Export Descriptor Set...", "Save every descriptor as one FileDescriptorSet (or JSON)",
     export_descriptor_set, _has_view),
    ("register_for_address", "Decode Descriptor Here", "Decode the FileDescriptorProto at this address as .proto",
     decode_here, _has_address),
    ("register", "Remove [proto-recover] Comments", "Remove the [proto-recover] comment lines this plugin added",
     remove_comments_command, _has_view),
)


def register() -> None:
    """Register settings and commands once; later calls do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return
    _REGISTERED = True
    try:
        _register_settings()
    except Exception as exc:  # the commands work with the defaults; do not lose them over a settings problem
        adapter.log("warn", f"the settings could not be registered ({exc}); their defaults are used")
    for method, name, description, action, check in COMMANDS:
        getattr(bn.PluginCommand, method)(f"{MENU}\\{name}", description, _safe(action), _safe_check(check))
