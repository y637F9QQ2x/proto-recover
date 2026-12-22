"""The whole analysis: find the descriptors, decode them and relate them to the generated code.

:func:`analyze_image` is what the plugin runs on a view; :func:`analyze_file`
does the same for a file on disk (mapped by :mod:`binfmt`), which is how the
core is used without Binary Ninja::

    from proto_recover.core.recover import analyze_file, export_plan
    recovery = analyze_file(open("app", "rb").read())
    for item in export_plan(recovery):
        print(item.path)
        print(item.text)
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field, replace
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from . import cpp
from .binfmt import load_binary
from .cpp import MAX_POINTERS, InstanceLabel, TableMatch, filename_identifier, find_tables, instance_labels, \
    protodef_symbol, table_symbol
from .descriptor import file_counts, file_syntax, well_known
from .emit import EmitOptions, RenderedFile, render_file
from .errors import AnalysisCancelled, cancel_poll
from .golang import GoTypesBudget, GoTypesMatch, GoTypesState, go_import_path, go_type_names, go_types_layout, \
    go_types_var, legacy_var, match_go_types_explained, raw_desc_var
from .hints import Hint, runtime_hints
from .image import MemoryImage, SectionHint, SymbolHint, find
from .locate import METHOD_GZIP, METHOD_LABELS, METHOD_MARSHAL, METHOD_SECTION, METHOD_ZLIB, Found, \
    LocateOptions, locate, symbol_kind, unique_files
from .message import Message
from .registry import Registry
from .wire import len_field

__all__ = [
    "FLAVORS", "CppTable", "ExportFile", "RecoverOptions", "RecoveredFile", "Recovery", "analyze_file",
    "analyze_image", "blob_label", "descriptor_set", "descriptor_set_left_out", "descriptor_set_warning", "export_plan",
    "recover_one", "relate", "safe_relative_path",
]

FLAVOR_CPP = "cpp"
FLAVOR_GO = "go"
FLAVOR_GO_LEGACY = "go-legacy"
FLAVOR_PYTHON = "python"
FLAVOR_UNKNOWN = "unknown"
FLAVORS = (FLAVOR_CPP, FLAVOR_GO, FLAVOR_GO_LEGACY, FLAVOR_PYTHON, FLAVOR_UNKNOWN)
_GO_BUILDINFO = b"\xff Go buildinf:"
#: protoc's own files; a copy of one under another name (gogo protobuf registers "descriptor.proto") is not
#: written by default either, because it would clash with the original that imports resolve to.
_PROTOC_FILES = frozenset({"any.proto", "api.proto", "descriptor.proto", "duration.proto", "empty.proto",
                           "field_mask.proto", "source_context.proto", "struct.proto", "timestamp.proto", "type.proto",
                           "wrappers.proto"})
#: Device names Windows opens instead of a file of that name (any extension; superscript digits count too).
_WINDOWS_RESERVED = frozenset({"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} |
                              {f"{port}{digit}" for port in ("COM", "LPT") for digit in "123456789¹²³"})
MAX_PATH = 200
#: Longest path component in UTF-8 bytes: ext4, APFS and most other file systems refuse longer names.
MAX_COMPONENT_BYTES = 255
#: With more descriptors than this, the pointers to them are found in one pass over the image.
_INDEX_THRESHOLD = 16

Progress = Optional[Callable[[str], None]]
Cancel = Optional[Callable[[], bool]]
DataRefs = Optional[Callable[[int], Iterable[int]]]


@dataclass(frozen=True)
class RecoverOptions:
    sections: bool = True
    symbols: bool = True
    filenames: bool = True
    compressed: bool = True
    #: Look for C++ descriptor tables, default instances and Go goTypes tables.
    tables: bool = True
    max_blobs: int = 20000

    def locate_options(self) -> LocateOptions:
        return LocateOptions(sections=self.sections, symbols=self.symbols, filenames=self.filenames,
                             compressed=self.compressed, max_blobs=self.max_blobs)


@dataclass(frozen=True)
class CppTable:
    """A C++ ``DescriptorTable`` and the default instances it lists."""

    table: TableMatch
    symbol: str
    instances: Tuple[InstanceLabel, ...]
    #: The default instances were not named because the label budget of the analysis was spent.
    labels_capped: bool = False


@dataclass(frozen=True)
class RecoveredFile:
    """One distinct descriptor: the best copy, every copy, and what was related to it."""

    found: Found
    copies: Tuple[Found, ...]
    flavor: str
    label: str
    counts: Mapping[str, int]
    missing: Tuple[str, ...] = ()
    aliases: Tuple[Tuple[str, str], ...] = ()
    cpp_tables: Tuple[CppTable, ...] = ()
    go_types: Optional[GoTypesMatch] = None
    go_types_label: str = ""
    conflict: bool = False
    #: Why no goTypes table was labeled for a Go file whose layout has types (``""`` when one was, or none is due).
    go_types_miss: str = ""

    @property
    def name(self) -> str:
        return self.found.name

    @property
    def file(self) -> Message:
        return self.found.file

    @property
    def package(self) -> str:
        return str(self.file.get("package", ""))

    @property
    def syntax(self) -> str:
        return file_syntax(self.file)

    @property
    def protoc_provided(self) -> bool:
        """One of protoc's own files (``google/protobuf/...``), or a copy of one under a shorter name."""
        if well_known(self.name):
            return True
        return self.package == "google.protobuf" and self.name.replace("\\", "/").rsplit("/", 1)[-1] in _PROTOC_FILES


@dataclass(frozen=True)
class Recovery:
    files: Tuple[RecoveredFile, ...]
    registry: Registry
    hints: Tuple[Hint, ...] = ()
    warnings: Tuple[str, ...] = ()
    stats: Mapping[str, int] = field(default_factory=dict)
    go_binary: bool = False
    #: The search stopped at a limit, so there may be more descriptors than :attr:`files` lists.
    truncated: bool = False

    @property
    def empty(self) -> bool:
        return not self.files

    def file(self, name: str) -> Optional[RecoveredFile]:
        return next((f for f in self.files if f.name == name), None)


def _is_go(image: MemoryImage, sections: Sequence[SectionHint], tick: Optional[Callable[[], None]] = None) -> bool:
    if any("gopclntab" in s.name or s.name.endswith("go.buildinfo") for s in sections):
        return True
    return any(find(region.data, _GO_BUILDINFO, tick=tick) >= 0 for region in image.regions)


def _flavor(found: Found, copies: Sequence[Found], tables: Sequence[CppTable], go: bool) -> str:
    methods = {c.method for c in copies}
    kinds = {symbol_kind(c.symbol) for c in copies if c.symbol}
    if found.method == METHOD_GZIP or "go-legacy" in kinds:
        return FLAVOR_GO_LEGACY
    if tables or METHOD_SECTION in methods or "cpp" in kinds:
        return FLAVOR_CPP
    if go or "go" in kinds:
        return FLAVOR_GO
    if methods & {METHOD_MARSHAL, METHOD_ZLIB}:
        return FLAVOR_PYTHON
    return FLAVOR_UNKNOWN


def blob_label(file: Message, flavor: str) -> str:
    """The name generated code gives the descriptor data of ``file`` (a neutral name when unknown)."""
    name = str(file.get("name", ""))
    if flavor == FLAVOR_CPP:
        return protodef_symbol(name)
    if flavor in (FLAVOR_GO, FLAVOR_GO_LEGACY):
        path = go_import_path(file)
        var = raw_desc_var(name) if flavor == FLAVOR_GO else legacy_var(name)
        return f"{path}.{var}" if path else var
    if flavor == FLAVOR_PYTHON:
        return f"serialized_pb_{filename_identifier(name)}"
    return f"protobuf_descriptor_{filename_identifier(name)}"


def analyze_image(image: MemoryImage, sections: Sequence[SectionHint] = (), symbols: Sequence[SymbolHint] = (),
                  options: RecoverOptions = RecoverOptions(), *, progress: Progress = None,
                  should_cancel: Cancel = None, data_refs: DataRefs = None) -> Recovery:
    """Find, decode and relate every descriptor in ``image``.

    ``data_refs(address)`` may list addresses known to point at ``address``
    (Binary Ninja's data references); pointer scans of the image are used
    either way.
    """
    located = locate(image, sections, symbols, options.locate_options(), progress=progress,
                     should_cancel=should_cancel)
    groups = unique_files(located.found)
    registry = Registry([found.file for found, _copies in groups])
    names = Counter(found.name for found, _copies in groups)
    tick = cancel_poll(should_cancel)
    go = _is_go(image, sections, tick)
    pointers: Optional[Mapping[int, Sequence[int]]] = None
    addresses = {copy.address for _found, copies in groups for copy in copies if not copy.compressed}
    if options.tables and len(addresses) > _INDEX_THRESHOLD:
        if progress is not None:
            progress(f"Indexing pointers to {len(addresses)} descriptors")
        pointers = image.pointer_index(addresses, limit=MAX_POINTERS, tick=tick)
    go_cache: Dict = {}
    go_budget = GoTypesBudget()
    go_state = GoTypesState()
    label_cache: Dict = {}
    files: List[RecoveredFile] = []
    for index, (found, copies) in enumerate(groups):
        if should_cancel is not None and should_cancel():
            raise AnalysisCancelled("analysis cancelled")
        if progress is not None and index % 16 == 0:
            progress(f"Relating descriptors to code ({index}/{len(groups)})")
        files.append(relate(image, found, copies, registry, go=go, options=options, data_refs=data_refs,
                            conflict=names[found.name] > 1, pointers=pointers, go_cache=go_cache,
                            label_cache=label_cache, should_cancel=should_cancel, go_budget=go_budget,
                            go_state=go_state))
    _settle_go_ties(image, files, go_cache, go_budget, go_state, should_cancel)
    warnings = list(located.warnings) + _label_warnings(label_cache) + _go_warnings(go_budget) + registry.conflicts
    hints: List[Hint] = []
    if not files:
        hints = runtime_hints(image, tick=tick)
    elif not options.compressed:
        hints = [h for h in runtime_hints(image, tick=tick) if h.runtime == "pyinstaller"]
    stats = dict(located.stats)
    stats["files"] = len(files)
    return Recovery(tuple(files), registry, tuple(hints), tuple(warnings), stats, go, located.truncated)


def _check_cancel(should_cancel: Cancel) -> None:
    if should_cancel is not None and should_cancel():
        raise AnalysisCancelled("analysis cancelled")


def _instances(image: MemoryImage, found: Found, table: TableMatch, label_cache: Dict,
               tick: Optional[Callable[[], None]] = None) -> Tuple[Tuple[InstanceLabel, ...], bool]:
    """The default instances ``table`` lists, named once per (file, array, count) across one analysis.

    Crafted tables can share one array of up to a million instances; past
    :data:`~.cpp.MAX_INSTANCE_LABELS` names in all, tables get none (the
    second item, ``capped``, says so).  ``tick`` is the cancellation poll of
    the naming loop.
    """
    key = (id(found.file), table.instances, table.num_messages)
    cached = label_cache.get(key)
    if cached is not None:
        return cached
    capped = label_cache.get("used", 0) + table.num_messages > cpp.MAX_INSTANCE_LABELS
    if capped:
        labels: Tuple[InstanceLabel, ...] = ()
        label_cache["capped"] = True
    else:
        labels = tuple(instance_labels(image, found.file, table, tick))
        label_cache["used"] = label_cache.get("used", 0) + len(labels)
    label_cache[key] = (labels, capped)
    return labels, capped


def _label_warnings(label_cache: Mapping) -> List[str]:
    if not label_cache.get("capped"):
        return []
    return [f"stopped naming default instances after {label_cache.get('used', 0)} labels"]


def _settle_go_ties(image: MemoryImage, files: List[RecoveredFile], cache: Dict, budget: GoTypesBudget,
                    state: GoTypesState, should_cancel: Cancel) -> None:
    """Try the tied goTypes tables again once every file was matched: a later file may have shown where the Go
    type names are (see :class:`~.golang.GoTypesState`)."""
    if state.types_base is None and not state.anchors:
        return
    for index, item in enumerate(files):
        if item.go_types is None and item.go_types_miss.startswith("ambiguous"):
            _check_cancel(should_cancel)
            layout = go_types_layout(item.file)
            match, miss = match_go_types_explained(image, layout, cache, should_cancel=should_cancel, budget=budget,
                                                   names=go_type_names(item.file, layout), state=state)
            if match is not None:
                files[index] = replace(item, go_types=match, go_types_label=_go_types_label(item.file),
                                       go_types_miss="")
            else:
                files[index] = replace(item, go_types_miss=miss)


def _go_warnings(budget: GoTypesBudget) -> List[str]:
    if not budget.capped:
        return []
    return [f"stopped matching Go goTypes tables after {budget.used} element checks"]


def relate(image: MemoryImage, found: Found, copies: Sequence[Found], registry: Registry, *, go: bool,
           options: RecoverOptions = RecoverOptions(), data_refs: DataRefs = None,
           conflict: bool = False, pointers: Optional[Mapping[int, Sequence[int]]] = None,
           go_cache: Optional[Dict] = None, label_cache: Optional[Dict] = None,
           should_cancel: Cancel = None, go_budget: Optional[GoTypesBudget] = None,
           go_state: Optional[GoTypesState] = None) -> RecoveredFile:
    """Classify one descriptor and find the C++ or Go tables generated next to it.

    ``pointers`` (:meth:`MemoryImage.pointer_index` of the copies' addresses),
    ``go_cache`` and ``label_cache`` (each shared by the calls for one
    image) save searching the image again for every descriptor of a large
    binary; ``go_budget`` (also shared) bounds the goTypes element checks of
    the whole analysis and ``go_state`` (also shared) keeps what settles ties
    between goTypes tables.  ``should_cancel`` is asked per copy, per table and
    during the goTypes search.
    """
    if label_cache is None:
        label_cache = {}
    tables: List[CppTable] = []
    tick = cancel_poll(should_cancel)
    if options.tables:
        for copy in copies:
            _check_cancel(should_cancel)
            if copy.compressed:
                continue
            refs = list(data_refs(copy.address)) if data_refs is not None else []
            known = pointers.get(copy.address, ()) if pointers is not None else None
            for table in find_tables(image, copy.address, copy.size, copy.name, refs, pointers=known):
                _check_cancel(should_cancel)
                labels, capped = _instances(image, found, table, label_cache, tick)
                tables.append(CppTable(table, table_symbol(copy.name), labels, capped))
    flavor = _flavor(found, copies, tables, go)
    go_types = None
    miss = ""
    if options.tables and flavor == FLAVOR_GO:
        layout = go_types_layout(found.file)
        go_types, miss = match_go_types_explained(image, layout, go_cache, should_cancel=should_cancel,
                                                  budget=go_budget, names=go_type_names(found.file, layout),
                                                  state=go_state)
    return RecoveredFile(
        found=found, copies=tuple(copies), flavor=flavor, label=blob_label(found.file, flavor),
        counts=file_counts(found.file), missing=tuple(registry.missing_dependencies(found.name, found.file)),
        aliases=tuple(registry.aliased_dependencies(found.name, found.file)),
        cpp_tables=tuple(tables), go_types=go_types,
        go_types_label=_go_types_label(found.file) if go_types is not None else "", conflict=conflict,
        go_types_miss=miss)


def recover_one(image: MemoryImage, found: Found, sections: Sequence[SectionHint] = (),
                others: Sequence[Message] = (), options: RecoverOptions = RecoverOptions(),
                data_refs: DataRefs = None, *, should_cancel: Cancel = None) -> Recovery:
    """A :class:`Recovery` of the single blob ``found`` (``others`` help resolve names and custom options).

    ``should_cancel`` is asked as :func:`relate` asks it.
    """
    registry = Registry([found.file] + [f for f in others if f.get("name") != found.name])
    label_cache: Dict = {}
    go_budget = GoTypesBudget()
    item = relate(image, found, [found], registry, go=_is_go(image, sections, cancel_poll(should_cancel)), options=options, data_refs=data_refs,
                  label_cache=label_cache, should_cancel=should_cancel, go_budget=go_budget)
    warnings = _label_warnings(label_cache) + _go_warnings(go_budget) + registry.conflicts
    return Recovery((item,), registry, (), tuple(warnings), {"files": 1}, item.flavor == FLAVOR_GO)


def _go_types_label(file: Message) -> str:
    name = str(file.get("name", ""))
    path = go_import_path(file)
    return f"{path}.{go_types_var(name)}" if path else go_types_var(name)


def analyze_file(data: bytes, options: RecoverOptions = RecoverOptions(), *, progress: Progress = None,
                 should_cancel: Cancel = None) -> Recovery:
    """:func:`analyze_image` for an ELF, PE or Mach-O file (anything else is searched as raw bytes)."""
    binary = load_binary(data)
    recovery = analyze_image(binary.image, binary.sections, binary.symbols, options, progress=progress,
                             should_cancel=should_cancel)
    if binary.warnings:  # what the loader left out comes first: it can explain what the search missed
        recovery = replace(recovery, warnings=tuple(binary.warnings) + recovery.warnings)
    return recovery


# --------------------------------------------------------------------------- output


def safe_relative_path(name: str) -> Optional[str]:
    """A relative output path for a descriptor file name, or ``None`` when it cannot be made safe.

    Names come from the binary: absolute paths, drive letters, ``..``
    components, characters Windows rejects, reserved device names and
    components longer than :data:`MAX_COMPONENT_BYTES` UTF-8 bytes (which
    Linux and macOS file systems cannot store) are not allowed through.
    """
    parts = []
    for part in name.replace("\\", "/").split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            return None
        clean = "".join("_" if c in '<>:"|?*' or ord(c) < 0x20 or ord(c) == 0x7F else c for c in part).rstrip(" .")
        if not clean:
            return None
        if clean.split(".", 1)[0].rstrip(" ").upper() in _WINDOWS_RESERVED:  # "con .proto" is the device too
            clean = "_" + clean
        if len(clean.encode("utf-8", "surrogatepass")) > MAX_COMPONENT_BYTES:
            return None
        parts.append(clean)
    path = "/".join(parts)
    return path if parts and len(path) <= MAX_PATH else None


@dataclass(frozen=True)
class ExportFile:
    """One ``.proto`` file to write: ``path`` is relative to the output directory."""

    path: str
    name: str
    text: str
    warnings: Tuple[str, ...]


def export_plan(recovery: Recovery, *, short_names: bool = True, include_well_known: bool = False,
                source: str = "", reserved: Iterable[str] = (), should_cancel: Cancel = None) -> List[ExportFile]:
    """The ``.proto`` files to write for ``recovery`` (protoc's own files only with ``include_well_known``).

    A file that others import by a longer path than the name it was
    registered under is written at that path, so the imports resolve, unless
    some file imports it by its own name.  Every path is distinct (ignoring
    case) from the others and from the ``reserved`` paths the caller writes
    itself.  ``should_cancel`` is asked before each file.
    """
    plan: List[ExportFile] = []
    used = _Paths(reserved)
    paths = _import_paths(recovery)
    for index, item in enumerate(recovery.files):
        _check_cancel(should_cancel)
        if item.protoc_provided and not include_well_known:
            continue
        path = safe_relative_path(paths.get(item.name, item.name))
        if path is None:
            path = f"_renamed/file_{index}.proto"
        path = used.claim(path, item.found.address)
        where = f"{item.found.address:#x}" + (f" (inside the stream there, at offset {item.found.inner_offset})"
                                              if item.found.compressed else "")
        header = (f"Recovered by proto-recover from the descriptor of {item.name!r}"
                  + (f" in {source}" if source else "") + f" at {where},",
                  f"found by {METHOD_LABELS.get(item.found.method, item.found.method)}. Comments and formatting of the "
                  "original source are not part of a descriptor.")
        rendered: RenderedFile = render_file(item.file, recovery.registry,
                                             EmitOptions(short_names=short_names, header=header,
                                                         source_size=len(item.found.data)))
        plan.append(ExportFile(path, item.name, rendered.text, rendered.warnings))
    return plan


class _Paths:
    """The output paths taken (compared ignoring case) and where the numbering of each conflict directory is.

    Copies of one name inside one compressed stream share the stream's
    address, so their directories are ``_conflicts/<address>``,
    ``_conflicts/<address>_1`` and so on; the next number of each is kept,
    so the k-th copy does not try the k - 1 taken ones first.
    """

    def __init__(self, reserved: Iterable[str]) -> None:
        self.used: Set[str] = {name.lower() for name in reserved}
        self._next: Dict[str, int] = {}
        #: Membership tests made: a constant number per path, amortized.
        self.checks = 0

    def taken(self, path: str) -> bool:
        self.checks += 1
        return path.lower() in self.used

    def claim(self, path: str, address: int) -> str:
        """``path``, or a free path under ``_conflicts/`` when it is taken; the result is taken from now on."""
        if self.taken(path):
            base = f"_conflicts/{address:x}"
            candidate = f"{base}/{path}"
            key = candidate.lower()
            number = self._next.get(key, 1)
            while self.taken(candidate):
                candidate = f"{base}_{number}/{path}"
                number += 1
            self._next[key] = number
            path = candidate
        self.used.add(path.lower())
        return path


def _import_paths(recovery: Recovery) -> Dict[str, str]:
    """Recovered name -> the single longer path the other files import it by (when nobody uses the name)."""
    imported: Set[str] = set()
    longer: Dict[str, Set[str]] = {}
    for item in recovery.files:
        for dep in item.file.list("dependency") + item.file.list("option_dependency"):
            imported.add(str(dep))
        for path, name in item.aliases:
            longer.setdefault(name, set()).add(path)
    return {name: next(iter(found)) for name, found in longer.items() if len(found) == 1 and name not in imported}


def _ordered(files: Sequence[RecoveredFile]) -> List[RecoveredFile]:
    """Files with each one's recovered dependencies before it (cycles are broken in input order).

    A depth-first walk with an explicit stack: import chains come from the
    binary and can be thousands of files long.
    """
    by_name: Dict[str, RecoveredFile] = {}
    for item in files:
        by_name.setdefault(item.name, item)
    done: Set[str] = set()
    order: List[RecoveredFile] = []
    for item in files:
        if item.name in done:
            continue
        active = {item.name}  # the files on the current path (an import back to one of them is a cycle)
        stack = [(item.name, iter(by_name[item.name].file.list("dependency")))]
        while stack:
            name, deps = stack[-1]
            for dep in deps:
                dep = str(dep)
                if dep not in done and dep not in active and dep in by_name:
                    active.add(dep)
                    stack.append((dep, iter(by_name[dep].file.list("dependency"))))
                    break
            else:
                stack.pop()
                active.discard(name)
                done.add(name)
                order.append(by_name[name])
    return order


def _set_files(recovery: Recovery, include_well_known: bool) -> List[RecoveredFile]:
    return [f for f in recovery.files if include_well_known or not well_known(f.name)]


def descriptor_set(recovery: Recovery, *, include_well_known: bool = True) -> bytes:
    """A serialized ``FileDescriptorSet`` of the recovered files (dependencies first).

    It works with ``protoc --descriptor_set_in`` and ``protoc --decode``.
    It holds one file per name (protoc rejects duplicate names): the files
    :func:`descriptor_set_left_out` lists are not in it.
    """
    return b"".join(len_field(1, item.found.data) for item in _ordered(_set_files(recovery, include_well_known)))


def descriptor_set_left_out(recovery: Recovery, *, include_well_known: bool = True) -> List[RecoveredFile]:
    """The files :func:`descriptor_set` leaves out: every one whose name an earlier file already has."""
    first: Dict[str, RecoveredFile] = {}
    files = _set_files(recovery, include_well_known)
    for item in files:
        first.setdefault(item.name, item)
    return [item for item in files if first[item.name] is not item]


#: Names of left-out files listed in :func:`descriptor_set_warning`.
MAX_LEFT_OUT_NAMES = 10


def descriptor_set_warning(recovery: Recovery, *, include_well_known: bool = True) -> str:
    """The warning to give with :func:`descriptor_set` output, or ``""`` when no file was left out."""
    left_out = descriptor_set_left_out(recovery, include_well_known=include_well_known)
    if not left_out:
        return ""
    names = sorted({item.name for item in left_out})
    shown = ", ".join(repr(name[:256]) for name in names[:MAX_LEFT_OUT_NAMES])
    more = f" and {len(names) - MAX_LEFT_OUT_NAMES} more" if len(names) > MAX_LEFT_OUT_NAMES else ""
    return (f"descriptor set: {len(left_out)} files with a duplicate name were not included (protoc rejects "
            f"duplicate names): {shown}{more}")
