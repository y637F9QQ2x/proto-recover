"""Reports (Markdown and plain text), the JSON export and the summary stored in the view's metadata."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

from .cpp import LAYOUT_3_15
from .descriptor import edition_label, well_known
from .locate import METHOD_LABELS
from .recover import Recovery, RecoveredFile

__all__ = ["COMMENT_PREFIX", "METADATA_FORMAT", "METADATA_VERSION", "blob_comment", "export_json", "markdown_report",
           "md_escape", "metadata_summary", "plain", "plaintext_report", "strip_comment"]

COMMENT_PREFIX = "[proto-recover]"
MAX_METADATA_FILES = 10000
#: Longest name, package or label from the binary shown in a report row, a comment or the view metadata.
MAX_SHOWN = 256
#: What the summary stored in the view says it is (a reader treats another or an older value as absent).
METADATA_FORMAT = "proto-recover-state"
METADATA_VERSION = 1
#: Name conflicts between one pair of files listed one per line in a report; a pair with more gets one line.
MAX_CONFLICT_LINES = 5
#: Names shown in the line that sums up the conflicts of one pair of files.
CONFLICT_EXAMPLES = 3
_MD_SPECIAL = "\\`*_[]<>|"


def md_escape(text: object) -> str:
    """``text`` (from the binary) as inert Markdown on one line."""
    out = []
    for char in str(text):
        if char in _MD_SPECIAL:
            out.append("\\" + char)
        elif ord(char) < 0x20 or ord(char) == 0x7F:
            out.append(f"\\x{ord(char):02x}")
        else:
            out.append(char)
    return "".join(out)


def _plain(text: object) -> str:
    return "".join(c if ord(c) >= 0x20 and ord(c) != 0x7F else f"\\x{ord(c):02x}" for c in str(text))


def _cut(text: object, limit: int = MAX_SHOWN) -> str:
    """``text`` cut to ``limit`` characters (``...`` marks a cut): names from the binary can be megabytes long."""
    text = str(text)
    return text if len(text) <= limit else text[:limit] + "..."


def plain(text: object, limit: int = 1024) -> str:
    """``text`` from the binary on one line (control characters escaped), cut to ``limit`` characters.

    Symbol names and comment lines written to the view go through this, so
    a name cannot start a new comment line or carry megabytes into the view.
    """
    return _cut(_plain(str(text)[:limit + 1]), limit)  # escaping only lengthens: the head is enough


def _syntax(item: RecoveredFile) -> str:
    if item.syntax == "editions":
        return f"edition {edition_label(item.file) or item.file.get('edition', '?')}"
    return item.syntax


def _where(item: RecoveredFile) -> str:
    found = item.found
    text = f"{found.address:#x}"
    if found.compressed:
        text += f" (+{found.inner_offset} in the stream)"
    return text


def _method(item: RecoveredFile) -> str:
    return METHOD_LABELS.get(item.found.method, item.found.method)


def blob_comment(item: RecoveredFile) -> str:
    """The one-line comment placed on a descriptor blob in the view."""
    counts = item.counts
    parts = [f"{counts['messages']} messages", f"{counts['enums']} enums"]
    if counts["services"]:
        parts.append(f"{counts['services']} services ({counts['methods']} methods)")
    if counts["extensions"]:
        parts.append(f"{counts['extensions']} extensions")
    package = f"package {_cut(item.package)}, " if item.package else ""
    where = " inside this compressed stream" if item.found.compressed else ""
    return _plain(f"{COMMENT_PREFIX} protobuf descriptor of {_cut(item.name)}{where} ({package}{_syntax(item)}): "
                  + ", ".join(parts))


def strip_comment(text: Optional[str]) -> str:
    """``text`` without its ``[proto-recover]`` lines."""
    if not text:
        return ""
    return "\n".join(line for line in text.split("\n") if not line.startswith(COMMENT_PREFIX))


def _code_rows(recovery: Recovery) -> List[str]:
    rows = []
    for item in recovery.files:
        for table in item.cpp_tables:
            layout = "" if table.table.layout == LAYOUT_3_15 else f" (protobuf {table.table.layout} to 3.14 layout)"
            head = (f"C++ {_cut(table.symbol)} at {table.table.address:#x}{layout} for {_cut(item.name)}: "
                    f"{table.table.num_messages} messages, ")
            if table.labels_capped:
                rows.append(head + "default instances not named: label budget spent")
                continue
            confirmed = sum(1 for i in table.instances if i.rtti)
            rows.append(head + f"{len(table.instances)} default instances named ({confirmed} confirmed by RTTI)")
        if item.go_types is not None:
            chosen = ", chosen among several by the Go type names" if item.go_types.chosen_by_names else ""
            rows.append(f"Go {_cut(item.go_types_label)} at {item.go_types.header:#x} (array "
                        f"{item.go_types.array:#x}) for {_cut(item.name)}: {len(item.go_types.entries)} types{chosen}")
        elif item.go_types_miss:
            rows.append(f"Go goTypes of {_cut(item.name)} not labeled: {item.go_types_miss}")
    return rows


def _summary_line(recovery: Recovery, name: str) -> str:
    distinct = len(recovery.files)
    copies = sum(len(f.copies) for f in recovery.files)
    stopped = " before the search stopped at a limit (see the warnings)" if recovery.truncated else ""
    if not distinct:
        return f"No embedded protobuf descriptors (serialized FileDescriptorProto) were found in {name}{stopped}."
    extra = f" ({'at least ' if recovery.truncated else ''}{copies} copies in all)" if copies != distinct else ""
    kinds = sorted({f.flavor for f in recovery.files})
    count = f"At least {distinct}" if recovery.truncated else str(distinct)
    return f"{count} protobuf descriptors found in {name}{extra}{stopped}; generated by: {', '.join(kinds)}."


def _expected_copy(recovery: Recovery, first: str, other: str) -> str:
    """Why a pair of files define the same names when one is protoc's file registered under a shorter name, or ``""``.

    That is the case the README describes (gogo protobuf registers
    ``descriptor.proto``): a name without ``/`` whose twin
    ``google/protobuf/<name>`` was recovered too, both of the same package.
    """
    files = recovery.registry.files
    for short, long_ in ((first, other), (other, first)):
        if "/" in short or long_ != "google/protobuf/" + short:
            continue
        a, b = files.get(short), files.get(long_)
        if a is not None and b is not None and a.get("package", "") == b.get("package", ""):
            return f" (expected: {short} is a copy of {long_} under a shorter name)"
    return ""


def _warning_lines(recovery: Recovery) -> List[str]:
    """The warnings, with the name conflicts of a pair of files that has many summed up in one line.

    A pair with at most :data:`MAX_CONFLICT_LINES` conflicts keeps one line
    per name; a pair with more gets one line (where its first conflict was)
    with the count and the first names.  The JSON export and the log keep
    every line.  When conflicts past the registry's listing cap were dropped,
    the count is printed as "at least N".
    """
    capped = bool(getattr(recovery.registry, "conflicts_capped", False))
    groups: Dict[Tuple[str, str], List[str]] = {}
    text_of: Dict[str, Tuple[str, str]] = {}
    for text, full, first, other in getattr(recovery.registry, "conflict_records", ()):
        groups.setdefault((first, other), []).append(full)
        text_of[text] = (first, other)
    lines: List[str] = []
    done = set()
    for warning in recovery.warnings:
        pair = text_of.get(warning)
        if pair is None or len(groups[pair]) <= MAX_CONFLICT_LINES:
            lines.append(warning)
            continue
        if pair in done:
            continue
        done.add(pair)
        names = groups[pair]
        shown = ", ".join(_cut(n) for n in names[:CONFLICT_EXAMPLES])
        lines.append(("at least " if capped else "") + f"{len(names)} names are defined in {_cut(pair[0])} and {_cut(pair[1])}, such as {shown}"
                     + (" and more" if len(names) > CONFLICT_EXAMPLES else "") + _expected_copy(recovery, *pair))
    return lines


def markdown_report(recovery: Recovery, title: str, name: str,
                    applied: Sequence[Tuple[str, str]] = (), exported: Sequence[str] = ()) -> str:
    lines = [f"# {md_escape(title)}", "", md_escape(_summary_line(recovery, name)), ""]
    if recovery.files:
        lines += ["| File | Package | Syntax | Address | Size | Found by | Messages | Enums | Services | Methods |",
                  "|---|---|---|---|---|---|---|---|---|---|"]
        for item in recovery.files:
            c = item.counts
            lines.append(f"| {md_escape(_cut(item.name))} | {md_escape(_cut(item.package))} | "
                         f"{md_escape(_syntax(item))} | {md_escape(_where(item))} | {item.found.size} | "
                         f"{md_escape(_method(item))} | {c['messages']} | {c['enums']} | {c['services']} | "
                         f"{c['methods']} |")
        lines.append("")
    if applied:
        lines += ["## Changes to the view", "", "| Change | Count |", "|---|---|"]
        lines += [f"| {md_escape(label)} | {md_escape(value)} |" for label, value in applied]
        lines.append("")
    if exported:
        lines += ["## Written files", ""] + [f"- {md_escape(path)}" for path in exported] + [""]
    code = _code_rows(recovery)
    if code:
        lines += ["## Generated code", ""] + [f"- {md_escape(row)}" for row in code] + [""]
    missing = [(item.name, dep) for item in recovery.files for dep in item.missing]
    if missing:
        lines += ["## Imports that were not found", ""]
        lines += [f"- {md_escape(_cut(name))} imports {md_escape(_cut(dep))}" for name, dep in missing] + [""]
    aliases = [(item.name, path, alias) for item in recovery.files for path, alias in item.aliases]
    if aliases:
        lines += ["## Imports recovered under another name", ""]
        lines += [f"- {md_escape(_cut(name))} imports {md_escape(_cut(path))}, registered as {md_escape(_cut(alias))}"
                  for name, path, alias in aliases] + [""]
    if recovery.hints:
        lines += ["## Protobuf runtimes without descriptors", ""]
        for hint in recovery.hints:
            lines.append(f"- **{md_escape(hint.runtime)}** ({md_escape(', '.join(hint.evidence))}): "
                         f"{md_escape(hint.explanation)}")
        lines.append("")
    if recovery.warnings:
        lines += ["## Warnings", ""] + [f"- {md_escape(w)}" for w in _warning_lines(recovery)] + [""]
    return "\n".join(lines)


def plaintext_report(recovery: Recovery, title: str, name: str,
                     applied: Sequence[Tuple[str, str]] = (), exported: Sequence[str] = ()) -> str:
    lines = [_plain(title), "=" * min(len(title), 80), "", _plain(_summary_line(recovery, name)), ""]
    for item in recovery.files:
        c = item.counts
        lines.append(f"{_plain(_cut(item.name))}  [{_plain(_cut(item.package)) or '-'}, {_syntax(item)}]  "
                     f"{_where(item)}  {item.found.size} bytes  {_method(item)}  {c['messages']} messages, "
                     f"{c['enums']} enums, {c['services']} services, {c['methods']} methods")
    if applied:
        lines += ["", "Changes to the view:"] + [f"  {label}: {value}" for label, value in applied]
    if exported:
        lines += ["", "Written files:"] + [f"  {_plain(path)}" for path in exported]
    code = _code_rows(recovery)
    if code:
        lines += ["", "Generated code:"] + [f"  {_plain(row)}" for row in code]
    missing = [(item.name, dep) for item in recovery.files for dep in item.missing]
    if missing:
        lines += ["", "Imports that were not found:"]
        lines += [f"  {_plain(_cut(n))} imports {_plain(_cut(d))}" for n, d in missing]
    aliases = [(item.name, path, alias) for item in recovery.files for path, alias in item.aliases]
    if aliases:
        lines += ["", "Imports recovered under another name:"]
        lines += [f"  {_plain(_cut(n))} imports {_plain(_cut(p))}, registered as {_plain(_cut(a))}"
                  for n, p, a in aliases]
    if recovery.hints:
        lines += ["", "Protobuf runtimes without descriptors:"]
        lines += [f"  {h.runtime} ({_plain(', '.join(h.evidence))}): {h.explanation}" for h in recovery.hints]
    if recovery.warnings:
        lines += ["", "Warnings:"] + [f"  {_plain(w)}" for w in _warning_lines(recovery)]
    return "\n".join(lines) + "\n"


def _copy(found) -> Dict[str, Any]:
    entry: Dict[str, Any] = {"address": found.address, "size": found.size, "method": found.method}
    if found.region:
        entry["region"] = found.region
    if found.compressed:
        entry["stream_size"] = found.stream_size
        entry["inner_offset"] = found.inner_offset
    if found.symbol:
        entry["symbol"] = found.symbol
    return entry


def export_json(recovery: Recovery) -> Dict[str, Any]:
    """Everything recovered, JSON-compatible (decoded descriptors included)."""
    files = []
    for item in recovery.files:
        entry: Dict[str, Any] = {
            "name": item.name, "package": item.package, "syntax": item.syntax, "flavor": item.flavor,
            "label": item.label, "well_known": well_known(item.name), "sha256": item.found.digest,
            "copies": [_copy(c) for c in item.copies], "counts": dict(item.counts), "missing_imports": list(item.missing),
            "aliased_imports": [list(pair) for pair in item.aliases],
            "descriptor": item.file.to_dict(),
        }
        if item.syntax == "editions":
            entry["edition"] = edition_label(item.file) or item.file.get("edition")
        if item.cpp_tables:
            entry["cpp_tables"] = [{
                "symbol": t.symbol, "address": t.table.address, "num_messages": t.table.num_messages,
                "num_deps": t.table.num_deps, "default_instances_capped": t.labels_capped, "layout": t.table.layout,
                "default_instances": [{"address": i.address, "message": i.message, "class": i.cpp_class,
                                       "vtable": i.vtable, "rtti": i.rtti} for i in t.instances],
            } for t in item.cpp_tables]
        if item.go_types is not None:
            entry["go_types"] = {"symbol": item.go_types_label, "header": item.go_types.header,
                                 "array": item.go_types.array, "chosen_by_names": item.go_types.chosen_by_names,
                                 "entries": [{"kind": e.kind, "name": e.name, "type": t, "data": d}
                                             for e, t, d in item.go_types.entries]}
        elif item.go_types_miss:
            entry["go_types_miss"] = item.go_types_miss
        files.append(entry)
    return {
        "tool": "proto-recover",
        "format": 1,
        "files": files,
        "files_at_least": recovery.truncated,
        "hints": [{"runtime": h.runtime, "evidence": list(h.evidence), "explanation": h.explanation}
                  for h in recovery.hints],
        "warnings": list(recovery.warnings),
        "stats": dict(recovery.stats),
    }


def metadata_summary(recovery: Recovery) -> Dict[str, Any]:
    """A compact summary for ``bv.store_metadata`` (strings, integers, lists and dicts only).

    ``format`` and ``version`` say what it is: a reader treats a missing,
    older or unreadable value as absent.  Names are cut to
    :data:`MAX_SHOWN` characters.
    """
    entries = []
    for item in recovery.files[:MAX_METADATA_FILES]:
        entries.append({"name": _cut(item.name), "package": _cut(item.package), "syntax": item.syntax,
                        "flavor": item.flavor, "address": item.found.address, "size": item.found.size,
                        "method": item.found.method, "label": _cut(item.label), "copies": len(item.copies)})
    return {
        "format": METADATA_FORMAT,
        "version": METADATA_VERSION,
        "files": len(recovery.files),
        "files_at_least": int(recovery.truncated),  # 1: the search stopped at a limit, there may be more
        "descriptors": entries,
        "cpp_tables": sum(len(f.cpp_tables) for f in recovery.files),
        "go_types": sum(1 for f in recovery.files if f.go_types is not None),
        "hints": [h.runtime for h in recovery.hints],
    }
