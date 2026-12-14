"""The symbols of a set of recovered files: full names, extensions, visibility and protoc-style name lookup."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, FrozenSet, Iterable, List, Optional, Set, Tuple

from . import schema
from .descriptor import name_load
from .message import Message

__all__ = [
    "AGGREGATES", "ENUM", "ENUM_VALUE", "EXTENSION", "FIELD", "MAX_CONFLICTS", "MAX_NAME_CHARS", "MESSAGE", "METHOD",
    "ONEOF", "PACKAGE", "SERVICE", "TYPES", "Registry", "Symbol",
]

#: Most characters of full names one registry indexes; files beyond that are listed in ``conflicts`` and left out.
MAX_NAME_CHARS = 1 << 28
#: Most conflicts listed (each becomes a log line and a report line; crafted input can define millions).
MAX_CONFLICTS = 1000

PACKAGE = "package"
MESSAGE = "message"
ENUM = "enum"
ENUM_VALUE = "enum value"
FIELD = "field"
ONEOF = "oneof"
SERVICE = "service"
METHOD = "method"
EXTENSION = "extension"
#: Symbols protoc looks into when they match the first part of a compound name.
AGGREGATES = frozenset({PACKAGE, MESSAGE, ENUM, SERVICE})
TYPES = frozenset({MESSAGE, ENUM})

#: Messages and enums of the files that ship with protoc, so references to them resolve when the files
#: themselves were not recovered.  The descriptor.proto names come from :mod:`schema`.
_WELL_KNOWN: Tuple[Tuple[str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    ("google/protobuf/any.proto", ("Any",), ()),
    ("google/protobuf/api.proto", ("Api", "Method", "Mixin"), ()),
    ("google/protobuf/duration.proto", ("Duration",), ()),
    ("google/protobuf/empty.proto", ("Empty",), ()),
    ("google/protobuf/field_mask.proto", ("FieldMask",), ()),
    ("google/protobuf/source_context.proto", ("SourceContext",), ()),
    ("google/protobuf/struct.proto", ("Struct", "Value", "ListValue"), ("NullValue",)),
    ("google/protobuf/timestamp.proto", ("Timestamp",), ()),
    ("google/protobuf/type.proto", ("Type", "Field", "Enum", "EnumValue", "Option"),
     ("Field.Kind", "Field.Cardinality", "Syntax")),
    ("google/protobuf/wrappers.proto", ("DoubleValue", "FloatValue", "Int64Value", "UInt64Value", "Int32Value",
                                        "UInt32Value", "BoolValue", "StringValue", "BytesValue"), ()),
)
_FEATURE_FILES = (
    ("google/protobuf/cpp_features.proto", "pb.CppFeatures"),
    ("google/protobuf/java_features.proto", "pb.JavaFeatures"),
    ("google/protobuf/go_features.proto", "pb.GoFeatures"),
    ("google/protobuf/c_sharp_features.proto", "pb.CSharpFeatures"),
    ("google/protobuf/cpp_file_options.proto", "pb.file.CppFileOptions"),
    ("google/protobuf/json_enumvalue_options.proto", "pb.enumvalue.JsonEnumValueOptions"),
)
_DESCRIPTOR_FILE = "google/protobuf/descriptor.proto"


@dataclass(frozen=True)
class Symbol:
    """A named element.  ``node`` is its descriptor (``None`` for packages and protoc's own files)."""

    full_name: str
    kind: str
    file: str
    node: Optional[Message] = None
    builtin: bool = False


def _join(scope: str, name: str) -> str:
    return f"{scope}.{name}" if scope else name


class _Node:
    """One name component in the tree of full names: the symbol with that full name (if any) and what is inside."""

    __slots__ = ("children", "symbol")

    def __init__(self) -> None:
        self.children: Optional[Dict[str, "_Node"]] = None
        self.symbol: Optional[Symbol] = None

    def child(self, part: str) -> Optional["_Node"]:
        return self.children.get(part) if self.children is not None else None


class Registry:
    """Every symbol of ``files`` (the first file of a name wins; later ones are listed in ``conflicts``)."""

    def __init__(self, files: Iterable[Message] = (), *, builtins: bool = True) -> None:
        self.files: Dict[str, Message] = {}
        self.symbols: Dict[str, Symbol] = {}
        self.conflicts: List[str] = []
        self._extensions: Optional[Dict[Tuple[str, int], Symbol]] = None
        self._aliases: Dict[str, Optional[str]] = {}
        #: Recovered names by a hash of their "/" components folded from the last one, with their component
        #: count (built when an import path is first looked up), and the most components of any name.
        self._suffixes: Optional[Dict[int, List[Tuple[str, int]]]] = None
        self._most_parts = 0
        self._root = _Node()
        self._last_scopes: Tuple[str, List[_Node]] = ("", [])
        self._chars = 0
        for file in files:
            self.add_file(file)
        if builtins:
            self._add_builtins()

    # -- building
    def _conflict(self, text: str) -> None:
        if len(self.conflicts) < MAX_CONFLICTS:
            self.conflicts.append(text if len(text) <= 1000 else text[:1000] + "...")  # names can be huge
        elif len(self.conflicts) == MAX_CONFLICTS:
            self.conflicts.append(f"more conflicts follow; only the first {MAX_CONFLICTS} are listed")

    def _store(self, symbol: Symbol) -> None:
        """Index ``symbol`` by its full name and in the tree of name components."""
        self.symbols[symbol.full_name] = symbol
        self._last_scopes = ("", [])
        node = self._root
        for part in symbol.full_name.split("."):
            if node.children is None:
                node.children = {}
            child = node.children.get(part)
            if child is None:
                child = node.children[part] = _Node()
            node = child
        node.symbol = symbol

    def _define(self, full: str, kind: str, file: str, node: Optional[Message]) -> None:
        if not full:
            return
        existing = self.symbols.get(full)
        if existing is not None:
            if not (existing.kind == PACKAGE and kind == PACKAGE):
                self._conflict(f"{full} is defined in {existing.file} and {file}")
            return
        self._store(Symbol(full, kind, file, node))

    def add_file(self, file: Message) -> bool:
        name = str(file.get("name", ""))
        if name in self.files:
            self._conflict(f"file {name} was recovered more than once with different contents")
            return False
        load = name_load(file).chars
        if self._chars + load > MAX_NAME_CHARS:
            self._conflict(f"file {name} was left out of name resolution: the recovered files define more "
                                  f"than {MAX_NAME_CHARS} characters of names")
            return False
        self._chars += load
        self.files[name] = file
        self._extensions = None
        self._aliases = {}
        self._suffixes = None
        self._last_scopes = ("", [])
        package = str(file.get("package", ""))
        parts = package.split(".") if package else []
        for index in range(1, len(parts) + 1):
            self._define(".".join(parts[:index]), PACKAGE, name, None)
        for message in file.messages("message_type"):
            self._message(message, package, name)
        for enum in file.messages("enum_type"):
            self._enum(enum, package, name)
        for service in file.messages("service"):
            full = _join(package, str(service.get("name", "")))
            self._define(full, SERVICE, name, service)
            for method in service.messages("method"):
                self._define(_join(full, str(method.get("name", ""))), METHOD, name, method)
        for extension in file.messages("extension"):
            self._define(_join(package, str(extension.get("name", ""))), EXTENSION, name, extension)
        return True

    def _message(self, message: Message, scope: str, file: str) -> None:
        full = _join(scope, str(message.get("name", "")))
        self._define(full, MESSAGE, file, message)
        for field in message.messages("field"):
            self._define(_join(full, str(field.get("name", ""))), FIELD, file, field)
        for oneof in message.messages("oneof_decl"):
            self._define(_join(full, str(oneof.get("name", ""))), ONEOF, file, oneof)
        for nested in message.messages("nested_type"):
            self._message(nested, full, file)
        for enum in message.messages("enum_type"):
            self._enum(enum, full, file)
        for extension in message.messages("extension"):
            self._define(_join(full, str(extension.get("name", ""))), EXTENSION, file, extension)

    def _enum(self, enum: Message, scope: str, file: str) -> None:
        self._define(_join(scope, str(enum.get("name", ""))), ENUM, file, enum)
        for value in enum.messages("value"):
            # enum values are siblings of their enum (C++ scoping rules)
            self._define(_join(scope, str(value.get("name", ""))), ENUM_VALUE, file, value)

    def _add_builtins(self) -> None:
        entries: List[Tuple[str, str, str]] = []
        for file, messages, enums in _WELL_KNOWN:
            entries += [(file, MESSAGE, f"google.protobuf.{m}") for m in messages]
            entries += [(file, ENUM, f"google.protobuf.{e}") for e in enums]
        for name in schema.MESSAGES:
            if not name.startswith("pb."):
                entries.append((_DESCRIPTOR_FILE, MESSAGE, f"google.protobuf.{name}"))
        for name in schema.ENUMS:
            if not name.startswith("pb."):
                entries.append((_DESCRIPTOR_FILE, ENUM, f"google.protobuf.{name}"))
        for file, message in _FEATURE_FILES:
            entries.append((file, MESSAGE, message))
            entries += [(file, ENUM, enum) for enum in schema.ENUMS if enum.startswith(message + ".")]
        for extension in schema.KNOWN_EXTENSIONS.values():
            entries.append((extension.files[0], EXTENSION, extension.full_name))
        for file, kind, full in entries:
            if full in self.symbols or file in self.files:
                continue
            parts = full.split(".")
            for index in range(1, len(parts)):
                # parents come before nested types, so a prefix not defined yet is a package
                prefix = ".".join(parts[:index])
                if prefix not in self.symbols:
                    self._store(Symbol(prefix, PACKAGE, file, builtin=True))
            self._store(Symbol(full, kind, file, builtin=True))

    # -- queries
    def find(self, name: str) -> Optional[Symbol]:
        """The symbol with this full name (a leading dot is ignored)."""
        return self.symbols.get(name[1:] if name.startswith(".") else name)

    def node(self, name: str, kind: str) -> Optional[Message]:
        symbol = self.find(name)
        return symbol.node if symbol is not None and symbol.kind == kind else None

    def _scopes(self, relative_to: str) -> List[_Node]:
        """The tree nodes of the scopes enclosing ``relative_to``, outermost first.

        A scope with no node has no symbols inside it (nor has any scope
        within it), so the list stops there.  The last answer is remembered:
        the printer asks for one element's scopes several times in a row.
        """
        last, nodes = self._last_scopes
        if relative_to == last:
            return nodes
        nodes = []
        node: Optional[_Node] = self._root
        for part in relative_to.split(".")[:-1]:
            node = node.child(part) if node is not None else None
            if node is None:
                break
            nodes.append(node)
        self._last_scopes = (relative_to, nodes)
        return nodes

    def resolve(self, name: str, relative_to: str, *, types_only: bool = False) -> Optional[Symbol]:
        """What protoc's lookup of ``name`` written inside the element ``relative_to`` finds.

        The first part of a compound name is looked up from the innermost
        scope outwards; the rest must then be found inside the first match
        if it is an aggregate (non-aggregates are skipped).  A single part
        skips symbols that are not types when ``types_only``.  Only symbols
        in this registry are considered.  The lookup walks the tree of name
        components, so it costs the length of the names, not that times the
        nesting depth.
        """
        if name.startswith("."):
            return self.find(name)
        first, _dot, rest = name.partition(".")
        for scope in reversed(self._scopes(relative_to)):
            node = scope.child(first)
            found = node.symbol if node is not None else None
            if found is None:
                continue
            if rest:
                if found.kind in AGGREGATES:
                    for part in rest.split("."):
                        node = node.child(part) if node is not None else None
                    return node.symbol if node is not None else None
            elif not types_only or found.kind in TYPES:
                return found
        return self.find(name)

    def resolve_type(self, type_name: str, relative_to: str) -> Optional[Symbol]:
        """The message or enum a field's ``type_name`` names (relative names are resolved like protoc does)."""
        symbol = self.resolve(type_name, relative_to, types_only=True)
        return symbol if symbol is not None and symbol.kind in TYPES else None

    def extensions(self) -> Dict[Tuple[str, int], Symbol]:
        """``(extendee full name, number) -> extension`` for every extension of the recovered files."""
        if self._extensions is None:
            table: Dict[Tuple[str, int], Symbol] = {}
            for symbol in self.symbols.values():
                if symbol.kind != EXTENSION or symbol.node is None:
                    continue
                extendee = str(symbol.node.get("extendee", ""))
                number = symbol.node.get("number")
                if not extendee or not isinstance(number, int):
                    continue
                target = self.resolve(extendee, symbol.full_name, types_only=True)
                key = (target.full_name if target is not None else extendee.lstrip("."), number)
                table.setdefault(key, symbol)
            self._extensions = table
        return self._extensions

    def extension(self, extendee: str, number: int) -> Optional[Symbol]:
        return self.extensions().get((extendee.lstrip("."), number))

    def _suffix_index(self) -> Dict[int, List[Tuple[str, int]]]:
        """Recovered names by the hash of their ``/`` components folded from the last one (see :meth:`import_alias`)."""
        if self._suffixes is None:
            index: Dict[int, List[Tuple[str, int]]] = {}
            most = 0
            for name in self.files:
                parts = name.split("/")
                key = 0
                for part in reversed(parts):
                    key = hash((key, part))
                index.setdefault(key, []).append((name, len(parts)))
                most = max(most, len(parts))
            self._suffixes = index
            self._most_parts = most
        return self._suffixes

    def import_alias(self, path: str) -> Optional[str]:
        """The recovered file an import path that was not recovered refers to, when exactly one name fits.

        Some generators register a file under a shorter name than the path
        others import it by (gogo protobuf registers ``gogo.proto``, which is
        imported as ``github.com/gogo/protobuf/gogoproto/gogo.proto``).  The
        longest recovered name the path ends with (after a ``/``) is taken.
        Such a name is the path's last few ``/`` components, so the names are
        indexed by a hash of their components folded from the last one: the
        path's own components are folded the same way, from the last, and
        each prefix of that fold is looked up, longest first.  A lookup costs
        the length of the path (paths and names come from the binary, and
        thousands of names can share a last component); the index holds one
        entry per recovered file.
        """
        if path in self.files:
            return path
        if path in self._aliases:
            return self._aliases[path]
        index = self._suffix_index()
        pieces = path.rsplit("/", self._most_parts)  # the first piece stays in front of every candidate
        keys = []
        key = 0
        for part in reversed(pieces[1:]):
            key = hash((key, part))
            keys.append(key)
        alias = None
        for depth in range(len(keys), 0, -1):  # the deepest match is the longest name
            for name, parts in index.get(keys[depth - 1], ()):
                if parts == depth and path.endswith("/" + name):  # rules out a hash collision
                    alias = name
                    break
            if alias is not None:
                break
        self._aliases[path] = alias
        return alias

    def visible_files(self, name: str, file: Optional[Message] = None) -> FrozenSet[str]:
        """Files whose definitions ``name`` may use: itself, its imports (option imports too) and their public imports.

        ``file`` is the descriptor to start from when it is not the one
        registered under ``name`` (a second, different file of that name).
        """
        if file is None:
            file = self.files.get(name)
        if file is None:
            return frozenset({name})
        seen: Set[str] = {name}
        pending = [str(d) for d in file.list("dependency") + file.list("option_dependency")]
        while pending:
            current = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            alias = self.import_alias(current)
            if alias is not None and alias != current:
                pending.append(alias)
            imported = self.files.get(current)
            if imported is not None:
                deps = imported.list("dependency")
                for index in imported.list("public_dependency"):
                    if isinstance(index, int) and 0 <= index < len(deps):
                        pending.append(str(deps[index]))
        return frozenset(seen)

    def missing_dependencies(self, name: str, file: Optional[Message] = None) -> List[str]:
        """Imports of ``name`` (or of ``file``) that were not recovered under any name (protoc's own files excluded)."""
        if file is None:
            file = self.files.get(name)
        if file is None:
            return []
        return [str(d) for d in file.list("dependency") + file.list("option_dependency")
                if self.import_alias(str(d)) is None and not str(d).startswith("google/protobuf/")]

    def aliased_dependencies(self, name: str, file: Optional[Message] = None) -> List[Tuple[str, str]]:
        """``(import path, recovered name)`` of imports of ``name`` (or of ``file``) recovered under a shorter name."""
        if file is None:
            file = self.files.get(name)
        if file is None:
            return []
        result = []
        for dep in file.list("dependency") + file.list("option_dependency"):
            alias = self.import_alias(str(dep))
            if alias is not None and alias != dep:
                result.append((str(dep), alias))
        return result
