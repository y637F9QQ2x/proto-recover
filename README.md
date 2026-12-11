# Protobuf Descriptor Recovery

Finds the serialized protobuf descriptors (`FileDescriptorProto`) that C++, Go
and Python programs embed, writes them back as `.proto` files that `protoc`
compiles to the same descriptors, and labels the descriptors and the tables
generated next to them in Binary Ninja.

All commands are in the `Plugins > Protobuf Descriptor Recovery` menu; the
settings are under `Settings > Protobuf Descriptor Recovery` (keys
`proto_recover.*`); log messages come from the `Protobuf Descriptor Recovery`
logger.

## Features

- **Finding descriptors.** Current protobuf C++ code puts every
  `descriptor_table_protodef_*` array into a dedicated `protodesc_cold`
  section in GCC/Clang ELF builds that are not for Apple platforms (protobuf
  3.x through 36); that section is read first. Symbols named
  `descriptor_table_protodef_*`, `*file_*_rawDesc` (Go, the bytes or a slice
  header pointing at them) and `*fileDescriptor_*` (golang/protobuf v1) are
  followed. Everything else is found from the file name: a descriptor starts
  with its `.proto` file name, so the search backs up from every `.proto`
  string to the `0x0A` tag in front of the name's length (a 10-byte name,
  whose length byte is `0x0A` as well, and two-byte lengths included) and
  checks forward with the decoder. This covers Mach-O and Windows (MSVC,
  MinGW) builds, older C++ builds, Go `rawDesc` bytes and string constants,
  and the `AddSerializedFile` arguments of Python `*_pb2` modules (a marshal
  length prefix in front of the bytes makes their size exact). gzip streams
  that hold one descriptor (golang/protobuf v1) and zlib streams whose
  contents name `.proto` files (PyInstaller archives) are searched too.
- **Where a descriptor ends.** A blob has no length of its own, so the
  decoder reads fields until the first one that is out of field-number order,
  repeated although singular, unknown, of the wrong wire type, malformed or
  implausible (a second file name means the next descriptor starts).
  Descriptors laid out back to back are split exactly; a candidate that is
  only a name is rejected.
- **Compilable `.proto` files.** proto2, proto3 and editions (2023, 2024 and
  2026 labels): messages, every field label, type and option, defaults,
  `json_name` where it differs from the default, oneofs (proto3 `optional`
  as such), maps, groups, extension ranges, extensions, reserved ranges and
  names, enums (aliases, reserved ranges), services and RPC methods
  (streaming, options), `import public`/`weak`/`option` and `export`/`local`
  visibility. Options are printed by name (`features.*` included);
  custom options are resolved through the extensions of the recovered files,
  including message values in text format and language features such as
  `features.(pb.cpp).string_type`. Type names are written as short as
  protoc's scoping rules allow without changing what they resolve to (or
  always fully qualified). Nested messages and fields keep the order protoc
  recorded. Everything that cannot be expressed is said in a
  `// [proto-recover]` comment.
- **Labels in the view.** Each descriptor becomes a `char[]` data variable
  with the name generated code gives it (`descriptor_table_protodef_<file>`,
  `<go package>.file_<path>_rawDesc`, `fileDescriptor_<hash>`) and a comment
  that sums it up. For C++ the `DescriptorTable` that points at it is typed
  (`protobuf_DescriptorTable`) and named, and so are the default instances it
  lists (`ns::_Msg_default_instance_`, checked against the RTTI name of each
  object's vtable when the binary has RTTI) and their vtables. For Go the
  `goTypes` table is found from the descriptor and typed as `go_eface[]`
  with one comment per entry; Go Metadata Recovery (go-recover) names the Go
  types those entries point at.
- **Nothing to recover is reported, not silent.** When no descriptor is
  found, the report says which protobuf runtime without descriptors the
  binary uses: the C++ lite runtime (`optimize_for = LITE_RUNTIME`), nanopb,
  protobuf-c, Rust prost, Swift or Objective-C protobuf, or a PyInstaller
  bundle while the compressed-stream search is off.
- Names and strings from the binary are validated or escaped before they
  reach `.proto` text, file paths, symbols or reports.
- Crafted input cannot make the analysis crash or run away. Malformed
  headers and descriptors are skipped with an error, and memory and work
  stay proportional to the input: file headers cannot map a file's data
  many times over, a blob whose names would cost far more than its own size
  is rejected, and a name lookup costs the length of the names, not that
  times the nesting depth. A search whose rejected candidates use up a
  decoding budget stops and says so in the report's warnings; ordinary
  binaries stay far below that budget.

## Installation

Install it from the Extension Manager (`Plugins > Manage Extensions`) once it
is listed there, or copy (or clone) this repository into the Binary Ninja
user plugin directory (`Plugins > Open Plugin Folder...`) and restart Binary
Ninja. It needs Binary Ninja build 10601 or later with Python 3 and no other
packages.

## Usage

| Command | What it does |
|---|---|
| Recover .proto Files... | Asks for a directory, labels the view and writes one `.proto` file per descriptor there, plus `descriptor_set.binpb` and `proto-recover.json`. |
| Label Descriptors | Types, names and comments the descriptors and their C++/Go tables. |
| Show Report (No Changes) | Lists the descriptors and what was found next to them without changing the view. |
| Export Descriptor Set... | Saves every descriptor as one `FileDescriptorSet` (`.binpb`, `.pb`, `.protoset`), or the JSON export for a `.json` name. |
| Decode Descriptor Here | (address context menu) Decodes the descriptor that starts at the address, labels it and shows its `.proto` source. For unusual builds the automatic search misses. |
| Remove [proto-recover] Comments | Removes every `[proto-recover]` comment line (asks first; other comment text stays). |

Notes:

- Commands that search the view run as a background task with Cancel; the
  changes of one command are a single undo step, and cancelling while labels
  are applied undoes them. The analysis is kept for the session, so a second
  command does not search again; changing the segments or a search setting
  starts a new search.
- Existing symbols are kept (only unnamed addresses get names), data you
  typed differently is left alone and only `[proto-recover]` comment lines
  are replaced.
- protoc's own files (`google/protobuf/*.proto`, and copies of them under a
  shorter name, such as the `descriptor.proto` gogo protobuf registers) are
  listed but only written when `exportWellKnown` is on; imports of them
  resolve to the files protoc ships.
- A file that other files import by a longer path than the name it was
  registered under (gogo protobuf registers `gogo.proto`, imported as
  `github.com/gogo/protobuf/gogoproto/gogo.proto`) is written at the path its
  importers use, so the imports resolve.
- The descriptor set works directly with protoc, for example
  `protoc --decode=pkg.Message --descriptor_set_in=descriptor_set.binpb < message.bin`.

Settings:

| Setting | Default | Meaning |
|---|---|---|
| `proto_recover.scanCompressed` | true | Also search gzip and zlib streams (golang/protobuf v1, PyInstaller). |
| `proto_recover.scanNames` | true | Find descriptors outside a `protodesc_cold` section from their `.proto` file names. |
| `proto_recover.labelTables` | true | Find and label the C++ descriptor tables, default instances and vtables, and the Go goTypes tables. |
| `proto_recover.shortTypeNames` | true | Write type names as short as scoping allows; off writes every type as `.package.Type`. |
| `proto_recover.exportWellKnown` | false | Also write protoc's own `google/protobuf/*.proto` files when they were recovered. |
| `proto_recover.writeExtras` | true | Write `descriptor_set.binpb` and `proto-recover.json` next to the `.proto` files. |
| `proto_recover.showReport` | true | Show a Markdown report after a command. |

### Scripting

Labeling stores a summary in the view metadata under `proto_recover`:

```python
info = bv.query_metadata("proto_recover")
info["files"], info["descriptors"][0]["name"], info["descriptors"][0]["address"]
```

The analysis in `proto_recover.core` works without Binary Ninja, for example
on a file (ELF, PE and Mach-O are mapped; ELF relative relocations are
applied; anything else is searched as raw bytes):

```python
from proto_recover.core.recover import analyze_file, export_plan, descriptor_set

recovery = analyze_file(open("app", "rb").read())
for item in export_plan(recovery):
    print(item.path)
    print(item.text)
```

## Limitations

- Only what a descriptor records can be recovered: comments, formatting,
  declaration order across kinds and options with source retention are not
  part of it.
- Options a code generator added to a descriptor without the import that
  defines them (gogo protobuf's vanity options), and custom options whose
  definition is not in the binary, become comments.
- The C++ lite runtime, nanopb, protobuf-c, prost and Swift/Objective-C
  protobuf code embed no descriptors; the report names them instead.
- Default instances are named only when the table's message count matches
  the descriptor; Go goTypes tables are labeled only when exactly one table
  fits (files with a single message often share the same shape).

## Prior art

Recovering `.proto` definitions from descriptors embedded in binaries is an
established technique, and this plugin brings it to Binary Ninja:

- [protodump](https://github.com/arkadiyt/protodump) by Arkadiy Tetelman dumps
  every file descriptor of a binary as `.proto` files, and his article
  [Reverse Engineering Protobuf Definitions From Compiled Binaries](https://arkadiyt.com/2024/03/03/reverse-engineering-protobuf-definitiions-from-compiled-binaries/)
  describes the search from `.proto` file names that this plugin also uses.
- [pbtk](https://github.com/marin-m/pbtk) is a toolset for reverse engineering
  and fuzzing protobuf-based applications, with extractors for several kinds
  of programs.
- [protobuf-finder](https://github.com/Accenture/protobuf-finder) is an IDA
  Pro plugin that reconstructs `.proto` files from binaries.

No code from these projects is used; this implementation follows the public
`descriptor.proto` and the protobuf wire format documentation, and the
generated-code layouts were checked against code that protoc and
protoc-gen-go produce.

## Development

The core in `proto_recover/core/` uses only the Python standard library. The
tests replace Binary Ninja with a stub of its Python API
(`tests/fake_binaryninja`), so no Binary Ninja installation is needed:

```
python -m pip install pytest
python -m pytest tests/
```

The bundled fixtures (`tests/data`, see `tests/data/PROVENANCE.md`) were built
with protoc 36.2, protobuf 36.2 and 3.21 (C++), protoc-gen-go 1.36.12,
golang/protobuf 1.3.5 and CPython, and the expected `.proto` output was
checked by compiling it back with protoc. Three opt-in test modules are
skipped by default: `PROTO_RECOVER_PROTOC=<protoc>` compiles the recovered
files of every fixture and compares the descriptors protoc builds,
`PROTO_RECOVER_SAMPLES=<dir>` analyzes every binary below a directory, and
`PROTO_RECOVER_REAL_BINARIES=1` adds programs commonly installed on developer
machines (Docker Desktop's tools). The API conformance test compares the stub
with a local Binary Ninja installation's Python sources when one is found.

## License

MIT License; see `LICENSE`.

The descriptor schema tables in `proto_recover/core/schema.py` follow the
message, field and enum names and numbers of `google/protobuf/descriptor.proto`
and the feature files that ship with protoc (Copyright 2008 Google LLC,
BSD 3-Clause license). The test fixtures contain descriptors and generated
code from protobuf, protobuf-go and Go; their notices are in
`tests/data/PROVENANCE.md`.
