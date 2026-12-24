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

### Finding descriptors

Current protobuf C++ code puts every `descriptor_table_protodef_*` array
into a dedicated `protodesc_cold` section in GCC/Clang ELF builds that are
not for Apple platforms (protobuf 3.x through 36), and the plugin reads that
section first. It then follows symbols named `descriptor_table_protodef_*`,
`*file_*_rawDesc` (Go, the bytes or a slice header pointing at them) and
`*fileDescriptor_*` (golang/protobuf v1).

Everything else is found from the file name. A descriptor starts with its
`.proto` file name, so the search backs up from every `.proto` string to the
`0x0A` tag in front of the name's length and checks forward with the
decoder. It also handles a 10-byte name, whose length byte is `0x0A` as
well, and two-byte lengths. The name search covers Mach-O and Windows (MSVC,
MinGW) builds, older C++ builds, Go `rawDesc` bytes and string constants,
and the `AddSerializedFile` arguments of Python `*_pb2` modules, where a
marshal length prefix in front of the bytes makes their size exact. gzip
streams that hold one descriptor (golang/protobuf v1) and zlib streams whose
contents name `.proto` files (PyInstaller archives) are searched too.

### Where a descriptor ends

A blob has no length of its own. The decoder reads fields until the first
one that is out of field-number order, repeated although singular, unknown,
of the wrong wire type, malformed or implausible (a second file name means
the next descriptor starts). Descriptors laid out back to back are split
exactly, and a candidate that is only a name is rejected.

### Compilable `.proto` files

The output covers proto2, proto3 and editions (2023, 2024 and 2026 labels):
messages, every field label, type and option, defaults, `json_name` where it
differs from the default, oneofs (proto3 `optional` as such), maps, groups,
extension ranges, extensions, reserved ranges and names, enums (aliases,
reserved ranges), services and RPC methods (streaming, options),
`import public`/`weak`/`option` and `export`/`local` visibility.

Options are printed by name (`features.*` included). Custom options are
resolved through the extensions of the recovered files, including message
values in text format and language features such as
`features.(pb.cpp).string_type`. Type names are written as short as protoc's
scoping rules allow without changing what they resolve to (or always fully
qualified). Nested messages and fields keep the order protoc recorded.
Anything that cannot be expressed is noted in a `// [proto-recover]`
comment.

### Labels in the view

Each descriptor becomes a `char[]` data variable with the name generated
code gives it (`descriptor_table_protodef_<file>`,
`<go package>.file_<path>_rawDesc`, `fileDescriptor_<hash>`) and a comment
that sums it up.

For C++ the `DescriptorTable` that points at it is typed
(`protobuf_DescriptorTable`) and named, and so are the default instances it
lists (`ns::_Msg_default_instance_`, checked against the RTTI name of each
object's vtable when the binary has RTTI) and their vtables.

For Go the `goTypes` table is found from the descriptor and typed as
`go_eface[]` with one comment per entry; Go Metadata Recovery (go-recover)
names the Go types those entries point at. Files with a single message often
share a table shape, so several tables can fit one file's layout. In that
case the Go type names of their entries (`*<go package>.<Message>`) pick the
table that belongs to the file. The report says when a table was chosen that
way, and why a Go file got no table (no table fits, or how many fit).

### C++ table layouts

`DescriptorTable` objects are recognized in the member order of protobuf
3.15 and later and in the order of 3.12 to 3.14. The older tables are named
and commented but not typed, because the `protobuf_DescriptorTable` type
describes the newer order. Tables of releases before 3.12 are not
recognized.

### The report

When no descriptor is found, the report says which protobuf runtime without
descriptors the binary uses: the C++ lite runtime
(`optimize_for = LITE_RUNTIME`), nanopb, protobuf-c, Rust prost, Swift or
Objective-C protobuf, C# Google.Protobuf (which keeps its descriptors as
base64 text), or a PyInstaller bundle while the compressed-stream search is
off. Segments of the view that were not read, and zero fill (`.bss`) that
was not mapped, are listed in the report's warnings. When two files define
many of the same names, the report sums them up in one line per pair of
files (the log and the JSON export keep every name).

### Malformed and crafted input

Names and strings from the binary are validated or escaped before they
reach `.proto` text, file paths, symbols or reports. Malformed headers and
descriptors are skipped with an error, and memory and work stay
proportional to the input; `tests/test_core_hostile.py` and
`tests/test_core_fuzz.py` feed such input to the core. These limits bound
the work:

- File headers cannot map a file's data many times over.
- A blob whose names would cost far more than its own size is rejected.
- A name lookup costs the length of the names and does not grow with the
  nesting depth.
- The `.proto` text of one descriptor is capped in proportion to its size.
  A crafted descriptor that refers to one long name thousands of times ends
  with a `// [proto-recover] output truncated` comment.
- A search whose rejected candidates use up a decoding budget stops and says
  so in the report's warnings. The rejected candidates of a real binary add
  up to a few dozen bytes.
- The run-wide caps on decompressed output, decoded descriptors and named
  default instances are reported the same way when they are reached.

## Installation

Install it from the Extension Manager (`Plugins > Manage Extensions`) once it
is listed there, or copy (or clone) this repository into the Binary Ninja
user plugin directory (`Plugins > Open Plugin Folder...`) and restart Binary
Ninja. It needs Binary Ninja build 10601 or later with Python 3 and no other
packages.

## Usage

| Command | What it does |
|---|---|
| Plugins > Protobuf Descriptor Recovery > Recover .proto Files... | Asks for a directory, labels the view and writes one `.proto` file per descriptor there, plus `descriptor_set.binpb` and `proto-recover.json`. |
| Plugins > Protobuf Descriptor Recovery > Label Descriptors | Types, names and comments the descriptors and their C++/Go tables. |
| Plugins > Protobuf Descriptor Recovery > Show Report (No Changes) | Lists the descriptors and what was found next to them without changing the view. |
| Plugins > Protobuf Descriptor Recovery > Export Descriptor Set... | Saves every descriptor as one `FileDescriptorSet` (`.binpb`, `.pb`, `.protoset`), or the JSON export for a `.json` name. |
| Plugins > Protobuf Descriptor Recovery > Decode Descriptor Here | (also in the address context menu) Decodes the descriptor that starts at the address, labels it and shows its `.proto` source. Use it for builds the automatic search misses. |
| Plugins > Protobuf Descriptor Recovery > Remove [proto-recover] Comments | Removes every `[proto-recover]` comment line (asks first; other comment text stays). |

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
- Names come from the binary, so each is made a safe relative path: `\`
  separates components like `/`, empty and `.` components are dropped (so
  `/abs/x.proto` is written as `abs/x.proto`), characters Windows rejects
  and control characters become `_` (so `C:/x.proto` is written as
  `C_/x.proto`), trailing spaces and dots are removed, and a reserved device
  name gets a `_` prefix (`con.proto` is written as `_con.proto`). Only a
  name with a component made only of spaces and dots other than `.` (such
  as `..`), no component at all, more than 200 characters once cleaned, or a
  component longer than 255 UTF-8 bytes (which Linux and macOS file systems
  refuse) is written as `_renamed/file_<n>.proto` instead. Further files of
  one name go to `_conflicts/<address>/` (`_conflicts/<address>_1/` and so
  on when several share one compressed stream).
- The descriptor set works directly with protoc, for example
  `protoc --decode=pkg.Message --descriptor_set_in=descriptor_set.binpb < message.bin`.

### Scripting

Labeling stores a summary in the view metadata under `proto_recover.state` (`format` is
`proto-recover-state` and `version` is `1`; treat anything else as absent). A summary that
an earlier build stored under `proto_recover`, without `format` and `version`, is moved to
`proto_recover.state` the next time the view is labeled. To read it:

```python
info = bv.query_metadata("proto_recover.state")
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

## Settings

| Setting | Title | Default | Meaning |
|---|---|---|---|
| `proto_recover.scanCompressed` | Search compressed streams | true | Also search gzip and zlib streams (golang/protobuf v1, PyInstaller). |
| `proto_recover.scanNames` | Search .proto file names | true | Find descriptors outside a `protodesc_cold` section from their `.proto` file names. |
| `proto_recover.labelTables` | Label generated tables | true | Find and label the C++ descriptor tables, default instances and vtables, and the Go goTypes tables. |
| `proto_recover.shortTypeNames` | Short type names | true | Write type names as short as scoping allows; off writes every type as `.package.Type`. |
| `proto_recover.exportWellKnown` | Write google/protobuf files | false | Also write protoc's own `google/protobuf/*.proto` files when they were recovered. |
| `proto_recover.writeExtras` | Write descriptor set and JSON | true | Write `descriptor_set.binpb` and `proto-recover.json` next to the `.proto` files. |
| `proto_recover.showReport` | Show report | true | Show a Markdown report after a command. |

## Limitations

- Only what a descriptor records can be recovered: comments, formatting,
  declaration order across kinds and options with source retention are not
  part of it.
- Options a code generator added to a descriptor without the import that
  defines them (gogo protobuf's vanity options), and custom options whose
  definition is not in the binary, become comments.
- A custom option is printed with at most 10,000 values, and a packed
  repeated field inside an option's message value with at most 10,000
  values per encoded record; a `// [proto-recover]` comment says what was
  left out.
- Code built for a protobuf runtime without descriptors gives nothing to
  recover (the report names the runtime), and the base64 descriptors of C#
  Google.Protobuf code are not decoded.
- Default instances are named only when the table's message count matches
  the descriptor. A Go goTypes table is labeled when exactly one table fits,
  or when the Go type names of the file's own messages and enums single one
  out among several; that needs `option go_package` in the descriptor and
  either a table of the binary that fit alone or two such names in the
  file. Other files' types in a table are not compared by name.

## Prior art

Recovering `.proto` definitions from the descriptors that programs embed is a technique
that others worked out and shared long before this plugin existed, and they deserve the
credit for it. This plugin is only a modest, partial and independent helper that brings
part of their approach to Binary Ninja users; the tools below do a great deal that it does
not. Many thanks to their authors:

- [Protod](https://github.com/sysdream/Protod) by Damien Cauquil (Sysdream; MIT license)
  extracts the protobuf metadata compiled into a binary and rebuilds `.proto` files that
  protoc can compile.
- [protobuf-finder](https://github.com/Accenture/protobuf-finder) by Accenture, an IDA Pro
  plugin based on Protod, reconstructs `.proto` files from a binary (its repository states
  no license of its own).
- [protodump](https://github.com/arkadiyt/protodump) by Arkadiy Tetelman dumps every file
  descriptor of a binary as `.proto` files (its repository states no license). His
  article
  [Reverse Engineering Protobuf Definitions From Compiled Binaries](https://arkadiyt.com/2024/03/03/reverse-engineering-protobuf-definitiions-from-compiled-binaries/)
  explains the search that starts from `.proto` file names and backs up to the start of
  each descriptor, which this plugin follows.
- [pbtk](https://github.com/marin-m/pbtk) by marin-m (GNU GPL v3) is a toolkit for reverse
  engineering and fuzzing protobuf-based applications, with extractors for many kinds of
  programs.
- [Protocol Buffers](https://github.com/protocolbuffers/protobuf) by Google (BSD 3-Clause
  license) and its Go implementations
  [protobuf-go](https://github.com/protocolbuffers/protobuf-go) and
  [golang/protobuf](https://github.com/golang/protobuf) (both BSD 3-Clause, The Go Authors)
  define the descriptors, the wire format and the generated code that this plugin reads.

No code from these projects is used; this implementation follows the public
`descriptor.proto` and protobuf wire format documentation, and the generated-code layouts
it recognizes were checked against what protoc and protoc-gen-go produce for the test
`.proto` files. This plugin is not affiliated with or endorsed by any of these projects,
their authors, Sysdream, Accenture or Google.

## Development

The core in `proto_recover/core/` uses only the Python standard library. The
tests replace Binary Ninja with a stub of its Python API
(`tests/fake_binaryninja`), so no Binary Ninja installation is needed:

```
python -m pip install pytest
python -m pytest tests/
```

The test data (`tests/data`, see `tests/data/PROVENANCE.md`) holds only the test
`.proto` files written for this repository and what public tools produced from them: the
descriptors as protoc 36.2 (C++ and descriptor sets) and protoc-gen-go 1.36.12 serialize
them, a clang object file, two CPython modules and the expected `.proto` output, which was
checked by compiling it back with protoc. The C++, MinGW and Go binaries the tests analyze
are synthetic: `tests/synthbin.py` builds them in memory around those descriptors, laid out
the way the protobuf code generators and their toolchains lay out the data the analysis
reads. Tests that need something outside the repository are skipped unless an environment
variable turns them on:

| Variable | Effect |
|---|---|
| `PROTO_RECOVER_PROTOC` | Path of a `protoc` executable: compiles the recovered files of every fixture and compares the descriptors protoc builds. |
| `PROTO_RECOVER_PROTOC_INCLUDE` | protoc's include directory for that test (default: `include` next to the directory that holds `protoc`). |
| `PROTO_RECOVER_SAMPLES` | A directory: analyzes every binary below it. |
| `PROTO_RECOVER_REAL_BINARIES` | `1`: also analyzes programs commonly installed on developer machines (Docker Desktop's tools). |
| `PROTO_RECOVER_PERF` | `1`: also checks the time bounds of the hostile-input and fuzz tests (off by default because shared CI runners are slow; the work caps are checked by counts either way). |
| `BN_PYTHON_API` | Binary Ninja's `python` directory: the API conformance test compares the stub with its sources (the usual install locations are tried without it). |

## License

Third-party material and credits, with thanks:

- The descriptor schema tables in `proto_recover/core/schema.py` repeat the message, field
  and enum names and numbers of `google/protobuf/descriptor.proto` and of the feature files
  that ship with protoc (Protocol Buffers, Copyright 2008 Google LLC, BSD 3-Clause
  license), which any reader of descriptors needs; no other code or text of Protocol
  Buffers is included.
- `.github/workflows/release.yml` is the release workflow of
  [Vector35/sample_plugin](https://github.com/Vector35/sample_plugin) (MIT license), copied
  unmodified as its header invites; its notice is in `.github/PROVENANCE.md`.
- The stand-in in `tests/fake_binaryninja/` was written for these tests and contains no code
  of Binary Ninja, but it repeats names, signatures and enumeration values of the Binary
  Ninja Python API ([Vector35/binaryninja-api](https://github.com/Vector35/binaryninja-api),
  MIT license, Copyright (c) 2015-2026 Vector 35 Inc); its notice is in
  `tests/fake_binaryninja/PROVENANCE.md`.
- The test data contains no third-party code or data (`tests/data/PROVENANCE.md`).

MIT, see [LICENSE](LICENSE).
