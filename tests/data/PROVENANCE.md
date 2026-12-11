# Test data provenance

Everything here was built for this project from the `.proto` sources in
`protos/` (written for these tests, MIT like the rest of the repository) with
public toolchains. Nothing was taken from another program.

## Sources and descriptor set

- `protos/`: the fixture files. They cover proto2 (required/optional/repeated,
  defaults of every type, groups, extensions and extension ranges, a
  MessageSet, custom options of every kind, `import public`), proto3 (proto3
  `optional`, maps, oneofs, imports of well-known types, a nested message
  that shadows a top-level one), edition 2023 (file, message, field and enum
  features, `features.(pb.cpp)`), edition 2024 (`export`/`local`,
  `import option`), a 10-byte file name (`ten1.proto`) and a file name longer
  than 127 bytes.
- `fixtures.binpb`: `protoc --descriptor_set_out` (protoc 36.2, no source
  info, no imports) of the nine files. SHA-256
  `7afd74622ba05ac5c90610b721ab461f90cf422e18563deea7fe7c61e322b703`.
- `golden/` and `golden_qualified/`: the `.proto` text this plugin prints for
  those descriptors (short and fully-qualified type names). Before they were
  bundled, each set was compiled with protoc 36.2 (`protoc -I. -I<protoc
  include> --descriptor_set_out=...`) and every rebuilt descriptor was
  byte-identical to the original; the same check also passed for protoc's own
  `descriptor.proto`, `cpp_features.proto`, `any.proto`, `empty.proto` and
  `timestamp.proto`. `tests/test_protoc_roundtrip.py` repeats the check when
  `PROTO_RECOVER_PROTOC` names a protoc executable.

## Binaries

Each `*.gz` holds one binary in which every byte the analysis does not need
was set to zero in place (machine code, Go's pclntab and type links, unwind
and debug data, unrelated read-only data), so file offsets, headers,
sections, relocations and symbols are what the toolchain produced and the
files compress to a few kilobytes. For the Go binaries only the descriptor
bytes, the goTypes arrays and slice headers, the first 64 bytes of each type
descriptor goTypes points at and the gzip stream were kept of the data.
`fixtures.json` records, per binary, the SHA-256 and size of the original and
of the reduced file, every descriptor the analysis finds (address, size,
method, flavor, label) and where the original symbol table puts the C++
descriptor tables and default instances and the Go goTypes slices (the tests
check the analysis against those addresses with the symbols removed).

| File | Built with |
|---|---|
| `cpp_protobuf36_x86_64.elf.gz` | protoc 36.2 `--cpp_out` for all nine files, compiled with g++ 15.2 `-O2` (PIE) and linked against the protobuf 36.2 C++ runtime built from the release sources (shared, Abseil 20260107). |
| `cpp_protobuf321_x86_64.elf.gz` | protoc and runtime 3.21.12 (Ubuntu 26.04 packages) for the proto2/proto3 files, g++ 15.2 `-O2`. |
| `mingw_mimic_x86_64.exe.gz` | MinGW-w64 g++ 13 `-O2` (static libgcc/libstdc++) of a C++ file that lays out protoc 36.2's descriptor bytes of `p3.proto` and `ten1.proto` like generated code does on Windows (no `protodesc_cold` section): the NUL-terminated `descriptor_table_protodef_*` arrays, the 64-bit `DescriptorTable` layout of protobuf 22-36 and one constant-initialized object per message (nested messages first, map entries included) with a real vtable and RTTI. |
| `clang_mimic_arm64_macho.o.gz` | clang 21 `-target arm64-apple-macos11 -O2 -c` of a C file holding protoc 36.2's descriptor of `p2.proto` (a Mach-O object). |
| `go_protobuf_v1.36.12_x86_64.elf.gz` | protoc 36.2 with protoc-gen-go v1.36.12 (google.golang.org/protobuf) for every file except `p2.proto` (protoc-gen-go rejects MessageSets) plus `google/protobuf/cpp_features.proto`, built with Go 1.26.8 (`-trimpath`). It also embeds protobuf-go's `descriptor.proto`, `any.proto`, `empty.proto` and `timestamp.proto` descriptors. |
| `go_golang_protobuf_v1.3.5_x86_64.elf.gz` | protoc 36.2 with protoc-gen-go from github.com/golang/protobuf v1.3.5 for `legacy.proto` (a gzipped `fileDescriptor_e536998f61b2aaca`), built with Go 1.26.8. |
| `python_p3_pb2.pyc.gz` | `protoc --python_out` (36.2) for `p3.proto`, compiled by CPython 3.14 `py_compile` (the descriptor is a marshal `bytes` constant). |
| `python_p2_pb2_pyz_entry.zlib.gz` | the code object of `p2_pb2` compiled the same way, zlib-compressed as a PyInstaller archive entry stores it. |

## Third-party notices

The binaries contain code and data generated or compiled from the following
projects, each distributed under the 3-clause BSD license reproduced below
with its copyright line:

- Protocol Buffers (protoc, the C++ runtime headers, the descriptors of
  `google/protobuf/*.proto`): Copyright 2008 Google Inc. All rights reserved.
- protobuf-go (google.golang.org/protobuf): Copyright (c) 2018 The Go Authors.
  All rights reserved.
- golang/protobuf (github.com/golang/protobuf v1.3.5): Copyright 2010 The Go
  Authors. All rights reserved.
- Go (runtime and standard library data in the Go binaries): Copyright 2009
  The Go Authors. All rights reserved.

The MinGW-w64 binary contains libgcc and libstdc++ code, which the GCC
Runtime Library Exception lets compiled programs carry under any terms. The
C++ ELF binaries only name Abseil functions they import from shared libraries.

```
Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

    * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
    * Neither the name of Google Inc. (Google LLC) nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

The protobuf license adds: "Code generated by the Protocol Buffer compiler
is owned by the owner of the input file used when generating it."
