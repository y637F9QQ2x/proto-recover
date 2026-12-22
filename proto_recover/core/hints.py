"""Why a binary that uses protobuf may have no descriptors to recover: runtime fingerprints.

Several protobuf runtimes never embed serialized ``FileDescriptorProto``
blobs: the C++ lite runtime (``optimize_for = LITE_RUNTIME``), nanopb,
protobuf-c, Rust's prost and Swift/Objective-C generated code; C#
(Google.Protobuf) code keeps them as base64 text the search cannot read.
When the search finds nothing, these fingerprints let the report say which
one is present instead of failing silently.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterable, List, Optional, Sequence, Tuple

from .image import MemoryImage, find

__all__ = ["Hint", "RUNTIMES", "runtime_hints"]


@dataclass(frozen=True)
class Hint:
    runtime: str
    evidence: Tuple[str, ...]
    explanation: str


#: (runtime, markers, how many must occur, explanation).
RUNTIMES: Tuple[Tuple[str, Tuple[bytes, ...], int, str], ...] = (
    ("protobuf-lite", (b"google/protobuf/message_lite", b"N6google8protobuf11MessageLiteE", b"wire_format_lite",
                       b"generated_message_tctable_lite", b"MessageLite"), 2,
     "The C++ lite runtime (optimize_for = LITE_RUNTIME, or libprotobuf-lite) does not embed descriptors; the "
     "message type names may still be present as strings (MessageLite::GetTypeName)."),
    ("nanopb", (b"parent stream too short", b"invalid wire_type", b"end-of-stream", b"array overflow",
                b"wrong size for fixed count field", b"invalid field descriptor", b"pb_decode", b"pb_encode"), 2,
     "nanopb compiles messages into C structs and pb_msgdesc_t field tables instead of descriptors; field numbers "
     "and types are in those tables."),
    ("protobuf-c", (b"protobuf-c", b"protobuf_c_message_unpack", b"\xf9\xee\xaa\x28", b"\x28\xaa\xee\xf9"), 2,
     "protobuf-c compiles descriptors into ProtobufCMessageDescriptor structures (magic 0x28aaeef9), not "
     "serialized FileDescriptorProto blobs."),
    ("prost", (b"prost::", b"/prost-", b"prost-types", b"failed to decode Protobuf message"), 1,
     "Rust prost generates plain structs and does not embed descriptors unless the build adds a file descriptor "
     "set (prost-reflect)."),
    ("swift-protobuf", (b"SwiftProtobuf", b"_protobuf_nameMap"), 1,
     "Swift protobuf code keeps field names in _NameMap tables, not descriptors."),
    ("objc-protobuf", (b"GPBMessage", b"GPBDescriptor"), 1,
     "Objective-C protobuf code describes messages with GPBMessageDescription structures, not descriptors."),
    ("google-protobuf-dotnet", (b"Google.Protobuf", b"FromBase64String"), 2,
     "C# Google.Protobuf code embeds each descriptor as base64 text in the assembly's user strings (UTF-16) and "
     "decodes it with Convert.FromBase64String at run time; that text is not searched."),
    ("pyinstaller", (b"MEI\x0c\x0b\x0a\x0b\x0e", b"PyInstaller", b"pyi-runtime-tmpdir"), 1,
     "A PyInstaller bundle keeps compiled *_pb2 modules zlib-compressed; descriptors are found only while the "
     "compressed-stream search is enabled."),
)


def _label(marker: bytes) -> str:
    text = marker.decode("latin-1")
    return text if text.isascii() and text.isprintable() else "0x" + marker.hex()


def _present(regions: Sequence[bytes], marker: bytes, tick: Optional[Callable[[], None]] = None) -> bool:
    return any(find(data, marker, tick=tick) >= 0 for data in regions)


def runtime_hints(image: MemoryImage, extra: Iterable[bytes] = (), *,
                  tick: Optional[Callable[[], None]] = None) -> List[Hint]:
    """The runtimes whose fingerprints occur in ``image`` (and ``extra`` buffers such as symbol names).

    ``tick`` is called between search windows (a cancellation poll that may raise).
    """
    buffers = [region.data for region in image.regions] + list(extra)
    hints = []
    for runtime, markers, needed, explanation in RUNTIMES:
        found = tuple(_label(m) for m in markers if _present(buffers, m, tick))
        if len(found) >= needed:
            hints.append(Hint(runtime, found, explanation))
    return hints
