from __future__ import annotations

import pytest

from proto_recover.core.hints import RUNTIMES, runtime_hints
from proto_recover.core.image import MemoryImage, Region


def image(*chunks: bytes) -> MemoryImage:
    return MemoryImage([Region(0x1000, b"\x00".join(chunks) + b"\x00")])


@pytest.mark.parametrize("runtime, markers", [
    ("protobuf-lite", [b"google/protobuf/message_lite.cc", b"wire_format_lite"]),
    ("nanopb", [b"invalid wire_type", b"parent stream too short"]),
    ("protobuf-c", [b"protobuf_c_message_unpack", b"\xf9\xee\xaa\x28"]),
    ("prost", [b"/prost-0.12.3/src/encoding.rs"]),
    ("swift-protobuf", [b"SwiftProtobuf"]),
    ("objc-protobuf", [b"GPBMessage"]),
    ("pyinstaller", [b"MEI\x0c\x0b\x0a\x0b\x0e"]),
    ("google-protobuf-dotnet", [b"Google.Protobuf.Reflection", b"FromBase64String"]),
])
def test_each_runtime_is_recognized(runtime, markers):
    hints = runtime_hints(image(*markers))
    assert [h.runtime for h in hints] == [runtime]
    assert hints[0].explanation and all(e.isprintable() for e in hints[0].evidence)


def test_thresholds_and_extra_buffers():
    assert runtime_hints(image(b"wire_format_lite")) == []
    assert runtime_hints(image(b"nothing")) == []
    assert [h.runtime for h in runtime_hints(image(b"pb_decode"), [b"pb_encode"])] == ["nanopb"]
    assert "0xf9eeaa28" in runtime_hints(image(b"protobuf-c", b"\xf9\xee\xaa\x28"))[0].evidence


def test_runtime_table_shape():
    for runtime, markers, needed, explanation in RUNTIMES:
        assert markers and 1 <= needed <= len(markers) and explanation.endswith(".")


def test_dotnet_hint_needs_both_markers():
    assert runtime_hints(image(b"Google.Protobuf")) == []
    assert runtime_hints(image(b"FromBase64String")) == []
    [hint] = runtime_hints(image(b"Google.Protobuf", b"FromBase64String"))
    assert hint.runtime == "google-protobuf-dotnet" and hint.evidence == ("Google.Protobuf", "FromBase64String")
    assert "base64" in hint.explanation
