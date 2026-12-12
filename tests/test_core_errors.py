from __future__ import annotations

import types

import pytest

from proto_recover.core import errors
from proto_recover.core.errors import AnalysisCancelled, LimitError, ParseError, cancel_poll


def test_parse_errors_carry_their_message_and_offset():
    error = ParseError("x", 16)
    assert str(error) == "x (at 0x10)" and error.message == "x" and error.offset == 16
    bare = ParseError("no offset")
    assert str(bare) == "no offset" and bare.offset is None


def test_the_error_hierarchy():
    assert issubclass(LimitError, ParseError) and isinstance(LimitError("cap", 1), ParseError)
    assert not issubclass(AnalysisCancelled, ParseError)
    with pytest.raises(ParseError):
        raise LimitError("too many", 3)


def test_the_cancel_poll_asks_at_most_once_per_interval(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(errors, "time", types.SimpleNamespace(monotonic=lambda: clock[0]))
    assert cancel_poll(None) is None
    asked = []
    tick = cancel_poll(lambda: asked.append(clock[0]) or clock[0] >= 1.0, "stopped", interval=0.5)
    tick()
    tick()
    assert asked == []  # not before the interval has passed
    clock[0] = 0.6
    tick()
    tick()
    assert asked == [0.6]
    clock[0] = 1.2
    with pytest.raises(AnalysisCancelled, match="stopped"):
        tick()
