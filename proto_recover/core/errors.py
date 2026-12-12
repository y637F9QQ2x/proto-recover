"""Exception types raised by the core, and the cancellation poll of long searches."""

from __future__ import annotations

import time
from typing import Callable, Optional

__all__ = ["POLL_INTERVAL", "AnalysisCancelled", "LimitError", "ParseError", "cancel_poll"]

#: Seconds between two questions a time-based poll asks the cancel callback.
POLL_INTERVAL = 0.05


class ParseError(Exception):
    """Malformed, truncated or implausible input.

    This is the only exception the parsers raise for bad *data*; malformed
    input never surfaces as ``IndexError``, ``struct.error``,
    ``UnicodeDecodeError``, ``zlib.error`` or ``RecursionError``.  ``offset``
    is the position (in the parsed buffer or address space) the problem was
    detected at, if known.
    """

    def __init__(self, message: str, offset: Optional[int] = None) -> None:
        self.message = message
        self.offset = offset
        super().__init__(message if offset is None else f"{message} (at {offset:#x})")


class LimitError(ParseError):
    """A hard cap on a count, size or nesting depth was exceeded."""


class AnalysisCancelled(Exception):
    """Raised by long-running analysis when the caller asked it to stop."""


def cancel_poll(should_cancel: Optional[Callable[[], bool]], message: str = "analysis cancelled",
                interval: float = POLL_INTERVAL) -> Optional[Callable[[], None]]:
    """A ``tick`` for a long search: asks ``should_cancel`` at most every ``interval`` seconds.

    The tick raises :class:`AnalysisCancelled` once ``should_cancel`` says
    so; ``None`` when there is no callback to ask.
    """
    if should_cancel is None:
        return None
    due = time.monotonic() + interval

    def tick() -> None:
        nonlocal due
        now = time.monotonic()
        if now >= due:
            due = now + interval
            if should_cancel():
                raise AnalysisCancelled(message)

    return tick
