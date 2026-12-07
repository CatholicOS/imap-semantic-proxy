"""Line and literal framing for the IMAP byte stream.

IMAP is line oriented, except that a line ending in a literal marker ``{N}`` (or the
non-synchronizing ``{N+}`` / ``{N-}`` forms, and ``~{N}`` for literal8) is followed by exactly
``N`` bytes of opaque data, after which the line continues. These helpers let the relay move
whole protocol elements without ever interpreting literal data as protocol.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable
from dataclasses import dataclass

__all__ = [
    "LITERAL_TAIL",
    "LineTooLongError",
    "LiteralSpec",
    "command_head",
    "literal_at_end",
    "read_line",
    "read_line_part",
]

# A literal marker is a token of its own: it starts the line or follows a space or "(".
_LITERAL_RE = re.compile(rb"(?:^|(?<=[ (]))~?\{(\d{1,19})([+-]?)\}\r?\n\Z")


# Enough of a line's end to find a literal marker in it, and the character before the marker:
# "~{" + 19 digits + "+}" + CRLF is 25 bytes. A longer tail also keeps the regex's "^"
# alternative from matching at the start of a tail cut out of a longer line.
LITERAL_TAIL = 32


class LineTooLongError(ValueError):
    """Raised when a line exceeds the caller's size limit."""


@dataclass(frozen=True)
class LiteralSpec:
    """A literal announced at the end of a line.

    Attributes:
        size: Number of literal bytes that follow the line.
        synchronizing: ``True`` for ``{N}``, where the sender waits for a ``+`` continuation
            before sending the data; ``False`` for ``{N+}`` and ``{N-}``.
    """

    size: int
    synchronizing: bool


def literal_at_end(line: bytes) -> LiteralSpec | None:
    """Return the literal announced at the end of ``line``, if any.

    Args:
        line: A complete line including its terminating newline.

    Returns:
        The literal's size and kind, or ``None`` if the line does not end in a literal marker.
    """
    m = _LITERAL_RE.search(line)
    if m is None:
        return None
    return LiteralSpec(size=int(m.group(1)), synchronizing=m.group(2) == b"")


async def read_line(
    reader: asyncio.StreamReader,
    max_len: int | None = None,
    *,
    on_progress: Callable[[], None] | None = None,
) -> bytes:
    """Read one line, up to and including the line feed, of any length.

    Unlike :meth:`asyncio.StreamReader.readline`, lines longer than the reader's buffer limit
    are accumulated rather than rejected (IMAP lines such as ``* SEARCH`` results can be large).

    Args:
        reader: The stream to read from.
        max_len: Optional upper bound on the line length.
        on_progress: Called after each part of the line is read: once per buffer-limit-sized
            part of a long line, and once for the final part.

    Returns:
        The line including its terminator, a partial line if EOF arrived mid-line, or ``b""``
        at EOF.

    Raises:
        LineTooLongError: If the line exceeds ``max_len``.
    """
    parts: list[bytes] = []
    total = 0
    while True:
        part, done = await read_line_part(reader)
        parts.append(part)
        total += len(part)
        if on_progress is not None:
            on_progress()
        if max_len is not None and total > max_len:
            raise LineTooLongError(f"line exceeds {max_len} bytes")
        if done:
            return b"".join(parts)


async def read_line_part(reader: asyncio.StreamReader) -> tuple[bytes, bool]:
    """Read the next part of a line, at most about one buffer limit of it.

    Args:
        reader: The stream to read from.

    Returns:
        ``(part, done)``. ``done`` is ``True`` when ``part`` ends the line: it ends in the line
        feed, or EOF arrived (``part`` is then the partial rest of the line, or ``b""``).
        Otherwise the line continues in the next part.
    """
    try:
        return await reader.readuntil(b"\n"), True
    except asyncio.LimitOverrunError as exc:
        return await reader.readexactly(max(exc.consumed, 1)), False
    except asyncio.IncompleteReadError as exc:
        return exc.partial, True


# tag = 1*<ASTRING-CHAR except "+"> (RFC 3501 section 9)
_TAG = rb"[A-Za-z0-9!#$&',\-./:;<=>?@\[\]^_`|}~]+"
_COMMAND_HEAD_RE = re.compile(rb"^(" + _TAG + rb") ((?:UID )?[A-Z][A-Z0-9-]*)(?=[ \r\n]|\Z)", re.I)


def command_head(line: bytes) -> tuple[str, str] | None:
    """Extract the tag and command name from the first line of a client command.

    Args:
        line: The first line of a command.

    Returns:
        ``(tag, name)`` with the name upper-cased (``"UID SEARCH"`` for UID commands), or
        ``None`` if the line does not look like a tagged command (for example a SASL response
        line or the ``DONE`` that ends IDLE).
    """
    m = _COMMAND_HEAD_RE.match(line)
    if m is None:
        return None
    return m.group(1).decode("ascii"), m.group(2).decode("ascii").upper()
