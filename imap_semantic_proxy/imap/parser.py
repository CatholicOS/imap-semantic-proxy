"""IMAP command parsing, enough to detect the semantic search trigger.

The proxy parses only what it needs. A complete client command, including inline literals, is
tokenized into atoms, strings and parenthesized lists (RFC 3501 section 9). ``SEARCH`` /
``UID SEARCH`` commands are then classified as either a semantic search or a pass-through.

Semantic trigger
    A search key whose string argument starts with ``~``, for example ``TEXT "~papal
    encyclicals"``. Clients often search several fields with the same query
    (``OR SUBJECT "~x" BODY "~x"``), so a ``~`` string anywhere among the search keys (except as
    the ``CHARSET`` argument) triggers. The first such string becomes the query. The other
    criteria are ignored, because semantic results replace keyword matching.

The parser takes complete command bytes and has no stream state. :func:`read_command` collects
one complete command, with its literals, from a stream, so pipelined commands come out one at a
time in order.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass

from imap_semantic_proxy.imap.framing import LineTooLongError, literal_at_end, read_line

__all__ = [
    "Atom",
    "Command",
    "CommandTooLargeError",
    "ParenList",
    "ParseError",
    "PassThrough",
    "SemanticSearch",
    "String",
    "Token",
    "classify_search",
    "parse_command",
    "read_command",
    "render_tokens",
    "to_nonsync_literals",
    "tokenize",
]

SEMANTIC_PREFIX = b"~"


class ParseError(ValueError):
    """Raised when command bytes are not well-formed enough to tokenize."""


class CommandTooLargeError(ValueError):
    """Raised by :func:`read_command` when a command exceeds the size limit."""


@dataclass(frozen=True)
class Atom:
    """A bare atom such as ``SEARCH``, ``1:*`` or ``UTF-8``.

    Attributes:
        value: The atom's bytes.
    """

    value: bytes


@dataclass(frozen=True)
class String:
    """A quoted string or a literal.

    Attributes:
        value: The decoded string contents (quotes and escapes removed).
        literal: ``True`` if it was sent as a literal.
    """

    value: bytes
    literal: bool = False


@dataclass(frozen=True)
class ParenList:
    """A parenthesized list.

    Attributes:
        items: The tokens inside the parentheses.
    """

    items: tuple[Token, ...]


Token = Atom | String | ParenList


@dataclass(frozen=True)
class Command:
    """A tokenized client command.

    Attributes:
        tag: The command tag.
        name: The upper-cased command name, ``"UID SEARCH"`` style for UID commands.
        args: The remaining tokens.
    """

    tag: str
    name: str
    args: tuple[Token, ...]


@dataclass(frozen=True)
class SemanticSearch:
    """A ``SEARCH`` / ``UID SEARCH`` command carrying the semantic trigger.

    Attributes:
        tag: The command tag.
        query: The natural-language query, with the ``~`` and surrounding whitespace removed.
        uid_mode: ``True`` for ``UID SEARCH`` (answer with UIDs), ``False`` for ``SEARCH``
            (answer with sequence numbers).
        fallback: The same command with every ``~`` prefix removed, ready to forward upstream
            if the semantic search fails.
    """

    tag: str
    query: str
    uid_mode: bool
    fallback: bytes


@dataclass(frozen=True)
class PassThrough:
    """A command that should go to upstream.

    Attributes:
        raw: The bytes to forward. They match the client's bytes, except that synchronizing
            literals are sent as ``LITERAL+`` (``{N+}``), because the proxy has already
            answered their continuation requests.
    """

    raw: bytes


# -- tokenizer ------------------------------------------------------------------------------

_LITERAL_HEAD_RE = re.compile(rb"~?\{(\d{1,19})([+-]?)\}\r\n")
_ATOM_STOP = frozenset(b" ()\r\n")


def tokenize(data: bytes) -> list[Token]:
    """Tokenize command bytes, with inline literals, into atoms, strings and lists.

    Atoms may contain bracketed sections, so ``BODY.PEEK[HEADER.FIELDS (FROM)]`` is one atom.

    Args:
        data: Command bytes, optionally ending in CRLF.

    Returns:
        The top-level tokens.

    Raises:
        ParseError: On unbalanced parentheses, an unterminated quoted string, or a truncated
            literal.
    """
    return list(_Tokenizer(data).tokens())


class _Tokenizer:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def tokens(self) -> Iterator[Token]:
        stack: list[list[Token]] = [[]]
        data = self.data
        n = len(data)
        while self.pos < n:
            c = data[self.pos]
            if c in b" \r\n":
                self.pos += 1
            elif c == ord("("):
                stack.append([])
                self.pos += 1
            elif c == ord(")"):
                if len(stack) == 1:
                    raise ParseError("unbalanced ')'")
                items = stack.pop()
                stack[-1].append(ParenList(tuple(items)))
                self.pos += 1
            elif c == ord('"'):
                stack[-1].append(self._quoted())
            elif c == ord("{") or (c == ord("~") and data[self.pos + 1 : self.pos + 2] == b"{"):
                stack[-1].append(self._literal())
            else:
                stack[-1].append(self._atom())
        if len(stack) != 1:
            raise ParseError("unbalanced '('")
        yield from stack[0]

    def _quoted(self) -> String:
        data = self.data
        i = self.pos + 1
        out = bytearray()
        while i < len(data):
            c = data[i]
            if c == ord("\\"):
                if i + 1 >= len(data):
                    break
                out.append(data[i + 1])
                i += 2
            elif c == ord('"'):
                self.pos = i + 1
                return String(bytes(out))
            elif c in b"\r\n":
                break
            else:
                out.append(c)
                i += 1
        raise ParseError("unterminated quoted string")

    def _literal(self) -> String:
        m = _LITERAL_HEAD_RE.match(self.data, self.pos)
        if m is None:
            raise ParseError("malformed literal")
        size = int(m.group(1))
        start = m.end()
        if start + size > len(self.data):
            raise ParseError("truncated literal")
        self.pos = start + size
        return String(self.data[start : start + size], literal=True)

    def _atom(self) -> Atom:
        data = self.data
        i = self.pos
        depth = 0
        while i < len(data):
            c = data[i]
            if c == ord("["):
                depth += 1
            elif c == ord("]") and depth:
                depth -= 1
            elif c in _ATOM_STOP and not depth:
                break
            i += 1
        atom = data[self.pos : i]
        self.pos = i
        return Atom(atom)


def parse_command(data: bytes) -> Command:
    """Parse complete command bytes into tag, name and arguments.

    Args:
        data: One complete command including inline literals.

    Returns:
        The parsed command.

    Raises:
        ParseError: If the command is malformed or lacks a tag and name.
    """
    tokens = tokenize(data)
    if len(tokens) < 2 or not isinstance(tokens[0], Atom) or not isinstance(tokens[1], Atom):
        raise ParseError("missing tag or command name")
    if not (tokens[0].value.isascii() and tokens[1].value.isascii()):
        raise ParseError("non-ASCII tag or command name")
    tag = tokens[0].value.decode("ascii", "replace")
    name = tokens[1].value.decode("ascii", "replace").upper()
    args = tokens[2:]
    if name == "UID":
        if not args or not isinstance(args[0], Atom):
            raise ParseError("UID without command")
        name = "UID " + args[0].value.decode("ascii", "replace").upper()
        args = args[1:]
    return Command(tag=tag, name=name, args=tuple(args))


# -- rendering ------------------------------------------------------------------------------

_QUOTABLE_RE = re.compile(rb"[\x01-\x09\x0b\x0c\x0e-\x7f]*")


def _render_string(value: bytes) -> bytes:
    if _QUOTABLE_RE.fullmatch(value):
        return b'"' + value.replace(b"\\", b"\\\\").replace(b'"', b'\\"') + b'"'
    return b"{%d+}\r\n" % len(value) + value


def render_tokens(tokens: tuple[Token, ...] | list[Token]) -> bytes:
    """Serialize tokens back to wire format.

    Strings that fit in a quoted string are quoted. Others (8-bit, CR/LF) become non-synchronizing
    ``LITERAL+`` literals, which need no continuation round trip.

    Args:
        tokens: The tokens to render.

    Returns:
        Space-separated wire bytes, without a trailing CRLF.
    """
    parts: list[bytes] = []
    for tok in tokens:
        if isinstance(tok, Atom):
            parts.append(tok.value)
        elif isinstance(tok, String):
            parts.append(_render_string(tok.value))
        else:
            parts.append(b"(" + render_tokens(tok.items) + b")")
    return b" ".join(parts)


def to_nonsync_literals(data: bytes) -> bytes:
    """Rewrite every synchronizing literal marker ``{N}`` in a command as ``{N+}``.

    Literal contents and all other bytes are left exactly as they are.

    Args:
        data: One complete command including inline literals.

    Returns:
        The rewritten command.
    """
    out = bytearray()
    pos = 0
    while pos < len(data):
        end = data.find(b"\n", pos)
        end = len(data) if end < 0 else end + 1
        line = data[pos:end]
        literal = literal_at_end(line)
        if literal is None:
            out += line
            pos = end
            continue
        if literal.synchronizing:
            brace = line.rindex(b"}")
            line = line[:brace] + b"+" + line[brace:]
        out += line + data[end : end + literal.size]
        pos = end + literal.size
    return bytes(out)


# -- SEARCH classification ------------------------------------------------------------------


def classify_search(data: bytes) -> SemanticSearch | PassThrough:
    """Decide whether a complete ``SEARCH`` / ``UID SEARCH`` command is a semantic search.

    Args:
        data: One complete command, including inline literals and the final CRLF.

    Returns:
        :class:`SemanticSearch` if the command carries a usable ``~`` query, otherwise
        :class:`PassThrough`. A malformed command passes through unchanged, so Dovecot reports
        the error. ``SEARCH RETURN (...)`` (ESEARCH, RFC 4731) always passes through, but with
        ``~`` prefixes stripped so the client still gets keyword results.
    """
    try:
        cmd = parse_command(data)
    except ParseError:
        return PassThrough(to_nonsync_literals(data))
    if cmd.name not in ("SEARCH", "UID SEARCH"):
        return PassThrough(to_nonsync_literals(data))

    query: bytes | None = None
    has_return = False
    skip_next = False
    for i, tok in enumerate(cmd.args):
        if skip_next:
            skip_next = False
            continue
        if isinstance(tok, Atom) and tok.value.upper() == b"CHARSET":
            skip_next = True
            continue
        if i == 0 and isinstance(tok, Atom) and tok.value.upper() == b"RETURN":
            has_return = True
            skip_next = True  # the RETURN option list
            continue
        found = _first_trigger(tok)
        if found is not None:
            query = found
            break

    if query is None:
        return PassThrough(to_nonsync_literals(data))
    fallback = _render_command(cmd, _strip_triggers(cmd.args))
    text = query[len(SEMANTIC_PREFIX) :].decode("utf-8", "replace").strip()
    if has_return or not text:
        return PassThrough(fallback)
    return SemanticSearch(
        tag=cmd.tag, query=text, uid_mode=cmd.name == "UID SEARCH", fallback=fallback
    )


def _string_value(tok: Token) -> bytes | None:
    if isinstance(tok, String):
        return tok.value
    if isinstance(tok, Atom):
        return tok.value
    return None


def _first_trigger(tok: Token) -> bytes | None:
    if isinstance(tok, ParenList):
        for item in tok.items:
            found = _first_trigger(item)
            if found is not None:
                return found
        return None
    value = _string_value(tok)
    if value is not None and value.startswith(SEMANTIC_PREFIX) and not value.startswith(b"~{"):
        return value
    return None


def _strip_triggers(tokens: tuple[Token, ...]) -> tuple[Token, ...]:
    out: list[Token] = []
    after_charset = False
    for tok in tokens:
        if after_charset:
            out.append(tok)
            after_charset = False
            continue
        if isinstance(tok, Atom) and tok.value.upper() == b"CHARSET":
            after_charset = True
            out.append(tok)
            continue
        out.append(_strip_one(tok))
    return tuple(out)


def _strip_one(tok: Token) -> Token:
    if isinstance(tok, ParenList):
        return ParenList(tuple(_strip_one(t) for t in tok.items))
    value = _string_value(tok)
    if value is None or not value.startswith(SEMANTIC_PREFIX) or value.startswith(b"~{"):
        return tok
    stripped = value[len(SEMANTIC_PREFIX) :].lstrip()
    if isinstance(tok, Atom) and stripped and not any(c in _ATOM_STOP for c in stripped):
        return Atom(stripped)
    return String(stripped)


def _render_command(cmd: Command, args: tuple[Token, ...]) -> bytes:
    head = cmd.tag.encode("ascii") + b" " + cmd.name.encode("ascii")
    body = render_tokens(args)
    return head + (b" " + body if body else b"") + b"\r\n"


# -- stream reading -------------------------------------------------------------------------


async def read_command(
    reader: asyncio.StreamReader,
    first_line: bytes,
    *,
    on_continuation: Callable[[], Awaitable[None]],
    max_size: int = 1024 * 1024,
) -> bytes:
    """Read the rest of a command whose first line has already been read.

    For each synchronizing literal, ``on_continuation`` is awaited before the literal is read.
    It must send the ``+`` continuation request that the client waits for. Bytes after the
    command's final line stay in the reader, so pipelined commands are read one at a time.

    Args:
        reader: The client stream.
        first_line: The command's first line, including CRLF.
        on_continuation: Called before each synchronizing literal is read.
        max_size: Upper bound on the complete command size.

    Returns:
        The complete command bytes, literals inline.

    Raises:
        CommandTooLargeError: If the command would exceed ``max_size``. No continuation is sent
            for the oversized literal.
        asyncio.IncompleteReadError: If the stream ends mid-command, including partway through
            a line.
    """
    buf = bytearray(first_line)
    line = first_line
    while (literal := literal_at_end(line)) is not None:
        if len(buf) + literal.size > max_size:
            raise CommandTooLargeError(f"command exceeds {max_size} bytes")
        if literal.synchronizing:
            await on_continuation()
        buf += await reader.readexactly(literal.size)
        try:
            line = await read_line(reader, max_size - len(buf))
        except LineTooLongError:
            raise CommandTooLargeError(f"command exceeds {max_size} bytes") from None
        buf += line
        if not line.endswith(b"\n"):
            raise asyncio.IncompleteReadError(bytes(buf), None)
    return bytes(buf)
