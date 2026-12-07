"""IMAP command parsing, enough to detect the semantic search trigger.

The proxy parses only what it needs. A complete client command, including inline literals, is
tokenized into atoms, strings and parenthesized lists (RFC 3501 section 9). ``SEARCH`` /
``UID SEARCH`` commands are then classified as either a semantic search or a pass-through.

Semantic trigger
    A text search key whose string argument starts with ``~``, for example ``TEXT "~papal
    encyclicals"``. Clients often search several fields with the same query
    (``OR SUBJECT "~x" BODY "~x"``), so the ``~`` counts in the string operand of any text key
    (``TEXT``, ``BODY``, ``SUBJECT``, ``FROM``, ``TO``, ``CC``, ``BCC``, and the value of
    ``HEADER``). Other operands, such as ``KEYWORD`` flags or the ``CHARSET`` name, never
    trigger. The first such string becomes the query. The other criteria are ignored, because
    semantic results replace keyword matching.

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

_LITERAL_CHUNK = 64 * 1024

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
        charset: The command's ``CHARSET`` argument in wire form, or ``b""`` if it has none.
        filters: The command's other search criteria in wire form (``b""`` if none). Matches
            must satisfy them as well as the semantic query.
    """

    tag: str
    query: str
    uid_mode: bool
    fallback: bytes
    charset: bytes = b""
    filters: bytes = b""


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
# Atoms that may carry a bracketed section, which can itself contain spaces and parentheses:
# ``BODY.PEEK[HEADER.FIELDS (FROM TO)]``. A ``[`` in any other atom is an ordinary character.
_SECTION_ATOM_RE = re.compile(rb"(?:BODY|BINARY)(?:\.PEEK|\.SIZE)?", re.IGNORECASE)
# Deeper parenthesis nesting is refused, which bounds recursion in rendering and the search walk.
MAX_NESTING = 64


def tokenize(data: bytes) -> list[Token]:
    """Tokenize command bytes, with inline literals, into atoms, strings and lists.

    Atoms may contain bracketed sections, so ``BODY.PEEK[HEADER.FIELDS (FROM)]`` is one atom.

    Args:
        data: Command bytes, optionally ending in CRLF.

    Returns:
        The top-level tokens.

    Raises:
        ParseError: On unbalanced or too deeply nested parentheses, an unterminated quoted
            string, or a truncated literal.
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
                if len(stack) > MAX_NESTING:
                    raise ParseError("parentheses nested too deeply")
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
            elif c == ord("{") or (
                c == ord("~") and _LITERAL_HEAD_RE.match(data, self.pos) is not None
            ):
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
            if c == ord("[") and (depth or _SECTION_ATOM_RE.fullmatch(data, self.pos, i)):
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
        ``~`` prefixes stripped so the client still gets keyword results. So does a query that
        cannot be decoded with the command's ``CHARSET``.
    """
    try:
        cmd = parse_command(data)
    except ParseError:
        return PassThrough(to_nonsync_literals(data))
    if cmd.name not in ("SEARCH", "UID SEARCH"):
        return PassThrough(to_nonsync_literals(data))

    args = cmd.args
    start = 0
    has_return = False
    if args and isinstance(args[0], Atom) and args[0].value.upper() == b"RETURN":
        has_return = True
        start = 2
    charset: str | None = None
    if (
        len(args) > start + 1
        and isinstance(args[start], Atom)
        and args[start].value.upper() == b"CHARSET"
    ):
        name = _string_value(args[start + 1])
        charset = name.decode("ascii", "replace") if name is not None else ""
        start += 2

    triggers = [
        tok
        for tok in _text_operands(args[start:])
        if (value := _string_value(tok)) is not None and value.startswith(SEMANTIC_PREFIX)
    ]
    if not triggers:
        return PassThrough(to_nonsync_literals(data))
    strip = {id(tok) for tok in triggers}
    fallback = _render_command(cmd, args[:start] + tuple(_strip(t, strip) for t in args[start:]))
    split = _split_semantic(args[start:], {id(tok) for tok in triggers})
    if split is None:
        return PassThrough(fallback)
    trigger, filters = split
    raw = _string_value(trigger)
    assert raw is not None
    try:
        # str.decode accepts text encodings only (not codecs such as base64 or zlib).
        text = raw[len(SEMANTIC_PREFIX) :].decode(charset or "utf-8").strip()
    except (LookupError, UnicodeError):  # some codecs (idna) raise plain UnicodeError
        return PassThrough(fallback)
    if has_return or not text:
        return PassThrough(fallback)
    return SemanticSearch(
        tag=cmd.tag,
        query=text,
        uid_mode=cmd.name == "UID SEARCH",
        fallback=fallback,
        charset=render_tokens(args[start - 1 : start]) if charset is not None else b"",
        filters=render_tokens(filters),
    )


# Search keys (RFC 3501 section 6.4.4, plus common extensions) by the operands they take.
_NO_OPERAND_KEYS = frozenset(
    b"ALL ANSWERED DELETED DRAFT FLAGGED NEW OLD RECENT SEEN UNANSWERED UNDELETED UNDRAFT"
    b" UNFLAGGED UNSEEN NOT OR".split()
)
_TEXT_KEYS = frozenset(b"BCC BODY CC FROM SUBJECT TEXT TO".split())
_OTHER_ONE_OPERAND_KEYS = frozenset(
    b"BEFORE ON SINCE SENTBEFORE SENTON SENTSINCE LARGER SMALLER UID KEYWORD UNKEYWORD"
    b" OLDER YOUNGER EMAILID THREADID".split()
)
_SEQUENCE_SET_RE = re.compile(rb"[0-9:*,$]+")
# 1*ASTRING-CHAR: ATOM-CHAR or "]" (RFC 3501 section 9). Anything else must be quoted.
_ASTRING_ATOM_RE = re.compile(rb'[^(){ %*"\\\x00-\x1f\x7f-\xff]+')


def _text_operands(tokens: tuple[Token, ...]) -> Iterator[Token]:
    """Yield the string operands of text search keys, in order.

    ``NOT`` and ``OR`` only prefix the keys that follow them, so the walk is linear within
    each parenthesized group. It stops at a key it does not know, because the number of
    operands that key takes is unknown.
    """
    stack: list[Iterator[Token]] = [iter(tokens)]
    while stack:
        tok = next(stack[-1], None)
        if tok is None:
            stack.pop()
            continue
        if isinstance(tok, ParenList):
            stack.append(iter(tok.items))
            continue
        key = tok.value.upper() if isinstance(tok, Atom) else None
        if key is None:
            return
        if key in _NO_OPERAND_KEYS or _SEQUENCE_SET_RE.fullmatch(key):
            continue
        if key in _TEXT_KEYS or key in _OTHER_ONE_OPERAND_KEYS:
            operand = next(stack[-1], None)
            if operand is None:
                return
            if key in _TEXT_KEYS:
                yield operand
            continue
        if key == b"HEADER":
            if next(stack[-1], None) is None:  # the field name
                return
            operand = next(stack[-1], None)
            if operand is None:
                return
            yield operand
            continue
        return


@dataclass(frozen=True)
class _Criterion:
    """What :func:`_criterion` learned about one search key and its operands."""

    semantic: bool  # a ``~`` trigger, or an OR / parenthesized tree of triggers, one query
    triggered: bool  # contains a ``~`` trigger somewhere
    first: Token | None  # the first trigger operand, if ``semantic``


_MAX_CRITERION_DEPTH = MAX_NESTING


def _criterion(
    tokens: tuple[Token, ...], i: int, triggers: set[int], depth: int = 0
) -> tuple[_Criterion, int] | None:
    """Parse the search key at ``tokens[i]``. Returns it and the index after it, or ``None``.

    ``None`` means the key is unknown or malformed, or nests too deeply.
    """
    if i >= len(tokens) or depth > _MAX_CRITERION_DEPTH:
        return None
    tok = tokens[i]
    if isinstance(tok, ParenList):
        parts: list[_Criterion] = []
        j = 0
        while j < len(tok.items):
            parsed = _criterion(tok.items, j, triggers, depth + 1)
            if parsed is None:
                return None
            part, j = parsed
            parts.append(part)
        if len(parts) == 1:
            return parts[0], i + 1
        return _Criterion(False, any(p.triggered for p in parts), None), i + 1
    if not isinstance(tok, Atom):
        return None
    key = tok.value.upper()
    if key == b"NOT":
        parsed = _criterion(tokens, i + 1, triggers, depth + 1)
        if parsed is None:
            return None
        inner, j = parsed
        return _Criterion(False, inner.triggered, None), j
    if key == b"OR":
        left = _criterion(tokens, i + 1, triggers, depth + 1)
        if left is None:
            return None
        right = _criterion(tokens, left[1], triggers, depth + 1)
        if right is None:
            return None
        a, b = left[0], right[0]
        # The same query over several fields; different queries cannot be answered as one.
        semantic = (
            a.semantic
            and b.semantic
            and a.first is not None
            and b.first is not None
            and _string_value(a.first) == _string_value(b.first)
        )
        return _Criterion(semantic, a.triggered or b.triggered, a.first if semantic else None), (
            right[1]
        )
    if key in _NO_OPERAND_KEYS or _SEQUENCE_SET_RE.fullmatch(key):
        return _Criterion(False, False, None), i + 1
    operand_at = i + 2 if key == b"HEADER" else i + 1
    if operand_at >= len(tokens):
        return None
    if key in _TEXT_KEYS or key == b"HEADER":
        operand = tokens[operand_at]
        hit = id(operand) in triggers
        return _Criterion(hit, hit, operand if hit else None), operand_at + 1
    if key in _OTHER_ONE_OPERAND_KEYS:
        return _Criterion(False, False, None), operand_at + 1
    return None


def _split_semantic(
    tokens: tuple[Token, ...], triggers: set[int]
) -> tuple[Token, tuple[Token, ...]] | None:
    """Split search criteria into the semantic query and the criteria that filter it.

    The criteria are ANDed together. Exactly one of them must be semantic: a ``~`` trigger,
    or an OR / parenthesized tree of nothing but triggers that all carry the same query (one
    query over several fields). The others become filters, and must not contain a trigger
    themselves.

    Returns:
        The first trigger operand and the filter tokens, or ``None`` if the command must be
        answered by keyword search instead (a trigger under ``NOT`` or ORed with an ordinary
        key, several semantic criteria, or a key whose operands are unknown).
    """
    semantic: Token | None = None
    filters: list[Token] = []
    i = 0
    while i < len(tokens):
        parsed = _criterion(tokens, i, triggers)
        if parsed is None:
            return None
        crit, j = parsed
        if crit.semantic:
            if semantic is not None:
                return None
            semantic = crit.first
        elif crit.triggered:
            return None
        else:
            filters.extend(tokens[i:j])
        i = j
    if semantic is None:
        return None
    return semantic, tuple(filters)


def _string_value(tok: Token) -> bytes | None:
    if isinstance(tok, String):
        return tok.value
    if isinstance(tok, Atom):
        return tok.value
    return None


def _strip(tok: Token, strip: set[int]) -> Token:
    """Remove the ``~`` from the tokens in ``strip`` (by identity), keeping everything else."""
    if isinstance(tok, ParenList):
        return ParenList(tuple(_strip(t, strip) for t in tok.items))
    if id(tok) not in strip:
        return tok
    value = _string_value(tok)
    assert value is not None
    stripped = value[len(SEMANTIC_PREFIX) :]
    if isinstance(tok, Atom) and _ASTRING_ATOM_RE.fullmatch(stripped):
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
    on_progress: Callable[[], None] | None = None,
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
        on_progress: Called as each part of a literal or of a following line arrives, so a
            slow but active upload can count as activity.

    Returns:
        The complete command bytes, literals inline.

    Raises:
        CommandTooLargeError: If the command would exceed ``max_size``. No continuation is sent
            for the oversized literal.
        asyncio.IncompleteReadError: If the stream ends mid-command, including partway through
            a line.
    """
    if len(first_line) > max_size:
        raise CommandTooLargeError(f"command exceeds {max_size} bytes")
    buf = bytearray(first_line)
    line = first_line
    while (literal := literal_at_end(line)) is not None:
        if len(buf) + literal.size > max_size:
            raise CommandTooLargeError(f"command exceeds {max_size} bytes")
        if literal.synchronizing:
            await on_continuation()
        remaining = literal.size
        while remaining:
            chunk = await reader.read(min(remaining, _LITERAL_CHUNK))
            if not chunk:
                raise asyncio.IncompleteReadError(bytes(buf), None)
            buf += chunk
            remaining -= len(chunk)
            if on_progress is not None:
                on_progress()
        try:
            line = await read_line(reader, max_size - len(buf), on_progress=on_progress)
        except LineTooLongError:
            raise CommandTooLargeError(f"command exceeds {max_size} bytes") from None
        buf += line
        if not line.endswith(b"\n"):
            raise asyncio.IncompleteReadError(bytes(buf), None)
    return bytes(buf)
