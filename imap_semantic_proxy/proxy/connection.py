"""Per-connection state and the bidirectional relay between client and upstream.

Both directions are relayed one protocol element at a time: a line, plus any literal data it
announces, is forwarded unchanged. Framing does not change the bytes on the wire. It gives the
proxy safe points where it can answer a command itself (STARTTLS, semantic SEARCH) or rewrite a
response line (capability lists) without splitting another response. Long upstream data lines
(``* SEARCH``, ``* FETCH`` ...) are streamed in parts, so memory does not grow with them; only
lines the proxy must inspect whole are read whole, up to a fixed limit.

Semantic search
    A ``SEARCH`` / ``UID SEARCH`` whose search key starts with ``~`` is answered by the proxy
    and never forwarded as is:

    1. Wait until Dovecot has completed every earlier pipelined command, so the session state
       (user, selected mailbox) reflects them and responses stay in order.
    2. Ask the semantic API for the user's best matches and keep those in the selected mailbox.
    3. Send Dovecot a proxy-internal ``[UID] SEARCH UID <set>``. Dovecot turns the UIDs into
       sequence numbers (or drops expunged UIDs for ``UID SEARCH``). The ``* SEARCH`` reply is
       diverted to the proxy, not the client.
    4. Send the client ``* SEARCH ...`` and a tagged ``OK``.

    If anything fails (API error or timeout, nobody logged in, no mailbox selected, Dovecot not
    answering), the command goes to Dovecot with the ``~`` removed. The client gets ordinary
    keyword results and never sees an error caused by the semantic path.
"""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import logging
import re
import ssl
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import NoReturn

from imap_semantic_proxy.config import Config
from imap_semantic_proxy.imap.capability import CapabilityPolicy, rewrite_capabilities
from imap_semantic_proxy.imap.framing import (
    LITERAL_TAIL,
    command_head,
    literal_at_end,
    read_line,
    read_line_part,
)
from imap_semantic_proxy.imap.parser import (
    CommandTooLargeError,
    ParseError,
    PassThrough,
    SemanticSearch,
    classify_search,
    parse_command,
    read_command,
)
from imap_semantic_proxy.imap.response import continuation, search_response, tagged
from imap_semantic_proxy.imap.state import TRACKED_COMMANDS, SessionState
from imap_semantic_proxy.monitoring.metrics import Metrics
from imap_semantic_proxy.proxy.tls import upgrade_to_tls
from imap_semantic_proxy.semantic.client import (
    SemanticClient,
    SemanticSearchError,
    SemanticTimeoutError,
)
from imap_semantic_proxy.semantic.mapper import (
    build_resolve_command,
    parse_search_response,
    uids_for_mailbox,
)

__all__ = ["Connection", "Endpoint"]

logger = logging.getLogger(__name__)

_CHUNK_SIZE = 64 * 1024
_CLOSE_TIMEOUT_S = 5.0
_MAX_CLIENT_LINE = 1024 * 1024
_MAX_CAPTURE = 64 * 1024  # largest tracked command (LOGIN, SELECT, ...) kept for parsing
_CONTINUATION_COMMANDS = frozenset({"AUTHENTICATE", "IDLE"})
_SEARCH_COMMANDS = frozenset({"SEARCH", "UID SEARCH"})
_MAX_SEARCH_COMMAND = 1024 * 1024
# Largest upstream response line the proxy reads whole (see _needs_whole_line). Tagged
# completions echo the client's tag, which can be nearly as long as a client line.
_MAX_WHOLE_RESPONSE_LINE = 2 * _MAX_CLIENT_LINE
_ids = itertools.count(1)

# Status responses whose free-form text may legally contain ``{N}`` but that cannot
# carry a literal continuation.  We skip literal detection on these lines to avoid
# misframing human-readable status text as a literal announcement.
_STATUS_RESPONSE_RE = re.compile(
    rb"^\*\s+(?:OK|NO|BAD|BYE|PREAUTH)\b"
    rb"|^[A-Za-z0-9!#$&',\-./:;<=>?@\[\]^_`|}~]+\s+(?:OK|NO|BAD)\b",
    re.IGNORECASE,
)

_PREAUTH_RE = re.compile(rb"^\*\s+PREAUTH\b", re.IGNORECASE)

# The response name of an untagged response, after an optional number ("* 3 FETCH ...").
_UNTAGGED_NAME_RE = re.compile(rb"^\* (?:\d+ )?([A-Za-z][A-Za-z0-9.-]*)(?=[ (\r\n])")
# Untagged responses read whole: status responses (state tracking, [CAPABILITY] codes) and
# capability lists (rewritten).
_WHOLE_UNTAGGED = frozenset({b"OK", b"NO", b"BAD", b"BYE", b"PREAUTH", b"CAPABILITY"})


def _untagged_name(line: bytes) -> bytes | None:
    m = _UNTAGGED_NAME_RE.match(line)
    return m.group(1).upper() if m is not None else None


class _ResponseTooLongError(Exception):
    """Internal: an upstream line the proxy must read whole exceeds its limit."""


@dataclass
class Endpoint:
    """One side of a proxied session.

    Attributes:
        reader: Stream to read bytes from this peer.
        writer: Stream to write bytes to this peer.
    """

    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter


@dataclass
class _Activity:
    """Tracks the idle deadline shared by both relay directions."""

    timeout: asyncio.Timeout | None = None
    idle_s: float = 0.0
    bytes_in: int = 0
    bytes_out: int = 0

    def touch(self) -> None:
        if self.timeout is not None:
            self.timeout.reschedule(asyncio.get_running_loop().time() + self.idle_s)


class _ClosedError(Exception):
    """Internal: the session must end now."""


class _Fallback(Exception):
    """Internal: answer this semantic search with Dovecot keyword search instead."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class _InternalCommand:
    """A command the proxy sent to Dovecot itself; its responses are not forwarded.

    Attributes:
        tag: The proxy-internal tag.
        done: Set when the command completes: the ``* SEARCH`` numbers on ``OK``, else
            ``None``.
        untagged: The untagged response name the command produces, which is diverted.
        numbers: ``* SEARCH`` numbers collected so far.
    """

    tag: str
    done: asyncio.Future[list[int] | None]
    untagged: bytes = b"SEARCH"
    numbers: list[int] = field(default_factory=list)


class Connection:
    """A single proxied client session.

    The connection opens its own upstream socket, then relays traffic in both directions until
    either side closes, an error occurs, or the session is idle for longer than the configured
    idle timeout.

    Attributes:
        id: Short numeric identifier used in log messages.
        client: The client side of the session.
        upstream: The upstream side, once connected.
        config: The proxy configuration.
        client_tls: Whether the client side is currently encrypted.
        state: IMAP session state observed from the relayed traffic.
    """

    id: int
    client: Endpoint
    upstream: Endpoint | None
    config: Config
    client_tls: bool
    state: SessionState

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        config: Config,
        *,
        starttls_context: Callable[[], ssl.SSLContext] | None = None,
        upstream_context: ssl.SSLContext | None = None,
        semantic: SemanticClient | None = None,
        metrics: Metrics | None = None,
    ) -> None:
        """Create a session for an accepted client connection.

        Args:
            reader: The client's stream reader.
            writer: The client's stream writer.
            config: The proxy configuration.
            starttls_context: Callable returning the current server TLS context for
                ``STARTTLS``. Pass it only when the listener is plain text and clients
                must upgrade; calling it at upgrade time ensures a reloaded certificate
                is presented rather than the one captured at accept time.
            upstream_context: Client TLS context for the upstream connection, if any.
            semantic: Shared semantic API client. ``None`` disables interception, and the
                proxy is then fully transparent.
            metrics: Process-wide metrics to update; a private set when omitted.
        """
        self.id = next(_ids)
        self.client = Endpoint(reader, writer)
        self.upstream = None
        self.config = config
        self.client_tls = writer.get_extra_info("sslcontext") is not None
        self._starttls_context = starttls_context
        self._upstream_context = upstream_context
        self._activity = _Activity(idle_s=config.proxy.idle_timeout_s)
        self._client_lock = asyncio.Lock()
        self._closed = False
        # Whether a response from upstream has been only partly forwarded to the client.
        self._response_open = False
        self.state = SessionState()
        # Tag of an AUTHENTICATE/IDLE in progress: client lines are data until it completes.
        self._continuation: tuple[str, str] | None = None
        # Set once Dovecot sends "+" for that command: only then are client lines data.
        self._continuation_active = False
        # Pending answer to a synchronizing literal: True for "+", False if the command ended.
        self._literal_wait: tuple[str, asyncio.Future[bool]] | None = None
        self._semantic = semantic
        self.metrics = metrics if metrics is not None else Metrics()
        # Tags forwarded to Dovecot and not yet completed; the event is set when there are none.
        self._outstanding: set[str] = set()
        self._upstream_idle = asyncio.Event()
        self._upstream_idle.set()
        self._internal: _InternalCommand | None = None
        self._internal_ids = itertools.count(1)

    @property
    def peer(self) -> str:
        """The client's address as ``host:port`` for logging."""
        info = self.client.writer.get_extra_info("peername")
        if isinstance(info, tuple) and len(info) >= 2:
            return f"{info[0]}:{info[1]}"
        return str(info)

    @property
    def _tls_required(self) -> bool:
        """Whether authentication must wait for STARTTLS."""
        return self._starttls_context is not None and not self.client_tls

    def _capability_policy(self) -> CapabilityPolicy:
        remove = ["COMPRESS="]
        if self._tls_required:
            return CapabilityPolicy(add=["STARTTLS", "LOGINDISABLED"], remove=remove)
        return CapabilityPolicy(remove=[*remove, "STARTTLS", "LOGINDISABLED"])

    async def run(self) -> None:
        """Serve the session until it ends. Never raises for ordinary network errors."""
        started = asyncio.get_running_loop().time()
        logger.info(
            "conn=%d accepted from %s",
            self.id,
            self.peer,
            extra={"event": "connection_opened", "conn": self.id, "peer": self.peer},
        )
        try:
            try:
                upstream = await self._connect_upstream()
                if self._closed:
                    # close() ran while we were connecting and could not see this socket.
                    await _close_writer(upstream.writer)
                    return
                self.upstream = upstream
                if self.config.upstream.forward_client_ip:
                    self._send_client_id()
            except (OSError, TimeoutError) as exc:
                logger.warning("conn=%d upstream connect failed: %s", self.id, exc)
                await self._send_bye(b"* BYE [UNAVAILABLE] Upstream server unavailable\r\n")
                return
            await self._relay()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("conn=%d unexpected error", self.id)
        finally:
            self.state.on_disconnect()
            await self.close()
            activity = self._activity
            logger.info(
                "conn=%d closed (client->upstream %d bytes, upstream->client %d bytes)",
                self.id,
                activity.bytes_in,
                activity.bytes_out,
                extra={
                    "event": "connection_closed",
                    "conn": self.id,
                    "duration_s": round(asyncio.get_running_loop().time() - started, 3),
                    "bytes_in": activity.bytes_in,
                    "bytes_out": activity.bytes_out,
                },
            )

    async def close(self) -> None:
        """Close both sides of the session. Safe to call more than once."""
        if self._closed:
            return
        self._closed = True
        writers = [self.client.writer]
        if self.upstream is not None:
            writers.append(self.upstream.writer)
        try:
            await asyncio.gather(*(_close_writer(w) for w in writers))
        except asyncio.CancelledError:
            # If gather() is cancelled before the _close_writer tasks start, neither
            # writer.close() nor transport.abort() will have run; force-abort every socket
            # here so we don't leak file descriptors.
            for w in writers:
                w.transport.abort()
            raise

    async def _connect_upstream(self) -> Endpoint:
        up = self.config.upstream
        kwargs: dict[str, object] = {}
        if self._upstream_context is not None:
            kwargs = {
                "ssl": self._upstream_context,
                "server_hostname": up.server_hostname or up.host,
                "ssl_handshake_timeout": self.config.proxy.connection_timeout_s,
            }
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(up.host, up.port, **kwargs),  # type: ignore[arg-type]
            timeout=self.config.proxy.connection_timeout_s,
        )
        return Endpoint(reader, writer)

    async def _send_bye(self, line: bytes) -> None:
        with contextlib.suppress(Exception):
            self._write_client(line)
            await asyncio.wait_for(self.client.writer.drain(), timeout=5)

    async def _relay(self) -> None:
        tasks = [
            asyncio.create_task(self._client_to_upstream()),
            asyncio.create_task(self._upstream_to_client()),
        ]
        idle = False
        try:
            async with asyncio.timeout(self.config.proxy.idle_timeout_s) as timeout:
                self._activity.timeout = timeout
                await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        except TimeoutError:
            logger.info("conn=%d idle timeout", self.id)
            idle = True
        finally:
            self._activity.timeout = None
            for task in tasks:
                task.cancel()
            for result in await asyncio.gather(*tasks, return_exceptions=True):
                if isinstance(result, Exception):
                    logger.error("conn=%d relay error: %r", self.id, result)
        if idle:
            # Say goodbye only between responses: inside a partly forwarded response (such
            # as an incomplete literal) the client would read the BYE as part of it.
            if self._response_open:
                logger.debug("conn=%d idle inside a response; closing without BYE", self.id)
            else:
                await self._send_bye(b"* BYE Idle timeout\r\n")

    # -- client -> upstream ---------------------------------------------------------------

    async def _client_to_upstream(self) -> None:
        try:
            while line := await self._read_client_line():
                self._count_in(line)
                if self._continuation is not None and self._continuation_active:
                    await self._forward_continuation(line)
                    continue
                head = command_head(line)
                if head is not None:
                    if await self._intercept(*head, line):
                        continue
                    if self._semantic is not None and head[1] in _SEARCH_COMMANDS:
                        await self._search(line, head[0])
                        continue
                elif self._tls_required:
                    # Cannot parse this as a tagged command while TLS is required; reply
                    # locally and do NOT forward upstream (prevents any bypass of the guard).
                    async with self._client_lock:
                        self._write_client(b"* BAD [PRIVACYREQUIRED] Use STARTTLS first\r\n")
                        await self.client.writer.drain()
                    continue
                await self._forward_command(line, head)
        except (ConnectionError, ssl.SSLError, OSError, asyncio.IncompleteReadError) as exc:
            logger.debug("conn=%d client stream ended: %r", self.id, exc)
        except _ClosedError:
            pass

    async def _intercept(self, tag: str, name: str, line: bytes) -> bool:
        """Handle commands the proxy answers itself. Returns ``True`` if handled."""
        if name == "STARTTLS":
            await self._starttls(tag)
            return True
        if name == "COMPRESS":
            await self._reply(tag, b"NO [CANNOT] COMPRESS is not available")
            return True
        if name == "ID" and self.config.upstream.forward_client_ip:
            await self._answer_id(tag, line)
            return True
        if name in ("LOGIN", "AUTHENTICATE") and self._tls_required:
            await self._reply(tag, b"NO [PRIVACYREQUIRED] Use STARTTLS first")
            # Preserve framing: the refused command may carry a literal.  If we do not
            # consume those bytes, the outer loop reads them as a new command.
            lit = literal_at_end(line)
            if lit is not None:
                if lit.synchronizing:
                    # Client is waiting for '+' before sending the literal bytes; we sent
                    # NO instead, so it will not send them.  Close to avoid a stall.
                    raise _ClosedError
                # Non-synchronizing literal: bytes are already in flight.  Drain the
                # literal data and then consume the rest of the command through its CRLF
                # (which may itself announce further literals that also need draining).
                await self._drain_literal(lit.size)
                await self._drain_command_rest()
            return True
        return False

    async def _drain_literal(self, size: int) -> None:
        """Discard ``size`` literal bytes arriving from the client."""
        remaining = size
        while remaining:
            chunk = await self.client.reader.read(min(remaining, _CHUNK_SIZE))
            if not chunk:
                raise _ClosedError
            remaining -= len(chunk)
            self._count_in(chunk)

    async def _drain_command_rest(self) -> None:
        """Discard the continuation line(s) of a command after its literal has been drained.

        After a non-synchronizing literal is consumed, the client sends the rest of the
        command on the next line (which terminates the command with CRLF).  If that line
        itself contains another literal, that literal and its following line must also be
        drained.  This continues until a line with no trailing literal is consumed.
        """
        while True:
            line = await self._read_client_line()
            if not line:
                raise _ClosedError
            self._count_in(line)
            lit = literal_at_end(line)
            if lit is None:
                return  # Reached the CRLF that ends the command.
            # Another literal in the continuation; drain it and loop for the next line.
            # Synchronizing literals require a '+' continuation that we will never send
            # (we are in a rejection path and not forwarding to upstream).  Close the
            # connection so the client is not left waiting for a continuation that will
            # never arrive.
            if lit.synchronizing:
                raise _ClosedError
            await self._drain_literal(lit.size)

    # -- semantic search ------------------------------------------------------------------

    async def _search(self, line: bytes, tag: str) -> None:
        """Read a complete SEARCH command and answer it semantically or pass it on."""
        try:
            data = await read_command(
                self.client.reader,
                line,
                on_continuation=self._send_continuation,
                max_size=_MAX_SEARCH_COMMAND,
                on_progress=self._activity.touch,
            )
        except CommandTooLargeError:
            logger.warning("conn=%d SEARCH command too large; closing", self.id)
            await self._reply(tag, b"BAD Command too large")
            raise _ClosedError from None
        self._count_in(data[len(line) :])
        result = classify_search(data)
        if isinstance(result, PassThrough):
            self.metrics.search("passthrough")
            logger.debug(
                "conn=%d search passed through",
                self.id,
                extra={"event": "search", "conn": self.id, "path": "passthrough"},
            )
            await self._send_upstream(tag, result.raw)
            return
        # Not forwarded, but a reused outstanding tag still makes the session state unsafe.
        self.state.on_local(tag)
        try:
            numbers = await self._semantic_numbers(result)
        except _Fallback as fallback:
            self.metrics.search("fallback", fallback.reason)
            await self._send_upstream(tag, result.fallback)
            return
        self.metrics.search("semantic")
        async with self._client_lock:
            self._write_client(
                search_response(numbers) + tagged(tag, "OK", "SEARCH completed (semantic)")
            )
            await self.client.writer.drain()

    async def _semantic_numbers(self, search: SemanticSearch) -> list[int]:
        """Run a semantic search.

        Raises:
            _Fallback: If the search must be answered by Dovecot keyword search instead.
        """
        assert self._semantic is not None
        if not await self._wait_upstream_idle():
            self._fall_back(logging.WARNING, "upstream_busy", "upstream busy")
        state = self.state
        mailbox = state.selected
        if state.user is None or mailbox is None:
            self._fall_back(logging.DEBUG, "no_mailbox", "no user or mailbox")
        loop = asyncio.get_running_loop()
        started = loop.time()
        try:
            results = await self._semantic.search(state.user, search.query)
        except SemanticSearchError as exc:
            timeout = isinstance(exc, SemanticTimeoutError)
            self.metrics.api_request("timeout" if timeout else "error", loop.time() - started)
            reason = "api_timeout" if timeout else "api_error"
            self._fall_back(logging.WARNING, reason, f"semantic search failed: {exc}")
        elapsed = loop.time() - started
        self.metrics.api_request("ok", elapsed)
        uids = uids_for_mailbox(results, mailbox)
        numbers = await self._resolve(uids, search) if uids else []
        logger.info(
            "conn=%d semantic %s in %s: %d hits, %d in mailbox, %d matched (API %d ms)",
            self.id,
            "UID SEARCH" if search.uid_mode else "SEARCH",
            mailbox.name,
            len(results),
            len(uids),
            len(numbers),
            round(elapsed * 1000),
            extra={
                "event": "search",
                "conn": self.id,
                "path": "semantic",
                "hits": len(results),
                "in_mailbox": len(uids),
                "matched": len(numbers),
                "api_ms": round(elapsed * 1000, 1),
            },
        )
        return numbers

    def _fall_back(self, level: int, reason: str, detail: str) -> NoReturn:
        logger.log(
            level,
            "conn=%d %s; semantic search falls back to Dovecot",
            self.id,
            detail,
            extra={"event": "search", "conn": self.id, "path": "fallback", "reason": reason},
        )
        raise _Fallback(reason)

    async def _answer_id(self, tag: str, line: bytes) -> None:
        """Answer a client's ``ID`` locally while the proxy forwards the client's address.

        Dovecot trusts ``x-`` fields in ``ID`` from the proxy's address, so a client ``ID``
        must not reach it: ``x-originating-ip`` would replace the address the proxy sent
        (evading authentication penalties and fail2ban), and ``x-forward-*`` would pass
        values into authentication. RFC 2971 lets a server answer ``ID NIL``.
        """
        try:
            data = await read_command(
                self.client.reader,
                line,
                on_continuation=self._send_continuation,
                max_size=_MAX_CAPTURE,
                on_progress=self._activity.touch,
            )
        except CommandTooLargeError:
            await self._reply(tag, b"BAD Command too large")
            raise _ClosedError from None
        self._count_in(data[len(line) :])
        self.state.on_local(tag)
        async with self._client_lock:
            self._write_client(b"* ID NIL\r\n" + tagged(tag, "OK", "ID completed"))
            await self.client.writer.drain()

    def _send_client_id(self) -> None:
        """Tell Dovecot the client's real address with ``ID`` (RFC 2971), before any login.

        Dovecot applies ``x-originating-ip`` only from ``login_trusted_networks``. It then logs
        the client's address and bases its authentication penalty, and anything watching its
        logs (fail2ban), on that address instead of the proxy's. The responses are diverted.
        """
        assert self.upstream is not None
        fields: list[tuple[str, object]] = []
        for prefix, info in (
            ("x-originating", self.client.writer.get_extra_info("peername")),
            ("x-connected", self.client.writer.get_extra_info("sockname")),
        ):
            if isinstance(info, tuple) and len(info) >= 2:
                fields += [(f"{prefix}-ip", info[0]), (f"{prefix}-port", info[1])]
        if not fields:
            return
        tag = f"isp{self.id}.{next(self._internal_ids)}"
        self._internal = _InternalCommand(
            tag, asyncio.get_running_loop().create_future(), untagged=b"ID"
        )
        pairs = " ".join(f'"{key}" "{value}"' for key, value in fields)
        self.upstream.writer.write(f"{tag} ID ({pairs})\r\n".encode("ascii"))

    async def _resolve(self, uids: list[int], search: SemanticSearch) -> list[int]:
        """Have Dovecot map candidate UIDs to the client's answer (see module docstring).

        Raises:
            _Fallback: If Dovecot rejects the lookup or does not answer in time.
        """
        assert self.upstream is not None
        tag = f"isp{self.id}.{next(self._internal_ids)}"
        internal = _InternalCommand(tag, asyncio.get_running_loop().create_future())
        self._internal = internal
        self.upstream.writer.write(
            build_resolve_command(
                tag,
                uids,
                uid_mode=search.uid_mode,
                charset=search.charset,
                filters=search.filters,
            )
        )
        await self.upstream.writer.drain()
        try:
            # shield: on timeout the command stays registered so its late reply is still
            # diverted from the client.
            numbers = await asyncio.wait_for(
                asyncio.shield(internal.done), self.config.proxy.connection_timeout_s
            )
        except TimeoutError:
            self._fall_back(logging.WARNING, "lookup_timeout", "UID lookup timed out")
        if numbers is None:
            self._fall_back(logging.WARNING, "lookup_rejected", "Dovecot rejected the UID lookup")
        return numbers

    async def _wait_upstream_idle(self) -> bool:
        try:
            await asyncio.wait_for(
                self._upstream_idle.wait(), self.config.proxy.connection_timeout_s
            )
        except TimeoutError:
            return False
        return self._internal is None

    async def _send_continuation(self) -> None:
        async with self._client_lock:
            self._write_client(continuation())
            await self.client.writer.drain()

    async def _send_upstream(self, tag: str, data: bytes) -> None:
        """Forward a complete command the proxy has already read (no sync literals).

        Every command sent this way is a SEARCH. While one of the proxy's own lookups is still
        outstanding (it timed out but Dovecot has not answered), its ``* SEARCH`` responses
        cannot be told apart from this command's, so the command waits for it to complete.
        If it still does not complete, responses can no longer be matched to commands, and
        the session ends.
        """
        assert self.upstream is not None
        internal = self._internal
        if internal is not None:
            try:
                await asyncio.wait_for(
                    asyncio.shield(internal.done), self.config.proxy.connection_timeout_s
                )
            except TimeoutError:
                logger.warning("conn=%d upstream never answered the UID lookup; closing", self.id)
                async with self._client_lock:
                    await self._send_bye(b"* BYE Upstream server not responding\r\n")
                raise _ClosedError from None
        self._expect(tag)
        self.state.on_untracked(tag)
        self.upstream.writer.write(data)
        await self.upstream.writer.drain()

    def _expect(self, tag: str) -> None:
        self._outstanding.add(tag)
        self._upstream_idle.clear()

    async def _forward_continuation(self, line: bytes) -> None:
        """Forward a client line sent inside AUTHENTICATE or IDLE (SASL data, ``DONE``)."""
        assert self.upstream is not None and self._continuation is not None
        if self._continuation[1] == "AUTHENTICATE":
            self.state.on_auth_continuation(line)
        elif line.rstrip(b"\r\n").upper() == b"DONE":
            # IDLE ends here; what follows is commands again. The tag stays outstanding
            # in the session state until its completion arrives.
            self._end_continuation()
        self.upstream.writer.write(line)
        await self.upstream.writer.drain()

    async def _forward_command(self, line: bytes, head: tuple[str, str] | None) -> None:
        """Forward one command, with any literal data it carries, unchanged.

        Tracked commands are parsed and fed to the session state before their final byte is
        sent, so the state is up to date before Dovecot's response can arrive. For a
        synchronizing literal, the relay waits for Dovecot's answer. On ``+`` the literal
        follows. A tagged response means Dovecot refused the command, and the client will not
        send the literal.
        """
        assert self.upstream is not None
        upstream = self.upstream.writer
        tag, name = head if head is not None else (None, None)
        capture = bytearray() if name in TRACKED_COMMANDS else None
        if tag is not None and name is not None:
            self._expect(tag)
            # Claim the tag before any of the command reaches Dovecot.
            if capture is None:
                self.state.on_untracked(tag)
            else:
                self.state.on_unparsed(tag, name)
        if tag is not None and name in _CONTINUATION_COMMANDS:
            self._continuation = (tag, name)
            self._continuation_active = False
        while True:
            literal = literal_at_end(line)
            if capture is not None:
                capture += line
                if literal is None:
                    self._track(capture)
            wait = None
            if literal is not None and literal.synchronizing and tag is not None:
                wait = asyncio.get_running_loop().create_future()
                self._literal_wait = (tag, wait)
            upstream.write(line)
            await upstream.drain()
            if literal is None:
                return
            if wait is not None:
                try:
                    accepted = await wait
                finally:
                    self._literal_wait = None
                if not accepted:
                    return
            if capture is not None and len(capture) + literal.size <= _MAX_CAPTURE:
                remaining = literal.size
                while remaining:
                    data = await self.client.reader.read(min(remaining, _CHUNK_SIZE))
                    if not data:
                        raise asyncio.IncompleteReadError(bytes(capture), remaining)
                    remaining -= len(data)
                    self._count_in(data)
                    capture += data
                    upstream.write(data)
            else:
                # Too large to parse: the command stays recorded with unknown details.
                capture = None
                await self._copy(self.client.reader, upstream, literal.size, inbound=True)
            line = await self._read_client_line()
            if not line:
                raise _ClosedError
            self._count_in(line)

    def _track(self, data: bytearray) -> None:
        try:
            self.state.on_command(parse_command(bytes(data)))
        except ParseError as exc:
            # The command stays recorded with unknown details (see _forward_command).
            logger.debug("conn=%d cannot parse tracked command: %s", self.id, exc)

    async def _starttls(self, tag: str) -> None:
        if self.client_tls or self._starttls_context is None:
            await self._reply(tag, b"BAD STARTTLS is not available")
            return
        # Data the client sent after STARTTLS but before the handshake would be treated as if
        # it came over TLS (CVE-2011-0411 class of bugs), so refuse it.
        if getattr(self.client.reader, "_buffer", b""):
            logger.warning("conn=%d data pipelined after STARTTLS; closing", self.id)
            await self._reply(tag, b"BAD Data after STARTTLS")
            raise _ClosedError
        async with self._client_lock:
            self._write_client(f"{tag} OK Begin TLS negotiation now\r\n".encode())
            await self.client.writer.drain()
            # Second check: data may have arrived while we waited for _client_lock or
            # while the OK response was draining.  Such bytes would be read as post-TLS
            # plaintext after the handshake completes.
            if getattr(self.client.reader, "_buffer", b""):
                logger.warning("conn=%d data pipelined after STARTTLS OK; closing", self.id)
                raise _ClosedError
            try:
                await upgrade_to_tls(
                    self.client.writer,
                    self._starttls_context(),
                    handshake_timeout=self.config.proxy.connection_timeout_s,
                )
            except (OSError, ssl.SSLError, TimeoutError) as exc:
                logger.info("conn=%d STARTTLS handshake failed: %s", self.id, exc)
                raise _ClosedError from exc
            self.client_tls = True
        logger.debug("conn=%d STARTTLS complete", self.id)

    async def _reply(self, tag: str, text: bytes) -> None:
        """Send a tagged response line to the client."""
        async with self._client_lock:
            self._write_client(tag.encode("ascii") + b" " + text + b"\r\n")
            await self.client.writer.drain()

    # -- upstream -> client ---------------------------------------------------------------

    async def _upstream_to_client(self) -> None:
        assert self.upstream is not None
        reader = self.upstream.reader
        try:
            greeting, complete = await self._read_response_line(reader)
            if self._tls_required and _PREAUTH_RE.match(greeting):
                # The session would start authenticated over plain text, and STARTTLS is
                # only valid before authentication, so it could never be encrypted.
                logger.warning("conn=%d upstream sent PREAUTH before STARTTLS; closing", self.id)
                async with self._client_lock:
                    await self._send_bye(b"* BYE [PRIVACYREQUIRED] Encryption is required\r\n")
                return
            line = greeting
            while line:
                # A line read only in part is never one the proxy diverts (see
                # _needs_whole_line); observing needs only its start.
                if complete and self._divert_internal(line):
                    self._activity.touch()  # activity, but not sent to the client
                    await self._discard_literals(reader, line)
                else:
                    self._count_out(line)
                    self._observe_response(line)
                    async with self._client_lock:
                        # Stays set if forwarding is interrupted part-way through the response.
                        self._response_open = True
                        await self._forward_response(reader, line, complete=complete)
                        self._response_open = False
                line, complete = await self._read_response_line(reader)
        except _ResponseTooLongError:
            logger.warning(
                "conn=%d upstream response line exceeds %d bytes; closing",
                self.id,
                _MAX_WHOLE_RESPONSE_LINE,
            )
            async with self._client_lock:
                await self._send_bye(b"* BYE [LIMIT] Upstream response too long\r\n")
        except (ConnectionError, ssl.SSLError, OSError, asyncio.IncompleteReadError) as exc:
            logger.debug("conn=%d upstream stream ended: %r", self.id, exc)

    async def _read_response_line(self, reader: asyncio.StreamReader) -> tuple[bytes, bool]:
        """Read the next upstream response line, or only its first part.

        A line the proxy must see whole (:meth:`_needs_whole_line`) is read whole, up to
        ``_MAX_WHOLE_RESPONSE_LINE``. Any other line longer than the reader's buffer limit is
        returned as its first part, and :meth:`_forward_response` streams the rest, so memory
        does not grow with the line. A part is handed on once the reader's buffer limit is
        exceeded or the line ends, so up to one buffer of a line can wait for more data.

        Returns:
            ``(data, complete)``: the line (``complete``) or its first part, ``b""`` at EOF.

        Raises:
            _ResponseTooLongError: If a line that must be read whole is too long.
        """
        part, done = await read_line_part(reader)
        self._activity.touch()
        if done or not self._needs_whole_line(part):
            return part, done
        parts = [part]
        total = len(part)
        while not done:
            part, done = await read_line_part(reader)
            self._activity.touch()
            total += len(part)
            if total > _MAX_WHOLE_RESPONSE_LINE:
                raise _ResponseTooLongError
            parts.append(part)
        return b"".join(parts), True

    def _needs_whole_line(self, start: bytes) -> bool:
        """Whether a response line starting with ``start`` must be read whole.

        Capability lists and status responses can be rewritten or update the session state,
        tagged completions are matched to commands, and while one of the proxy's own commands
        runs, its untagged response (``* SEARCH``, ``* ID``) is diverted. Untagged data
        (``FETCH``, ``SEARCH``, ``LIST`` ...) and ``+`` continuation requests are forwarded as
        they arrive. A line whose start cannot be classified is read whole.
        """
        if start.startswith(b"+"):
            return False
        name = _untagged_name(start)
        if name is None:
            return True  # tagged, or unrecognized
        if name in _WHOLE_UNTAGGED:
            return True
        return self._internal is not None and name == self._internal.untagged

    def _divert_internal(self, line: bytes) -> bool:
        """Consume responses to the proxy's own command. Returns ``True`` if consumed."""
        internal = self._internal
        if internal is None:
            return False
        if internal.untagged == b"SEARCH":
            numbers = parse_search_response(line)
            if numbers is not None:
                internal.numbers.extend(numbers)
                return True
        elif _untagged_name(line) == internal.untagged:
            return True
        if line.startswith(internal.tag.encode("ascii") + b" "):
            self._internal = None
            ok = line[len(internal.tag) + 1 :].upper().startswith(b"OK")
            if not ok and internal.untagged == b"ID":
                logger.warning(
                    "conn=%d upstream refused ID; the client address is not forwarded", self.id
                )
            if not internal.done.done():
                internal.done.set_result(internal.numbers if ok else None)
            return True
        return False

    async def _discard_literals(self, reader: asyncio.StreamReader, line: bytes) -> None:
        """Read and drop the literals a diverted response line announces, and their lines.

        A diverted ``* ID`` response may carry its values as literals (``{5}``). Their bytes
        must not reach the client as if they were the next response. Status responses
        (the tagged completion) carry no literals: a ``{N}`` in their text is just text.
        """
        if _STATUS_RESPONSE_RE.match(line):
            return
        tail = line[-LITERAL_TAIL:]
        while (literal := literal_at_end(tail)) is not None:
            remaining = literal.size
            while remaining:
                chunk = await reader.read(min(remaining, _CHUNK_SIZE))
                if not chunk:
                    raise asyncio.IncompleteReadError(b"", remaining)
                remaining -= len(chunk)
                self._activity.touch()
            tail = b""
            done = False
            while not done:
                part, done = await read_line_part(reader)
                if not part:
                    return
                self._activity.touch()
                tail = (tail + part)[-LITERAL_TAIL:]

    def _observe_response(self, line: bytes) -> None:
        """Update session and framing state from a response before the client sees it."""
        tag = self.state.on_response(line)
        wait = self._literal_wait
        if line.startswith(b"+"):
            if wait is not None and not wait[1].done():
                wait[1].set_result(True)
            elif self._continuation is not None:
                self._continuation_active = True
        elif tag is not None:
            self._outstanding.discard(tag)
            if not self._outstanding:
                self._upstream_idle.set()
            if self._continuation is not None and self._continuation[0] == tag:
                self._end_continuation()
            if wait is not None and wait[0] == tag and not wait[1].done():
                wait[1].set_result(False)

    def _end_continuation(self) -> None:
        self._continuation = None
        self._continuation_active = False

    async def _forward_response(
        self, reader: asyncio.StreamReader, line: bytes, *, complete: bool
    ) -> None:
        """Forward one response, including literals, while holding the client lock.

        ``line`` is the response's first line, or only its first part if ``complete`` is
        false. The rest of a long line is streamed in parts, and only its last bytes are kept
        to find a literal marker.
        """
        client = self.client.writer
        if complete:
            await self._write_long(client, rewrite_capabilities(line, self._capability_policy()))
            # Status responses (* OK/NO/BAD/BYE/PREAUTH and tagged OK/NO/BAD) and "+"
            # continuation requests cannot carry literals; skip literal detection to avoid
            # misframing their free text as literal data.
            if line.startswith(b"+") or _STATUS_RESPONSE_RE.match(line):
                await client.drain()
                return
            tail = line[-LITERAL_TAIL:]
        else:
            tail = await self._stream_line(reader, line)
            if line.startswith(b"+"):  # as above: a continuation request carries no literal
                await client.drain()
                return
        while (literal := literal_at_end(tail)) is not None:
            await self._copy(reader, client, literal.size, inbound=False)
            part, done = await read_line_part(reader)
            if not part:
                break
            self._count_out(part)
            if done:
                await self._write_long(client, part)
                tail = part[-LITERAL_TAIL:]
            else:
                tail = await self._stream_line(reader, part)
        await client.drain()

    async def _stream_line(self, reader: asyncio.StreamReader, first: bytes) -> bytes:
        """Forward a long line part by part, starting with ``first``, already counted.

        Returns:
            The line's last :data:`LITERAL_TAIL` bytes.
        """
        client = self.client.writer
        tail = first[-LITERAL_TAIL:]
        part = first
        while True:
            await self._write_long(client, part)
            await client.drain()
            part, done = await read_line_part(reader)
            if part:
                self._count_out(part)
                tail = (tail + part)[-LITERAL_TAIL:]
            if done:
                break
        await self._write_long(client, part)
        return tail

    # -- helpers --------------------------------------------------------------------------

    async def _copy(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        size: int,
        *,
        inbound: bool,
    ) -> None:
        """Copy exactly ``size`` bytes of literal data."""
        remaining = size
        while remaining:
            chunk = await reader.read(min(remaining, _CHUNK_SIZE))
            if not chunk:
                raise asyncio.IncompleteReadError(b"", remaining)
            remaining -= len(chunk)
            writer.write(chunk)
            await writer.drain()
            if inbound:
                self._count_in(chunk)
            else:
                self._count_out(chunk)

    async def _read_client_line(self) -> bytes:
        """Read one command line from the client; partial progress counts as activity."""
        return await read_line(
            self.client.reader, _MAX_CLIENT_LINE, on_progress=self._activity.touch
        )

    async def _write_long(self, writer: asyncio.StreamWriter, data: bytes) -> None:
        """Write ``data``; past one chunk, drain each chunk and count it as activity.

        A slow reader can take a while to accept a long line; refreshing the idle deadline
        as its chunks are accepted keeps an active session from timing out.
        """
        if len(data) <= _CHUNK_SIZE:
            writer.write(data)
            return
        view = memoryview(data)
        for start in range(0, len(data), _CHUNK_SIZE):
            writer.write(view[start : start + _CHUNK_SIZE])
            await writer.drain()
            self._activity.touch()

    def _write_client(self, data: bytes) -> None:
        """Write bytes the proxy itself sends to the client, counting them as sent."""
        self.client.writer.write(data)
        self._count_out(data)

    def _count_in(self, data: bytes) -> None:
        self._activity.bytes_in += len(data)
        self.metrics.add_bytes(inbound=len(data))
        self._activity.touch()

    def _count_out(self, data: bytes) -> None:
        self._activity.bytes_out += len(data)
        self.metrics.add_bytes(outbound=len(data))
        self._activity.touch()


async def _close_writer(writer: asyncio.StreamWriter) -> None:
    """Close ``writer`` gracefully, aborting the transport if that does not finish.

    A graceful close waits until buffered data is flushed (and, for TLS, the close_notify
    exchange). A peer that stops reading never lets that happen, so after
    ``_CLOSE_TIMEOUT_S``, or if the caller is cancelled, the transport is aborted to release
    the socket.
    """
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), timeout=_CLOSE_TIMEOUT_S)
    except asyncio.CancelledError:
        writer.transport.abort()
        raise
    except Exception:
        # TimeoutError, or a connection error raised by wait_closed().
        writer.transport.abort()
