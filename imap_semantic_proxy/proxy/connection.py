"""Per-connection state and the bidirectional relay between client and upstream.

Both directions are relayed one protocol element at a time: a line, plus any literal data it
announces, is forwarded unchanged. Framing does not change the bytes on the wire. It gives the
proxy safe points where it can answer a command itself (STARTTLS) or rewrite a response line
(capability lists) without splitting another response.
"""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import logging
import re
import ssl
from collections.abc import Callable
from dataclasses import dataclass

from imap_semantic_proxy.config import Config
from imap_semantic_proxy.imap.capability import CapabilityPolicy, rewrite_capabilities
from imap_semantic_proxy.imap.framing import command_head, literal_at_end, read_line
from imap_semantic_proxy.proxy.tls import upgrade_to_tls

__all__ = ["Connection", "Endpoint"]

logger = logging.getLogger(__name__)

_CHUNK_SIZE = 64 * 1024
_CLOSE_TIMEOUT_S = 5.0
_MAX_CLIENT_LINE = 1024 * 1024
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
    """

    id: int
    client: Endpoint
    upstream: Endpoint | None
    config: Config
    client_tls: bool

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        config: Config,
        *,
        starttls_context: Callable[[], ssl.SSLContext] | None = None,
        upstream_context: ssl.SSLContext | None = None,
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
        # Synchronizing-literal coordination: _forward_command sets this event before
        # waiting for an upstream '+' continuation; _forward_response signals it.
        self._sync_literal_event: asyncio.Event | None = None
        self._sync_literal_accepted: bool = False
        # Tag of the command currently waiting for a synchronizing literal.  Only a
        # tagged response whose tag matches this should trigger rejection; unrelated
        # completions and untagged responses must be forwarded normally.
        self._sync_literal_tag: str | None = None
        # Whether a response from upstream has been only partly forwarded to the client.
        self._response_open = False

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
        logger.info("conn=%d accepted from %s", self.id, self.peer)
        try:
            try:
                upstream = await self._connect_upstream()
                if self._closed:
                    # close() ran while we were connecting and could not see this socket.
                    await _close_writer(upstream.writer)
                    return
                self.upstream = upstream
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
            await self.close()
            logger.info(
                "conn=%d closed (client->upstream %d bytes, upstream->client %d bytes)",
                self.id,
                self._activity.bytes_in,
                self._activity.bytes_out,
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
            self.client.writer.write(line)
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
                head = command_head(line)
                if head is not None:
                    if await self._intercept(*head, line):
                        continue
                elif self._tls_required:
                    # Cannot parse this as a tagged command while TLS is required; reply
                    # locally and do NOT forward upstream (prevents any bypass of the guard).
                    async with self._client_lock:
                        self.client.writer.write(b"* BAD [PRIVACYREQUIRED] Use STARTTLS first\r\n")
                        await self.client.writer.drain()
                    continue
                await self._forward_command(line)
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

    async def _forward_command(self, line: bytes) -> None:
        """Forward one line and any literal data it announces, unchanged."""
        assert self.upstream is not None
        upstream = self.upstream.writer
        # The tag is on the command's first line only: a continuation line after a literal
        # (such as `` {N}`` after a mailbox literal) has no command head of its own.
        head = command_head(line)
        tag = head[0] if head is not None else None
        while True:
            upstream.write(line)
            literal = literal_at_end(line)
            if literal is None:
                await upstream.drain()
                return
            await upstream.drain()
            if literal.synchronizing:
                # Arm the continuation rendezvous.  _forward_response will signal it when
                # upstream sends '+' (accepted) or the matching tagged response (rejected).
                # Store the command tag so unrelated upstream responses are forwarded
                # normally without releasing the wait.
                event = asyncio.Event()
                self._sync_literal_tag = tag
                self._sync_literal_event = event
                self._sync_literal_accepted = False
                await event.wait()
                self._sync_literal_event = None
                self._sync_literal_tag = None
                if not self._sync_literal_accepted:
                    # Upstream rejected the command before requesting the literal bytes;
                    # the client will not send them, so return to command parsing.
                    return
            await self._copy(self.client.reader, upstream, literal.size, inbound=True)
            line = await self._read_client_line()
            if not line:
                raise _ClosedError
            self._count_in(line)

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
            self.client.writer.write(f"{tag} OK Begin TLS negotiation now\r\n".encode())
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
            self.client.writer.write(tag.encode("ascii") + b" " + text + b"\r\n")
            await self.client.writer.drain()

    # -- upstream -> client ---------------------------------------------------------------

    async def _upstream_to_client(self) -> None:
        assert self.upstream is not None
        reader = self.upstream.reader
        try:
            greeting = await self._read_upstream_line(reader)
            if self._tls_required and _PREAUTH_RE.match(greeting):
                # The session would start authenticated over plain text, and STARTTLS is
                # only valid before authentication, so it could never be encrypted.
                logger.warning("conn=%d upstream sent PREAUTH before STARTTLS; closing", self.id)
                async with self._client_lock:
                    await self._send_bye(b"* BYE [PRIVACYREQUIRED] Encryption is required\r\n")
                return
            line = greeting
            while line:
                self._count_out(line)
                async with self._client_lock:
                    # Stays set if forwarding is interrupted part-way through the response.
                    self._response_open = True
                    await self._forward_response(reader, line)
                    self._response_open = False
                line = await self._read_upstream_line(reader)
        except (ConnectionError, ssl.SSLError, OSError, asyncio.IncompleteReadError) as exc:
            logger.debug("conn=%d upstream stream ended: %r", self.id, exc)

    async def _forward_response(self, reader: asyncio.StreamReader, line: bytes) -> None:
        """Forward one response, including literals, while holding the client lock."""
        client = self.client.writer
        # If a synchronizing-literal wait is active, intercept '+' continuations and
        # command-completion responses so _forward_command can decide whether to copy.
        if self._sync_literal_event is not None:
            if line.startswith(b"+"):
                # Server granted the literal: forward the continuation and unblock the sender.
                client.write(line)
                await client.drain()
                self._sync_literal_accepted = True
                self._sync_literal_event.set()
                return
            # Check whether this response ends the pending command.  Only a tagged response
            # whose tag matches the waiting command's tag should trigger rejection; untagged
            # responses and responses for other pipelined commands must be forwarded normally
            # without releasing the wait (the literal wait continues).
            pending_tag = self._sync_literal_tag
            is_rejection = False
            if pending_tag is None:
                # No tag was recorded (should not happen in practice); treat any non-'+' as
                # rejection to preserve the previous behaviour.
                is_rejection = True
            elif not line.startswith(b"*"):
                # Tagged response: check if the tag matches the pending command.
                resp_tag_end = line.find(b" ")
                resp_tag = (
                    line[:resp_tag_end].decode("ascii", errors="replace")
                    if resp_tag_end > 0
                    else ""
                )
                if resp_tag == pending_tag:
                    is_rejection = True
            if is_rejection:
                # Upstream rejected the pending command; forward the rejection and unblock.
                client.write(rewrite_capabilities(line, self._capability_policy()))
                await client.drain()
                self._sync_literal_accepted = False
                self._sync_literal_event.set()
                return
            # Unrelated response (different tag or untagged): forward it normally and keep
            # the synchronizing-literal wait armed.
        await self._write_long(client, rewrite_capabilities(line, self._capability_policy()))
        # Status responses (* OK/NO/BAD/BYE/PREAUTH and tagged OK/NO/BAD) and "+"
        # continuation requests cannot carry literals; skip literal detection to avoid
        # misframing their free text as literal data.
        if not line.startswith(b"+") and not _STATUS_RESPONSE_RE.match(line):
            while (literal := literal_at_end(line)) is not None:
                await self._copy(reader, client, literal.size, inbound=False)
                line = await self._read_upstream_line(reader)
                if not line:
                    break
                self._count_out(line)
                await self._write_long(client, line)
        await client.drain()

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

    async def _read_upstream_line(self, reader: asyncio.StreamReader) -> bytes:
        """Read one response line from upstream; partial progress counts as activity."""
        return await read_line(reader, on_progress=self._activity.touch)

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

    def _count_in(self, data: bytes) -> None:
        self._activity.bytes_in += len(data)
        self._activity.touch()

    def _count_out(self, data: bytes) -> None:
        self._activity.bytes_out += len(data)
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
