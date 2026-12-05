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
import ssl
from dataclasses import dataclass

from imap_semantic_proxy.config import Config
from imap_semantic_proxy.imap.capability import CapabilityPolicy, rewrite_capabilities
from imap_semantic_proxy.imap.framing import command_head, literal_at_end, read_line

__all__ = ["Connection", "Endpoint"]

logger = logging.getLogger(__name__)

_CHUNK_SIZE = 64 * 1024
_CLOSE_TIMEOUT_S = 5.0
_MAX_CLIENT_LINE = 1024 * 1024
_ids = itertools.count(1)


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
        starttls_context: ssl.SSLContext | None = None,
        upstream_context: ssl.SSLContext | None = None,
    ) -> None:
        """Create a session for an accepted client connection.

        Args:
            reader: The client's stream reader.
            writer: The client's stream writer.
            config: The proxy configuration.
            starttls_context: Server TLS context for ``STARTTLS``. Pass it only when the
                listener is plain text and clients must upgrade.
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
        try:
            async with asyncio.timeout(self.config.proxy.idle_timeout_s) as timeout:
                self._activity.timeout = timeout
                await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        except TimeoutError:
            logger.info("conn=%d idle timeout", self.id)
            await self._send_bye(b"* BYE Idle timeout\r\n")
        finally:
            self._activity.timeout = None
            for task in tasks:
                task.cancel()
            for result in await asyncio.gather(*tasks, return_exceptions=True):
                if isinstance(result, Exception):
                    logger.error("conn=%d relay error: %r", self.id, result)

    # -- client -> upstream ---------------------------------------------------------------

    async def _client_to_upstream(self) -> None:
        try:
            while line := await read_line(self.client.reader, _MAX_CLIENT_LINE):
                self._count_in(line)
                head = command_head(line)
                if head is not None and await self._intercept(*head):
                    continue
                await self._forward_command(line)
        except (ConnectionError, ssl.SSLError, OSError, asyncio.IncompleteReadError) as exc:
            logger.debug("conn=%d client stream ended: %r", self.id, exc)
        except _ClosedError:
            pass

    async def _intercept(self, tag: str, name: str) -> bool:
        """Handle commands the proxy answers itself. Returns ``True`` if handled."""
        if name == "STARTTLS":
            await self._starttls(tag)
            return True
        if name == "COMPRESS":
            await self._reply(tag, b"NO [CANNOT] COMPRESS is not available")
            return True
        if name in ("LOGIN", "AUTHENTICATE") and self._tls_required:
            await self._reply(tag, b"NO [PRIVACYREQUIRED] Use STARTTLS first")
            return True
        return False

    async def _forward_command(self, line: bytes) -> None:
        """Forward one line and any literal data it announces, unchanged."""
        assert self.upstream is not None
        upstream = self.upstream.writer
        while True:
            upstream.write(line)
            literal = literal_at_end(line)
            if literal is None:
                await upstream.drain()
                return
            await self._copy(self.client.reader, upstream, literal.size, inbound=True)
            line = await read_line(self.client.reader, _MAX_CLIENT_LINE)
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
            try:
                await self.client.writer.start_tls(
                    self._starttls_context,
                    ssl_handshake_timeout=self.config.proxy.connection_timeout_s,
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
            while line := await read_line(reader):
                self._count_out(line)
                async with self._client_lock:
                    await self._forward_response(reader, line)
        except (ConnectionError, ssl.SSLError, OSError, asyncio.IncompleteReadError) as exc:
            logger.debug("conn=%d upstream stream ended: %r", self.id, exc)

    async def _forward_response(self, reader: asyncio.StreamReader, line: bytes) -> None:
        """Forward one response, including literals, while holding the client lock."""
        client = self.client.writer
        client.write(rewrite_capabilities(line, self._capability_policy()))
        while (literal := literal_at_end(line)) is not None:
            await self._copy(reader, client, literal.size, inbound=False)
            line = await read_line(reader)
            if not line:
                break
            self._count_out(line)
            client.write(line)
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
