"""Per-connection state and the bidirectional relay between client and upstream."""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import logging
import ssl
from dataclasses import dataclass

from imap_semantic_proxy.config import Config

__all__ = ["Connection", "Endpoint"]

logger = logging.getLogger(__name__)

_CHUNK_SIZE = 64 * 1024
_CLOSE_TIMEOUT_S = 5.0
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


class Connection:
    """A single proxied client session.

    The connection opens its own upstream socket, then relays bytes in both directions until
    either side closes, an error occurs, or the session is idle for longer than the configured
    idle timeout.

    Attributes:
        id: Short numeric identifier used in log messages.
        client: The client side of the session.
        upstream: The upstream side, once connected.
        config: The proxy configuration.
    """

    id: int
    client: Endpoint
    upstream: Endpoint | None
    config: Config

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        config: Config,
    ) -> None:
        self.id = next(_ids)
        self.client = Endpoint(reader, writer)
        self.upstream = None
        self.config = config
        self._activity = _Activity(idle_s=config.proxy.idle_timeout_s)
        self._closed = False

    @property
    def peer(self) -> str:
        """The client's address as ``host:port`` for logging."""
        info = self.client.writer.get_extra_info("peername")
        if isinstance(info, tuple) and len(info) >= 2:
            return f"{info[0]}:{info[1]}"
        return str(info)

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
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(up.host, up.port),
            timeout=self.config.proxy.connection_timeout_s,
        )
        return Endpoint(reader, writer)

    async def _send_bye(self, line: bytes) -> None:
        with contextlib.suppress(Exception):
            self.client.writer.write(line)
            await asyncio.wait_for(self.client.writer.drain(), timeout=5)

    async def _relay(self) -> None:
        assert self.upstream is not None
        tasks = [
            asyncio.create_task(self._pump(self.client, self.upstream, inbound=True)),
            asyncio.create_task(self._pump(self.upstream, self.client, inbound=False)),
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

    async def _pump(self, src: Endpoint, dst: Endpoint, *, inbound: bool) -> None:
        try:
            while data := await src.reader.read(_CHUNK_SIZE):
                dst.writer.write(data)
                await dst.writer.drain()
                if inbound:
                    self._activity.bytes_in += len(data)
                else:
                    self._activity.bytes_out += len(data)
                self._activity.touch()
        except (ConnectionError, ssl.SSLError, OSError) as exc:
            logger.debug(
                "conn=%d %s stream error: %s", self.id, "client" if inbound else "upstream", exc
            )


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
