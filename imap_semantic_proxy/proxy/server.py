"""asyncio listener that accepts client connections and dispatches them to the relay."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import signal
import ssl

from imap_semantic_proxy.config import Config
from imap_semantic_proxy.proxy.connection import Connection

__all__ = ["ProxyServer", "build_server_ssl_context", "run"]

logger = logging.getLogger(__name__)


def build_server_ssl_context(config: Config) -> ssl.SSLContext | None:
    """Build the client-facing TLS context from the configured certificate and key.

    Args:
        config: The proxy configuration.

    Returns:
        A server-side TLS context, or ``None`` when TLS is not configured.

    Raises:
        OSError: If the certificate or key cannot be read.
        ssl.SSLError: If the certificate or key is invalid.
    """
    tls = config.listen.tls
    if not tls.enabled:
        return None
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(tls.cert), str(tls.key))
    return ctx


class ProxyServer:
    """The listening side of the proxy.

    Attributes:
        config: The proxy configuration.
        ssl_context: Client-facing TLS context, or ``None`` for plain TCP.
        connections: Connections currently being served.
    """

    config: Config
    ssl_context: ssl.SSLContext | None
    connections: set[Connection]

    def __init__(self, config: Config, ssl_context: ssl.SSLContext | None = None) -> None:
        self.config = config
        self.ssl_context = ssl_context
        self.connections = set()
        self._server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self._connections_drained = asyncio.Event()
        self._connections_drained.set()  # initially empty

    @property
    def sockets(self) -> list[tuple[str, int]]:
        """The bound ``(host, port)`` addresses; useful when listening on port 0."""
        if self._server is None:
            return []
        return [s.getsockname()[:2] for s in self._server.sockets]

    @property
    def port(self) -> int:
        """The first bound port."""
        return self.sockets[0][1]

    async def start(self) -> None:
        """Bind the listening socket and start accepting connections."""
        listen = self.config.listen
        self._server = await asyncio.start_server(
            self._handle,
            listen.host,
            listen.port,
            ssl=self.ssl_context,
            ssl_handshake_timeout=(
                self.config.proxy.connection_timeout_s if self.ssl_context else None
            ),
        )
        logger.info(
            "listening on %s (%s), upstream %s:%d",
            ", ".join(f"{h}:{p}" for h, p in self.sockets),
            "TLS" if self.ssl_context else "plain",
            self.config.upstream.host,
            self.config.upstream.port,
        )

    async def serve_forever(self) -> None:
        """Start (if needed) and serve until cancelled."""
        if self._server is None:
            await self.start()
        assert self._server is not None
        await self._server.serve_forever()

    async def close(self) -> None:
        """Stop accepting connections and close all active sessions."""
        if self._server is not None:
            self._server.close()
        await asyncio.gather(
            *(conn.close() for conn in list(self.connections)),
            return_exceptions=True,
        )
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        if self._server is not None:
            with contextlib.suppress(Exception):
                await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if len(self.connections) >= self.config.proxy.max_connections:
            logger.warning("connection limit (%d) reached", self.config.proxy.max_connections)
            with contextlib.suppress(Exception):
                writer.write(b"* BYE [UNAVAILABLE] Too many connections\r\n")
                await asyncio.wait_for(writer.drain(), timeout=5)
            writer.close()
            return
        conn = Connection(reader, writer, self.config)
        self.connections.add(conn)
        self._connections_drained.clear()
        if task is not None:
            self._tasks.add(task)
        try:
            await conn.run()
        finally:
            self.connections.discard(conn)
            if not self.connections:
                self._connections_drained.set()
            if task is not None:
                self._tasks.discard(task)


async def run(config: Config) -> None:
    """Run the proxy until SIGINT or SIGTERM.

    Args:
        config: The proxy configuration.
    """
    server = ProxyServer(config, build_server_ssl_context(config))
    await server.start()
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop.set)
    try:
        await stop.wait()
        logger.info("shutting down")
    finally:
        await server.close()
