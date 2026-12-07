"""asyncio listener that accepts client connections and dispatches them to the relay."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import signal
import ssl

from imap_semantic_proxy.config import Config
from imap_semantic_proxy.monitoring.http import MonitoringServer
from imap_semantic_proxy.monitoring.metrics import Metrics
from imap_semantic_proxy.proxy.connection import Connection
from imap_semantic_proxy.proxy.tls import ServerTLS, build_upstream_context, upgrade_to_tls
from imap_semantic_proxy.semantic.client import SemanticClient

__all__ = ["ProxyServer", "run"]

logger = logging.getLogger(__name__)


class ProxyServer:
    """The listening side of the proxy.

    Attributes:
        config: The proxy configuration.
        tls: Client-facing TLS, or ``None`` for a plain-text listener.
        semantic: Semantic API client shared by all connections, or ``None`` for a fully
            transparent proxy.
        connections: Connections currently being served.
        metrics: Metrics shared by all connections.
    """

    config: Config
    tls: ServerTLS | None
    semantic: SemanticClient | None
    connections: set[Connection]
    metrics: Metrics

    def __init__(
        self,
        config: Config,
        tls: ServerTLS | None = None,
        semantic: SemanticClient | None = None,
        metrics: Metrics | None = None,
    ) -> None:
        """Create a server; call :meth:`start` to bind.

        Args:
            config: The proxy configuration.
            tls: Client-facing TLS. With ``config.listen.tls.starttls`` the listener is plain
                text and the context is used for ``STARTTLS``; otherwise TLS is implicit.
                When omitted, it is built from ``config.listen.tls``, so a configured
                certificate is never ignored.
            semantic: Semantic API client for ``~`` searches. The caller owns it and closes it.
            metrics: Metrics to update; a new set when omitted.

        Raises:
            OSError: If a configured certificate or key cannot be read.
            ssl.SSLError: If a configured certificate or key is invalid.
        """
        self.config = config
        self.tls = tls if tls is not None else ServerTLS.from_config(config)
        self.semantic = semantic
        self.connections = set()
        self.metrics = metrics if metrics is not None else Metrics()
        self.metrics.active_connections = lambda: len(self.connections)
        self._upstream_context = build_upstream_context(config.upstream)
        self._server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self._connections_drained = asyncio.Event()
        self._connections_drained.set()  # initially empty
        self._pending: int = 0  # connections completing an implicit TLS handshake

    @property
    def upstream_context(self) -> ssl.SSLContext | None:
        """The client TLS context for Dovecot, or ``None`` for plain TCP."""
        return self._upstream_context

    @property
    def implicit_tls(self) -> bool:
        """Whether TLS starts with the first byte of each connection."""
        return self.tls is not None and not self.config.listen.tls.starttls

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

    def reload_tls(self) -> bool:
        """Reload the client-facing certificate without dropping connections.

        Returns:
            ``True`` if the certificate was reloaded.
        """
        return self.tls.reload() if self.tls is not None else False

    async def start(self) -> None:
        """Bind the listening socket and start accepting connections."""
        listen = self.config.listen
        # Never pass ssl= to start_server for implicit TLS.  Instead the handshake is done
        # manually inside _handle so that admission control (max_connections) can run before
        # the CPU-intensive TLS handshake begins.
        self._server = await asyncio.start_server(
            self._handle,
            None if listen.host == "*" else listen.host,
            listen.port,
        )
        mode = "implicit TLS" if self.implicit_tls else "STARTTLS" if self.tls else "plain"
        logger.info(
            "listening on %s (%s), upstream %s:%d%s",
            ", ".join(f"{h}:{p}" for h, p in self.sockets),
            mode,
            self.config.upstream.host,
            self.config.upstream.port,
            " (TLS)" if self._upstream_context else "",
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
        # Admission: count established sessions + connections currently in a TLS handshake.
        if len(self.connections) + self._pending >= self.config.proxy.max_connections:
            logger.warning("connection limit (%d) reached", self.config.proxy.max_connections)
            self.metrics.connection_rejected()
            if not self.implicit_tls:
                # Plain / STARTTLS connections: send a readable rejection before closing.
                with contextlib.suppress(Exception):
                    writer.write(b"* BYE [UNAVAILABLE] Too many connections\r\n")
                    await asyncio.wait_for(writer.drain(), timeout=5)
            writer.close()
            return
        # Register the task before the TLS handshake so that ProxyServer.close() can cancel
        # it even while the handshake is in progress (pending handshakes otherwise escape
        # the shutdown).
        if task is not None:
            self._tasks.add(task)
        try:
            if self.implicit_tls:
                # Do the TLS handshake here (not in start_server) so it is counted above.
                assert self.tls is not None
                self._pending += 1
                try:
                    await upgrade_to_tls(
                        writer,
                        self.tls.context,
                        handshake_timeout=self.config.proxy.connection_timeout_s,
                    )
                except (OSError, ssl.SSLError, TimeoutError) as exc:
                    logger.debug("implicit TLS handshake failed: %s", exc)
                    with contextlib.suppress(Exception):
                        writer.close()
                    return
                except BaseException:
                    # Cancellation or other unexpected error: release resources.
                    with contextlib.suppress(Exception):
                        writer.close()
                    raise
                finally:
                    self._pending -= 1
            conn = Connection(
                reader,
                writer,
                self.config,
                starttls_context=(
                    (lambda: self.tls.context)  # type: ignore[union-attr]
                    if self.tls is not None and not self.implicit_tls
                    else None
                ),
                upstream_context=self._upstream_context,
                semantic=self.semantic,
                metrics=self.metrics,
            )
            self.metrics.connection_opened()
            self.connections.add(conn)
            self._connections_drained.clear()
            try:
                await conn.run()
            finally:
                self.connections.discard(conn)
                if not self.connections:
                    self._connections_drained.set()
        finally:
            if task is not None:
                self._tasks.discard(task)


async def run(config: Config) -> None:
    """Run the proxy until SIGINT or SIGTERM; reload TLS certificates on SIGHUP.

    Args:
        config: The proxy configuration.
    """
    semantic = SemanticClient.from_config(config.semantic) if config.semantic.enabled else None
    if semantic is not None and not await semantic.health():
        logger.warning(
            "semantic API at %s is not healthy; ~ searches will fall back to Dovecot until it is",
            config.semantic.url,
        )
    server: ProxyServer | None = None
    monitoring: MonitoringServer | None = None
    try:
        server = ProxyServer(config, semantic=semantic)
        await server.start()
        if config.monitoring.enabled:
            monitoring = MonitoringServer(
                config,
                server.metrics,
                semantic.health if semantic is not None else None,
                upstream_context=server.upstream_context,
            )
            await monitoring.start()
    except BaseException:
        if server is not None:
            await server.close()
        if semantic is not None:
            await semantic.aclose()
        raise
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop.set)
    with contextlib.suppress(NotImplementedError, AttributeError):
        loop.add_signal_handler(signal.SIGHUP, server.reload_tls)
    try:
        await stop.wait()
        logger.info("shutting down")
    finally:
        if monitoring is not None:
            await monitoring.close()
        await server.close()
        if semantic is not None:
            await semantic.aclose()
