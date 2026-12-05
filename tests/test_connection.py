from __future__ import annotations

import asyncio
import contextlib
import os
import ssl
import unittest.mock
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import replace

import pytest
import trustme

from imap_semantic_proxy.config import Config, ListenConfig, ProxyConfig, UpstreamConfig
from imap_semantic_proxy.proxy.connection import Connection, Endpoint
from imap_semantic_proxy.proxy.server import ProxyServer

Handler = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


class Upstream:
    """A tiny scripted TCP server standing in for Dovecot."""

    def __init__(self, handler: Handler) -> None:
        self.handler = handler
        self.server: asyncio.Server | None = None
        self.closed = asyncio.Event()
        self.connections = 0

    async def _handle(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        self.connections += 1
        try:
            await self.handler(r, w)
        finally:
            w.close()
            self.closed.set()

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        return self.server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        assert self.server is not None
        self.server.close()


async def echo_handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
    w.write(b"* OK fake ready\r\n")
    await w.drain()
    while data := await r.read(65536):
        w.write(data)
        await w.drain()


def make_config(upstream_port: int, **proxy: float) -> Config:
    return Config(
        listen=ListenConfig(host="127.0.0.1", port=0),
        upstream=UpstreamConfig(host="127.0.0.1", port=upstream_port),
        proxy=replace(ProxyConfig(connection_timeout_s=5), **proxy),
    )


@pytest.fixture
async def echo_upstream() -> AsyncIterator[Upstream]:
    up = Upstream(echo_handler)
    await up.start()
    yield up
    await up.stop()


async def start_proxy(config: Config, ssl_context: ssl.SSLContext | None = None) -> ProxyServer:
    server = ProxyServer(config, ssl_context)
    await server.start()
    return server


async def test_bidirectional_forwarding(echo_upstream: Upstream) -> None:
    assert echo_upstream.server is not None
    port = echo_upstream.server.sockets[0].getsockname()[1]
    proxy = await start_proxy(make_config(port))
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        assert await r.readline() == b"* OK fake ready\r\n"
        payload = os.urandom(300_000)
        w.write(payload)
        await w.drain()
        assert await r.readexactly(len(payload)) == payload
        w.close()
        await asyncio.wait_for(echo_upstream.closed.wait(), 2)
    finally:
        await proxy.close()


async def test_upstream_unavailable_sends_bye() -> None:
    sock_srv = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
    port = sock_srv.sockets[0].getsockname()[1]
    sock_srv.close()
    await sock_srv.wait_closed()
    proxy = await start_proxy(make_config(port))
    try:
        r, _w = await asyncio.open_connection("127.0.0.1", proxy.port)
        line = await asyncio.wait_for(r.readline(), 2)
        assert line.startswith(b"* BYE")
        assert await asyncio.wait_for(r.read(), 2) == b""
    finally:
        await proxy.close()


async def test_upstream_eof_closes_client() -> None:
    async def handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        w.write(b"* BYE going away\r\n")
        await w.drain()

    up = Upstream(handler)
    port = await up.start()
    proxy = await start_proxy(make_config(port))
    try:
        r, _w = await asyncio.open_connection("127.0.0.1", proxy.port)
        assert await asyncio.wait_for(r.read(), 2) == b"* BYE going away\r\n"
        # Wait until session cleanup completes using the drain event.
        await asyncio.wait_for(proxy._connections_drained.wait(), 2)
        assert not proxy.connections
    finally:
        await proxy.close()
        await up.stop()


async def test_client_eof_closes_upstream(echo_upstream: Upstream) -> None:
    assert echo_upstream.server is not None
    port = echo_upstream.server.sockets[0].getsockname()[1]
    proxy = await start_proxy(make_config(port))
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        await r.readline()
        w.close()
        await asyncio.wait_for(echo_upstream.closed.wait(), 2)
    finally:
        await proxy.close()


async def test_idle_timeout(echo_upstream: Upstream) -> None:
    assert echo_upstream.server is not None
    port = echo_upstream.server.sockets[0].getsockname()[1]
    proxy = await start_proxy(make_config(port, idle_timeout_s=0.3))
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        await r.readline()
        # Activity keeps the session alive past the timeout...
        for _ in range(3):
            await asyncio.sleep(0.15)
            w.write(b"a1 NOOP\r\n")
            await w.drain()
            assert await r.readline() == b"a1 NOOP\r\n"
        # ...silence does not.
        rest = await asyncio.wait_for(r.read(), 2)
        assert rest.startswith(b"* BYE")
    finally:
        await proxy.close()


async def test_max_connections(echo_upstream: Upstream) -> None:
    assert echo_upstream.server is not None
    port = echo_upstream.server.sockets[0].getsockname()[1]
    proxy = await start_proxy(make_config(port, max_connections=1))
    try:
        r1, _w1 = await asyncio.open_connection("127.0.0.1", proxy.port)
        assert await r1.readline() == b"* OK fake ready\r\n"
        r2, _w2 = await asyncio.open_connection("127.0.0.1", proxy.port)
        assert (await asyncio.wait_for(r2.readline(), 2)).startswith(b"* BYE")
    finally:
        await proxy.close()


async def test_tls_listener(echo_upstream: Upstream) -> None:
    assert echo_upstream.server is not None
    port = echo_upstream.server.sockets[0].getsockname()[1]
    ca = trustme.CA()
    server_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ca.issue_cert("localhost").configure_cert(server_ctx)
    client_ctx = ssl.create_default_context()
    ca.configure_trust(client_ctx)
    proxy = await start_proxy(make_config(port), server_ctx)
    try:
        r, w = await asyncio.open_connection(
            "127.0.0.1", proxy.port, ssl=client_ctx, server_hostname="localhost"
        )
        assert await r.readline() == b"* OK fake ready\r\n"
        w.write(b"a1 CAPABILITY\r\n")
        await w.drain()
        assert await r.readline() == b"a1 CAPABILITY\r\n"
        w.close()
    finally:
        await proxy.close()


async def flood_handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
    """Upstream that writes far more than a non-reading client's socket buffers can hold."""
    w.write(b"* OK fake ready\r\n")
    chunk = b"x" * 65536
    with contextlib.suppress(ConnectionError):
        for _ in range(1024):  # 64 MiB
            w.write(chunk)
            await w.drain()


async def wait_until(predicate: Callable[[], bool], limit_s: float) -> None:
    async with asyncio.timeout(limit_s):
        while not predicate():  # noqa: ASYNC110 - polling state no event exposes
            await asyncio.sleep(0.01)


async def stuck_session(proxy: ProxyServer) -> tuple[Connection, asyncio.StreamWriter]:
    """Open a session whose client never reads, then wait until the proxy cannot flush to it.

    Loopback socket buffers grow on demand, so the proxy's write buffer counts as stuck only
    once it has stayed above the high-water mark for a while.
    """
    known = set(proxy.connections)
    _r, w = await asyncio.open_connection("127.0.0.1", proxy.port, limit=1024)
    await wait_until(lambda: bool(set(proxy.connections) - known), 2)
    (conn,) = set(proxy.connections) - known
    transport = conn.client.writer.transport
    high = transport.get_write_buffer_limits()[1]
    full_since: list[float] = []
    loop = asyncio.get_running_loop()

    def stuck() -> bool:
        if transport.get_write_buffer_size() <= high:
            full_since.clear()
            return False
        if not full_since:
            full_since.append(loop.time())
        return loop.time() - full_since[0] > 0.3

    await wait_until(stuck, 10)
    return conn, w


def socket_released(conn: Connection) -> bool:
    sock = conn.client.writer.get_extra_info("socket")
    return sock is not None and sock.fileno() == -1


@pytest.fixture
async def flood_upstream() -> AsyncIterator[Upstream]:
    up = Upstream(flood_handler)
    await up.start()
    yield up
    await up.stop()


@pytest.fixture
def short_close_timeout(monkeypatch: pytest.MonkeyPatch) -> float:
    monkeypatch.setattr("imap_semantic_proxy.proxy.connection._CLOSE_TIMEOUT_S", 0.3)
    return 0.3


async def test_close_aborts_transport_of_client_that_stops_reading(
    flood_upstream: Upstream, short_close_timeout: float
) -> None:
    """A graceful close never completes while unsent data is buffered; the socket must be freed.

    Regression: close() suppressed the wait_closed() timeout and returned, leaving the
    transport (and its file descriptor) open after the session was dropped from
    ``connections`` and no longer counted against ``max_connections``.
    """
    assert flood_upstream.server is not None
    port = flood_upstream.server.sockets[0].getsockname()[1]
    proxy = await start_proxy(make_config(port))
    try:
        conn, client = await stuck_session(proxy)
        await asyncio.wait_for(conn.close(), short_close_timeout + 2)
        await asyncio.sleep(0)  # abort() releases the socket on the next loop iteration
        assert socket_released(conn)
        client.close()
    finally:
        await proxy.close()


async def test_cancelled_close_still_releases_socket(
    flood_upstream: Upstream, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cancelling close() mid-wait (shutdown cancels handler tasks) must not leak the socket."""
    monkeypatch.setattr("imap_semantic_proxy.proxy.connection._CLOSE_TIMEOUT_S", 60)
    assert flood_upstream.server is not None
    port = flood_upstream.server.sockets[0].getsockname()[1]
    proxy = await start_proxy(make_config(port))
    try:
        conn, client = await stuck_session(proxy)
        closing = asyncio.create_task(conn.close())
        await asyncio.sleep(0.05)
        assert not closing.done()
        closing.cancel()
        with pytest.raises(asyncio.CancelledError):
            await closing
        await asyncio.sleep(0)
        released = socket_released(conn)
        client.close()
        assert released
    finally:
        # Keep teardown bounded even if a regression leaves the socket stuck.
        monkeypatch.setattr("imap_semantic_proxy.proxy.connection._CLOSE_TIMEOUT_S", 0.3)
        await asyncio.wait_for(proxy.close(), 5)


async def test_server_close_bounded_by_slowest_session(
    flood_upstream: Upstream, short_close_timeout: float
) -> None:
    """Shutdown closes stuck sessions concurrently: total time ~ one close timeout, not N.

    Regression: ProxyServer.close() awaited each session's close() in turn, so N stuck
    clients delayed shutdown by N * timeout.
    """
    assert flood_upstream.server is not None
    port = flood_upstream.server.sockets[0].getsockname()[1]
    proxy = await start_proxy(make_config(port))
    sessions = [await stuck_session(proxy) for _ in range(4)]
    loop = asyncio.get_running_loop()
    start = loop.time()
    await asyncio.wait_for(proxy.close(), 4 * short_close_timeout + 2)
    elapsed = loop.time() - start
    assert elapsed < 2 * short_close_timeout, f"shutdown took {elapsed:.2f}s"
    await asyncio.sleep(0)
    for conn, client in sessions:
        assert socket_released(conn)
        client.close()


async def test_upstream_connected_during_close_is_closed() -> None:
    """An upstream socket that finishes connecting after close() must be closed explicitly.

    Regression: run() assigned the endpoint after close() had already run, so nothing ever
    closed the upstream writer. The test keeps the endpoint alive itself so the writer's
    finalizer cannot close it and hide a missing close.
    """
    upstream_eof = asyncio.Event()

    async def handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        w.write(b"* OK fake ready\r\n")
        await w.drain()
        await r.read()
        upstream_eof.set()

    up = Upstream(handler)
    port = await up.start()
    proxy = await start_proxy(make_config(port))

    connected = asyncio.Event()
    release = asyncio.Event()
    endpoints: list[Endpoint] = []
    orig_connect = Connection._connect_upstream

    async def stalled_connect(self: Connection) -> Endpoint:
        endpoint = await orig_connect(self)
        endpoints.append(endpoint)
        connected.set()
        await release.wait()
        return endpoint

    try:
        with unittest.mock.patch.object(Connection, "_connect_upstream", stalled_connect):
            _r, client = await asyncio.open_connection("127.0.0.1", proxy.port)
            await asyncio.wait_for(connected.wait(), 2)
            (conn,) = proxy.connections
            await conn.close()  # sees no upstream yet
            release.set()
            await asyncio.wait_for(proxy._connections_drained.wait(), 2)  # run() returned

        (endpoint,) = endpoints
        assert conn.upstream is None
        assert endpoint.writer.is_closing()
        await asyncio.wait_for(upstream_eof.wait(), 2)
        client.close()
    finally:
        await proxy.close()
        await up.stop()


async def test_cancelled_close_before_helpers_run_releases_sockets(
    flood_upstream: Upstream, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cancelling close() before _close_writer bodies start still releases all sockets.

    Regression: without catching CancelledError in close(), if asyncio.gather() propagated
    cancellation to child tasks before they ran, writer.close() and transport.abort() were
    never called, leaking file descriptors.  One event-loop yield is enough for close() to
    start and schedule the gather, but may not be enough for each child task to begin running.
    """
    monkeypatch.setattr("imap_semantic_proxy.proxy.connection._CLOSE_TIMEOUT_S", 60)
    assert flood_upstream.server is not None
    port = flood_upstream.server.sockets[0].getsockname()[1]
    proxy = await start_proxy(make_config(port))
    try:
        conn, client = await stuck_session(proxy)
        closing = asyncio.create_task(conn.close())
        await asyncio.sleep(0)  # let close() start; child tasks scheduled but may not have run
        closing.cancel()
        with pytest.raises(asyncio.CancelledError):
            await closing
        await asyncio.sleep(0)  # let transport.abort() take effect
        released = socket_released(conn)
        assert conn.upstream is not None
        upstream_sock = conn.upstream.writer.get_extra_info("socket")
        upstream_released = upstream_sock is not None and upstream_sock.fileno() == -1
        client.close()
        assert released
        assert upstream_released
    finally:
        monkeypatch.setattr("imap_semantic_proxy.proxy.connection._CLOSE_TIMEOUT_S", 0.3)
        await asyncio.wait_for(proxy.close(), 5)
