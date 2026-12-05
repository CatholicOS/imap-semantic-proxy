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
from imap_semantic_proxy.proxy.connection import Connection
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


async def test_server_close_sessions_concurrently(echo_upstream: Upstream) -> None:
    """ProxyServer.close() must close all active sessions concurrently, not sequentially.

    Regression for: sequential ``for conn in connections: await conn.close()`` loop
    that would serialize TLS close delays and make shutdown time proportional to N.
    """
    assert echo_upstream.server is not None
    port = echo_upstream.server.sockets[0].getsockname()[1]
    proxy = await start_proxy(make_config(port))
    r1, w1 = await asyncio.open_connection("127.0.0.1", proxy.port)
    r2, w2 = await asyncio.open_connection("127.0.0.1", proxy.port)
    await r1.readline()
    await r2.readline()

    close_delay = 0.3  # seconds per session close
    orig_close = Connection.close

    async def slow_close(self: Connection) -> None:
        await asyncio.sleep(close_delay)
        await orig_close(self)

    with unittest.mock.patch.object(Connection, "close", slow_close):
        start = asyncio.get_event_loop().time()
        await asyncio.wait_for(proxy.close(), timeout=close_delay * 2 + 1.0)
        elapsed = asyncio.get_event_loop().time() - start

    # Sequential close would take >= 2 * close_delay; concurrent close takes ~close_delay.
    assert elapsed < close_delay * 2 - 0.05, (
        f"close() took {elapsed:.3f}s — sessions were not closed concurrently"
    )

    for w in (w1, w2):
        with contextlib.suppress(Exception):
            w.close()


async def test_upstream_connected_during_shutdown_is_closed(echo_upstream: Upstream) -> None:
    """An upstream socket that connects while _closed is True must not leak.

    Regression for: ``self.upstream = await self._connect_upstream()`` without
    checking ``_closed`` first, which left the upstream writer unclosed when
    ``proxy.close()`` ran between the connect and the assignment.
    """
    assert echo_upstream.server is not None
    port = echo_upstream.server.sockets[0].getsockname()[1]
    proxy = await start_proxy(make_config(port))

    connect_returned = asyncio.Event()
    allow_proceed = asyncio.Event()
    orig_connect = Connection._connect_upstream

    async def stalling_connect(self: Connection):
        endpoint = await orig_connect(self)
        # Signal that the upstream connect has returned an Endpoint, then pause
        # so the test can call proxy.close() before the assignment executes.
        connect_returned.set()
        await allow_proceed.wait()
        return endpoint

    with unittest.mock.patch.object(Connection, "_connect_upstream", stalling_connect):
        # Open a client connection; _handle will pause inside stalling_connect.
        client_task = asyncio.create_task(asyncio.open_connection("127.0.0.1", proxy.port))
        await asyncio.wait_for(connect_returned.wait(), 2)

        # Shut the proxy down while the upstream endpoint has been created but
        # not yet assigned to self.upstream.
        close_task = asyncio.create_task(proxy.close())
        await asyncio.sleep(0)  # let close() set _closed on the connection

        allow_proceed.set()
        await asyncio.wait_for(close_task, 5)

    assert not proxy.connections

    client_task.cancel()
    with contextlib.suppress(Exception):
        await client_task
    # The upstream handler should have been reached and its connection closed.
    await asyncio.wait_for(echo_upstream.closed.wait(), 2)
