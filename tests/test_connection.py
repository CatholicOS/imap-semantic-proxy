from __future__ import annotations

import asyncio
import os
import ssl
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import replace

import pytest
import trustme

from imap_semantic_proxy.config import Config, ListenConfig, ProxyConfig, UpstreamConfig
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
        await asyncio.sleep(0)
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
