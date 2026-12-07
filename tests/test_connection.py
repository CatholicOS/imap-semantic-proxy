from __future__ import annotations

import asyncio
import contextlib
import os
import unittest.mock
from collections.abc import AsyncIterator, Callable
from pathlib import Path

import pytest
import trustme

from imap_semantic_proxy.imap.framing import read_line
from imap_semantic_proxy.proxy.connection import Connection, Endpoint
from imap_semantic_proxy.proxy.server import ProxyServer
from imap_semantic_proxy.proxy.tls import ServerTLS
from tests.helpers import (
    Handler,
    Upstream,
    client_context,
    echo_handler,
    make_config,
    start_proxy,
    write_cert,
)


@pytest.fixture
async def echo_upstream() -> AsyncIterator[Upstream]:
    up = Upstream(echo_handler)
    await up.start()
    yield up
    await up.stop()


async def test_bidirectional_forwarding(echo_upstream: Upstream) -> None:
    assert echo_upstream.server is not None
    port = echo_upstream.server.sockets[0].getsockname()[1]
    proxy = await start_proxy(make_config(port))
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        assert await r.readline() == b"* OK fake ready\r\n"
        # Non-synchronizing literals ({N+}): the client sends bytes immediately without
        # waiting for a '+' continuation.  Using {N} here would require the echo server
        # to issue proper '+' responses, which it does not.
        payload = b"".join(
            b"a%d APPEND INBOX {%d+}\r\n" % (i, 4000) + os.urandom(4000) + b"\r\n"
            for i in range(75)
        )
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


async def test_idle_timeout_mid_literal_closes_without_bye() -> None:
    """A BYE written inside a partly forwarded literal would be read as literal data."""

    async def stalled_literal(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        w.write(b"* OK ready\r\n* 1 FETCH (BODY[] {100}\r\n" + b"y" * 10)
        await w.drain()
        await r.read()  # never sends the other 90 bytes

    up = Upstream(stalled_literal)
    port = await up.start()
    proxy = await start_proxy(make_config(port, idle_timeout_s=0.3))
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        assert await r.readline() == b"* OK ready\r\n"
        assert await r.readline() == b"* 1 FETCH (BODY[] {100}\r\n"
        rest = await asyncio.wait_for(r.read(), 2)
        assert rest == b"y" * 10
        w.close()
    finally:
        await proxy.close()
        await up.stop()


async def test_slow_long_response_line_does_not_idle_out() -> None:
    """Progress inside one long line keeps the session alive, not only completed lines.

    Each burst exceeds the 64 KiB stream buffer limit, which is the granularity at which a
    partial line becomes visible to the proxy.
    """
    burst = b" 1234567" * 10_000  # 80 KB
    expected = b"* SEARCH" + burst * 8 + b"\r\n"

    async def trickle(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        w.write(b"* OK ready\r\n* SEARCH")
        await w.drain()
        for _ in range(8):  # 0.1 s apart: 0.8 s in total, longer than the 0.3 s idle timeout
            await asyncio.sleep(0.1)
            w.write(burst)
            await w.drain()
        w.write(b"\r\n")
        await w.drain()
        await r.read()

    up = Upstream(trickle)
    port = await up.start()
    proxy = await start_proxy(make_config(port, idle_timeout_s=0.3))
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        await r.readline()  # greeting
        assert await asyncio.wait_for(read_line(r), 3) == expected
        w.close()
    finally:
        await proxy.close()
        await up.stop()


async def test_slow_long_command_line_does_not_idle_out(echo_upstream: Upstream) -> None:
    """The same holds for a long command line arriving slowly from the client."""
    assert echo_upstream.server is not None
    port = echo_upstream.server.sockets[0].getsockname()[1]
    proxy = await start_proxy(make_config(port, idle_timeout_s=0.3))
    burst = b" ALL" * 20_000  # 80 KB
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        await r.readline()  # greeting
        w.write(b"a1 SEARCH")
        for _ in range(8):  # 0.1 s apart: 0.8 s in total, longer than the 0.3 s idle timeout
            await asyncio.sleep(0.1)
            w.write(burst)
            await w.drain()
        w.write(b"\r\n")
        await w.drain()
        assert await asyncio.wait_for(read_line(r), 3) == b"a1 SEARCH" + burst * 8 + b"\r\n"
        w.close()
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
        text = proxy.metrics.render()
        assert "imap_semantic_proxy_connections_rejected_total 1\n" in text
        assert "imap_semantic_proxy_connections_active 1\n" in text
    finally:
        await proxy.close()


async def test_tls_listener(echo_upstream: Upstream, tmp_path: Path) -> None:
    assert echo_upstream.server is not None
    port = echo_upstream.server.sockets[0].getsockname()[1]
    ca = trustme.CA()
    cert, key = write_cert(ca, tmp_path)
    client_ctx = client_context(ca)
    proxy = await start_proxy(make_config(port), ServerTLS(cert, key))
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
    # One endless untagged data line: the proxy streams it rather than reading it whole.
    w.write(b"* OK fake ready\r\n* SEARCH ")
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
        # The proxy closes this socket with the greeting unread, which may arrive as a reset
        # rather than an EOF; either way the socket was closed.
        with contextlib.suppress(ConnectionResetError):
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


# -- long upstream lines (issue #22) ----------------------------------------------------------


async def serve(handler: Handler, **proxy_config: float) -> tuple[Upstream, ProxyServer]:
    up = Upstream(handler)
    port = await up.start()
    proxy = await start_proxy(make_config(port, **proxy_config))
    return up, proxy


_LAG = 2 * 64 * 1024  # what a stalled streamed line may keep back: up to one reader buffer


async def test_long_data_line_is_streamed() -> None:
    """A long untagged data line reaches the client before upstream has even finished it."""
    body = b" 1234567" * (2 * 1024 * 1024)  # 16 MiB
    release = asyncio.Event()

    async def handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        w.write(b"* OK ready\r\n* SEARCH" + body)
        await w.drain()
        await release.wait()
        w.write(b"\r\n* 3 EXISTS\r\n")
        await w.drain()
        await r.read()

    up, proxy = await serve(handler)
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        assert await r.readline() == b"* OK ready\r\n"
        # All but the reader's last buffer (64 KiB) of the unterminated line arrives: the
        # proxy does not wait for the line's end.
        expected = b"* SEARCH" + body + b"\r\n"
        head = await asyncio.wait_for(r.readexactly(len(expected) - _LAG), 10)
        release.set()
        rest = await asyncio.wait_for(r.readexactly(_LAG), 2)
        assert head + rest == expected
        assert await asyncio.wait_for(r.readline(), 2) == b"* 3 EXISTS\r\n"
        w.close()
    finally:
        await proxy.close()
        await up.stop()


@pytest.fixture
def small_upstream_buffer(monkeypatch: pytest.MonkeyPatch) -> int:
    """Read upstream with a 1 KiB buffer limit, so lines split where upstream pauses."""
    limit = 1024

    async def connect(self: Connection) -> Endpoint:
        up = self.config.upstream
        reader, writer = await asyncio.open_connection(up.host, up.port, limit=limit)
        return Endpoint(reader, writer)

    monkeypatch.setattr(Connection, "_connect_upstream", connect)
    return limit


async def test_literal_marker_split_across_parts(small_upstream_buffer: int) -> None:
    # Literal data that would be rewritten if it were mistaken for a response line.
    literal = b"\r\n* CAPABILITY IMAP4rev1 COMPRESS=DEFLATE\r\n"
    pad = b"p" * (3 * small_upstream_buffer)
    writes = [
        b'* 1 FETCH (X-PAD "' + pad + b'" BODY[] {' + b"%d" % len(literal),
        b"}\r\n" + literal[:10],
        literal[10:] + b' X-PAD "' + pad + b'" BODY[TEXT] ~{',
        b"%d}\r\n" % len(literal) + literal + b")\r\n",
    ]

    async def handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        w.write(b"* OK ready\r\n")
        for data in writes:
            w.write(data)
            await w.drain()
            await asyncio.sleep(0.1)  # the proxy reads each write as its own part
        w.write(b"* 2 EXISTS\r\n")
        await w.drain()
        await r.read()

    up, proxy = await serve(handler)
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        await r.readline()  # greeting
        expected = b"".join(writes) + b"* 2 EXISTS\r\n"
        assert await asyncio.wait_for(r.readexactly(len(expected)), 5) == expected
        w.close()
    finally:
        await proxy.close()
        await up.stop()


async def test_long_capability_line_is_still_rewritten() -> None:
    caps = b" X-" + b" X-".join(b"%06d" % i for i in range(20_000))  # about 180 KB
    line = b"* CAPABILITY IMAP4rev1" + caps + b" COMPRESS=DEFLATE\r\n"

    async def handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        w.write(b"* OK ready\r\n" + line)
        await w.drain()
        await r.read()

    up, proxy = await serve(handler)
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        await r.readline()  # greeting
        got = await asyncio.wait_for(read_line(r), 5)
        assert got == b"* CAPABILITY IMAP4rev1" + caps + b"\r\n"  # COMPRESS removed
        w.close()
    finally:
        await proxy.close()
        await up.stop()


@pytest.mark.parametrize(
    "start",
    [
        b"* OK [CAPABILITY IMAP4rev1 STARTTLS",  # a greeting that must be rewritten
        b"a1 OK [CAPABILITY IMAP4rev1",  # a tagged completion
    ],
)
async def test_over_limit_whole_line_ends_session(
    start: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("imap_semantic_proxy.proxy.connection._MAX_WHOLE_RESPONSE_LINE", 200_000)
    first = b"" if start.startswith(b"*") else b"* OK ready\r\n"

    async def handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        w.write(first + start + b" X" * 150_000 + b"]\r\n")
        await w.drain()
        await r.read()

    up, proxy = await serve(handler)
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        if first:
            assert await r.readline() == first
        # Nothing of the line is forwarded unrewritten; the session ends instead.
        rest = await asyncio.wait_for(r.read(), 5)
        assert rest == b"* BYE [LIMIT] Upstream response too long\r\n"
        w.close()
    finally:
        await proxy.close()
        await up.stop()


async def test_idle_timeout_inside_streamed_line_closes_without_bye() -> None:
    partial = b"* SEARCH" + b" 1234567" * 125_000  # 1 MB, never finished

    async def handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        w.write(b"* OK ready\r\n" + partial)
        await w.drain()
        await r.read()

    up, proxy = await serve(handler, idle_timeout_s=0.3)
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        await r.readline()  # greeting
        got = await asyncio.wait_for(r.read(), 3)
        assert len(got) >= len(partial) - _LAG
        assert partial.startswith(got)  # no BYE inside the partly forwarded line
        w.close()
    finally:
        await proxy.close()
        await up.stop()


async def test_long_continuation_request_carries_no_literal() -> None:
    """A "{4}" at the end of a long "+" line is text: the next line is a response."""
    plus = b"+ " + b"x" * 70_000 + b" {4}\r\n"

    async def handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        w.write(b"* OK ready\r\n" + plus + b"* CAPABILITY IMAP4rev1 COMPRESS=DEFLATE\r\n")
        await w.drain()
        await r.read()

    up, proxy = await serve(handler)
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        await r.readline()  # greeting
        assert await asyncio.wait_for(read_line(r), 5) == plus
        # Read as a response line, so it is rewritten (COMPRESS removed).
        assert await asyncio.wait_for(r.readline(), 5) == b"* CAPABILITY IMAP4rev1\r\n"
        w.close()
    finally:
        await proxy.close()
        await up.stop()
