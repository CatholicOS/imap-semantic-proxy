"""Metrics, the health/metrics HTTP endpoint, JSON logging, and fallback while the API is down."""

from __future__ import annotations

import asyncio
import json
import logging
import socket
import ssl
import sys
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
import trustme

from imap_semantic_proxy.__main__ import configure_logging
from imap_semantic_proxy.config import Config, MonitoringConfig, UpstreamConfig
from imap_semantic_proxy.monitoring.http import MonitoringServer, check_upstream
from imap_semantic_proxy.monitoring.logs import JsonFormatter
from imap_semantic_proxy.monitoring.metrics import Metrics
from imap_semantic_proxy.semantic.client import SemanticClient
from tests.fake_imap import FakeImapServer, make_message
from tests.helpers import Upstream, client_context, make_config, start_proxy, write_cert
from tests.imap_client import ImapClient

# -- metrics ----------------------------------------------------------------------------------


def samples(text: str) -> dict[str, float]:
    """Parse exposition text into {"name{labels}": value}."""
    out = {}
    for line in text.splitlines():
        if line and not line.startswith("#"):
            name, value = line.rsplit(" ", 1)
            out[name] = float(value)
    return out


def test_metrics_render() -> None:
    m = Metrics()
    m.active_connections = lambda: 3
    m.connection_opened()
    m.connection_opened()
    m.connection_rejected()
    m.search("semantic")
    m.search("fallback", "api_error")
    m.search("fallback", "api_error")
    m.search("passthrough")
    m.api_request("ok", 0.01)  # on a bucket bound: counted in that bucket
    m.api_request("ok", 0.3)
    m.api_request("timeout", 12.0)  # beyond the last bound: only +Inf
    m.add_bytes(inbound=10, outbound=250)
    text = m.render()
    assert text.endswith("\n")
    assert "# TYPE imap_semantic_proxy_searches_total counter" in text
    assert "# TYPE imap_semantic_proxy_semantic_api_latency_seconds histogram" in text
    got = samples(text)
    p = "imap_semantic_proxy_"
    assert got[p + "connections_active"] == 3
    assert got[p + "connections_total"] == 2
    assert got[p + "connections_rejected_total"] == 1
    assert got[p + 'searches_total{path="semantic"}'] == 1
    assert got[p + 'searches_total{path="fallback",reason="api_error"}'] == 2
    assert got[p + 'searches_total{path="passthrough"}'] == 1
    assert got[p + 'semantic_api_requests_total{outcome="ok"}'] == 2
    assert got[p + 'semantic_api_requests_total{outcome="timeout"}'] == 1
    h = p + "semantic_api_latency_seconds"
    assert got[h + '_bucket{le="0.01"}'] == 1
    assert got[h + '_bucket{le="0.25"}'] == 1
    assert got[h + '_bucket{le="0.5"}'] == 2
    assert got[h + '_bucket{le="10"}'] == 2
    assert got[h + '_bucket{le="+Inf"}'] == 3
    assert got[h + "_count"] == 3
    assert got[h + "_sum"] == pytest.approx(12.31)
    assert got[p + "bytes_received_total"] == 10
    assert got[p + "bytes_sent_total"] == 250


def test_api_outcomes_exported_from_start() -> None:
    # So an error-rate ratio is 0 rather than empty before the first failure.
    got = samples(Metrics().render())
    for outcome in ("ok", "error", "timeout"):
        assert got[f'imap_semantic_proxy_semantic_api_requests_total{{outcome="{outcome}"}}'] == 0


def test_metrics_label_escaping() -> None:
    m = Metrics()
    m.search("fallback", 'a"b\\c\nd')
    assert 'reason="a\\"b\\\\c\\nd"' in m.render()


# -- JSON logging -----------------------------------------------------------------------------


def test_json_formatter_includes_extra_fields() -> None:
    record = logging.makeLogRecord(
        {
            "name": "imap_semantic_proxy.x",
            "levelno": logging.INFO,
            "levelname": "INFO",
            "msg": "conn=%d closed",
            "args": (7,),
            "event": "connection_closed",
            "conn": 7,
            "duration_s": 1.5,
        }
    )
    out = json.loads(JsonFormatter().format(record))
    assert out["message"] == "conn=7 closed"
    assert out["level"] == "INFO"
    assert out["logger"] == "imap_semantic_proxy.x"
    assert out["ts"].endswith("Z")
    assert (out["event"], out["conn"], out["duration_s"]) == ("connection_closed", 7, 1.5)
    assert "args" not in out and "msg" not in out


def test_json_formatter_exception() -> None:
    try:
        raise ValueError("boom")
    except ValueError:
        exc_info = sys.exc_info()
    record = logging.makeLogRecord({"msg": "failed", "exc_info": exc_info})
    out = json.loads(JsonFormatter().format(record))
    assert "ValueError: boom" in out["exc"]


def test_configure_logging_json() -> None:
    root = logging.getLogger()
    saved = root.handlers[:], root.level
    try:
        root.handlers = []
        configure_logging(Config(log_format="json"))
        (handler,) = root.handlers
        assert isinstance(handler.formatter, JsonFormatter)
    finally:
        root.handlers, level = saved
        root.setLevel(level)


# -- the HTTP endpoint ------------------------------------------------------------------------


def closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
async def fake() -> AsyncIterator[FakeImapServer]:
    server = FakeImapServer()
    server.mailboxes["INBOX"].add(make_message("Rerum novarum", "On capital and labour."))
    await server.start()
    yield server
    await server.stop()


async def endpoint(
    upstream_port: int, semantic_ok: bool | None, metrics: Metrics | None = None
) -> MonitoringServer:
    async def health() -> bool:
        if semantic_ok is None:
            raise RuntimeError("unexpected")
        return semantic_ok

    config = Config(
        upstream=UpstreamConfig(host="127.0.0.1", port=upstream_port),
        monitoring=MonitoringConfig(port=0),
    )
    server = MonitoringServer(config, metrics or Metrics(), health)
    await server.start()
    return server


async def get(port: int, path: str, method: str = "GET") -> httpx.Response:
    async with httpx.AsyncClient() as http:
        return await http.request(method, f"http://127.0.0.1:{port}{path}")


async def test_health_ok(fake: FakeImapServer) -> None:
    server = await endpoint(fake.port, semantic_ok=True)
    try:
        resp = await get(server.port, "/health")
        assert resp.status_code == 200
        assert resp.headers["content-type"] == "application/json"
        body = resp.json()
        assert body["status"] == "ok"
        assert (body["upstream"], body["semantic_api"]) == ("ok", "ok")
        assert body["active_connections"] == 0
        assert isinstance(body["uptime_s"], int)
    finally:
        await server.close()


@pytest.mark.parametrize("semantic_ok", [False, None])  # unhealthy, or the check raises
async def test_health_degraded_when_api_down(
    fake: FakeImapServer, semantic_ok: bool | None
) -> None:
    server = await endpoint(fake.port, semantic_ok=semantic_ok)
    try:
        resp = await get(server.port, "/health")
        assert resp.status_code == 200  # mail still works
        assert resp.json()["status"] == "degraded"
        assert resp.json()["semantic_api"] == "down"
    finally:
        await server.close()


async def test_health_down_when_upstream_unreachable() -> None:
    server = await endpoint(closed_port(), semantic_ok=True)
    try:
        resp = await get(server.port, "/health")
        assert resp.status_code == 503
        assert resp.json()["status"] == "down"
        assert resp.json()["upstream"] == "down"
    finally:
        await server.close()


async def test_health_semantic_disabled(fake: FakeImapServer) -> None:
    config = Config(
        upstream=UpstreamConfig(host="127.0.0.1", port=fake.port),
        monitoring=MonitoringConfig(port=0),
    )
    server = MonitoringServer(config, Metrics())
    await server.start()
    try:
        body = (await get(server.port, "/health")).json()
        assert (body["status"], body["semantic_api"]) == ("ok", "disabled")
    finally:
        await server.close()


async def test_check_upstream_requires_ok_greeting() -> None:
    async def bye(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        w.write(b"* BYE go away\r\n")
        await w.drain()
        w.close()

    srv = await asyncio.start_server(bye, "127.0.0.1", 0)
    try:
        assert not await check_upstream("127.0.0.1", srv.sockets[0].getsockname()[1], 2)
    finally:
        srv.close()
        await srv.wait_closed()


async def test_check_upstream_over_tls(tmp_path: Path) -> None:
    ca = trustme.CA()
    cert, key = write_cert(ca, tmp_path)
    server_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    server_ctx.load_cert_chain(cert, key)

    async def greet(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        w.write(b"* OK ready\r\n")
        await w.drain()
        await r.read()

    up = Upstream(greet, ssl_context=server_ctx)
    port = await up.start()
    try:
        ctx = client_context(ca)
        assert await check_upstream(
            "127.0.0.1", port, 2, ssl_context=ctx, server_hostname="localhost"
        )
        # A plain-text probe of a TLS listener never sees a greeting.
        assert not await check_upstream("127.0.0.1", port, 0.5)
        # The endpoint uses the sessions' upstream TLS settings.
        config = Config(
            upstream=UpstreamConfig(
                host="127.0.0.1", port=port, tls=True, server_hostname="localhost"
            ),
            monitoring=MonitoringConfig(port=0),
        )
        server = MonitoringServer(config, Metrics(), upstream_context=ctx)
        await server.start()
        try:
            assert (await get(server.port, "/health")).json()["upstream"] == "ok"
        finally:
            await server.close()
    finally:
        await up.stop()


async def test_metrics_endpoint_and_errors(fake: FakeImapServer) -> None:
    metrics = Metrics()
    metrics.search("semantic")
    server = await endpoint(fake.port, semantic_ok=True, metrics=metrics)
    try:
        resp = await get(server.port, "/metrics")
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("text/plain; version=0.0.4")
        assert 'imap_semantic_proxy_searches_total{path="semantic"} 1' in resp.text
        assert (await get(server.port, "/nope")).status_code == 404
        assert (await get(server.port, "/metrics", "POST")).status_code == 405
        r, w = await asyncio.open_connection("127.0.0.1", server.port)
        w.write(b"garbage\r\n\r\n")
        await w.drain()
        assert (await asyncio.wait_for(r.readline(), 2)).startswith(b"HTTP/1.1 400")
        w.close()
    finally:
        await server.close()


# -- the semantic API is down: everything still reaches Dovecot -------------------------------


async def test_api_down_session_stays_transparent(fake: FakeImapServer) -> None:
    api = SemanticClient(f"http://127.0.0.1:{closed_port()}", "t", timeout_s=1.0)
    proxy = await start_proxy(make_config(fake.port), semantic=api)
    monitor = MonitoringServer(
        Config(
            upstream=UpstreamConfig(host="127.0.0.1", port=fake.port),
            monitoring=MonitoringConfig(port=0),
        ),
        proxy.metrics,
        api.health,
    )
    await monitor.start()
    try:
        c = await ImapClient.connect(proxy.port)
        assert (await c.command("l", "LOGIN alice@example.com secret"))[-1].startswith(b"l OK")
        await c.command("s", "SELECT INBOX")
        resp = await c.command("a1", 'UID SEARCH TEXT "~labour"')
        assert resp == [b"* SEARCH 1\r\n", b"a1 OK Search completed.\r\n"]  # Dovecot's answer
        assert (await c.command("a2", "UID SEARCH ALL"))[0] == b"* SEARCH 1\r\n"
        fetched = await c.command("f", "UID FETCH 1 (BODY.PEEK[])")
        assert b"Rerum novarum" in fetched[0]
        health = (await get(monitor.port, "/health")).json()
        assert health["status"] == "degraded"
        assert health["active_connections"] == 1
        await c.command("z", "LOGOUT")
        await c.close()
        got = samples(proxy.metrics.render())
        p = "imap_semantic_proxy_"
        assert got[p + 'searches_total{path="fallback",reason="api_error"}'] == 1
        assert got[p + 'searches_total{path="passthrough"}'] == 1
        assert got[p + 'semantic_api_requests_total{outcome="error"}'] == 1
        assert got[p + "connections_total"] == 1
        assert got[p + "bytes_sent_total"] > 0
    finally:
        await monitor.close()
        await proxy.close()
        await api.aclose()
