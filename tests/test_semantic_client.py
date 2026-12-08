from __future__ import annotations

import asyncio
import json
from collections.abc import Callable

import httpx
import pytest

from imap_semantic_proxy.config import SemanticConfig
from imap_semantic_proxy.semantic.client import (
    SemanticClient,
    SemanticResult,
    SemanticSearchError,
)

Handler = Callable[[httpx.Request], httpx.Response]


def found(*results: object) -> dict:
    """A ``/search`` answer for an indexed mailbox."""
    return {
        "mailbox": "u",
        "indexed": True,
        "total": len(results),
        "query_ms": 1,
        "results": list(results),
    }


def make_client(handler: Handler, **kwargs: object) -> SemanticClient:
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return SemanticClient("http://api.test/", "s3cret", http=http, **kwargs)  # type: ignore[arg-type]


async def test_search_request_and_parsing() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json=found(
                {"folder": "INBOX", "uid": 1234, "score": 0.92},
                {"folder": "Archive", "uid": 7, "score": 0.5, "uidvalidity": 99},
            ),
        )

    client = make_client(handler, limit=25)
    results = await client.search("john@example.com", "papal encyclicals on work")
    assert results == [
        SemanticResult("INBOX", 1234, 0.92),
        SemanticResult("Archive", 7, 0.5, uidvalidity=99),
    ]
    (req,) = seen
    assert req.method == "POST"
    assert str(req.url) == "http://api.test/search"
    assert req.headers["Authorization"] == "Bearer s3cret"
    assert json.loads(req.content) == {
        "mailbox": "john@example.com",
        "query": "papal encyclicals on work",
        "limit": 25,
    }


async def test_search_limit_override() -> None:
    bodies = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return httpx.Response(200, json=found())

    await make_client(handler).search("u", "q", limit=5)
    assert bodies[0]["limit"] == 5


async def test_malformed_items_are_skipped() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=found(
                {"folder": "INBOX", "uid": 1, "score": 0.9},
                {"folder": "INBOX", "uid": "2", "score": 0.8},
                {"folder": "INBOX", "uid": True, "score": 0.8},
                {"folder": "", "uid": 3, "score": 0.8},
                {"folder": "INBOX", "uid": 0, "score": 0.8},
                {"folder": "INBOX", "uid": 4, "score": "high"},
                {"folder": "INBOX", "uid": 5, "uidvalidity": "x"},
                {"folder": "INBOX", "uid": 7, "uidvalidity": 0},
                {"folder": "INBOX", "uid": 9, "score": 10**400},  # overflows float
                {"folder": "INBOX", "uid": 8, "uidvalidity": 2**32},
                "garbage",
                {"folder": "INBOX", "uid": 6},
            ),
        )

    results = await make_client(handler).search("u", "q")
    assert [r.uid for r in results] == [1, 6]


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(500, json={"error": "boom"}),
        httpx.Response(401, json={"error": "unauthorized"}),
        httpx.Response(200, content=b"not json"),
        httpx.Response(200, json=[]),  # a bare list is not the API's answer
        httpx.Response(200, json={"mailbox": "u", "results": None}),
        httpx.Response(200, json={"mailbox": "u", "indexed": False, "total": 0, "results": []}),
    ],
)
async def test_search_errors(response: httpx.Response) -> None:
    client = make_client(lambda request: response)
    with pytest.raises(SemanticSearchError):
        await client.search("u", "q")


async def test_search_timeout() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    with pytest.raises(SemanticSearchError, match="timed out"):
        await make_client(handler).search("u", "q")


async def test_overall_deadline_enforced() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5)  # a transport that never times out by itself
        return httpx.Response(200, json=found())

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    client = SemanticClient("http://api.test", "t", timeout_s=0.1, http=http)
    with pytest.raises(SemanticSearchError, match="timed out"):
        await client.search("u", "q")


async def test_search_connection_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    with pytest.raises(SemanticSearchError):
        await make_client(handler).search("u", "q")


async def test_real_timeout_against_slow_server() -> None:

    async def slow(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        await r.read(1024)
        await asyncio.sleep(2)
        w.close()

    server = await asyncio.start_server(slow, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    client = SemanticClient(f"http://127.0.0.1:{port}", "t", timeout_s=0.2)
    try:
        with pytest.raises(SemanticSearchError, match="timed out"):
            await client.search("u", "q")
    finally:
        await client.aclose()
        server.close()


async def test_health() -> None:
    def ok(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/health"
        return httpx.Response(200, json={"status": "ok"})

    assert await make_client(ok).health()
    assert not await make_client(
        lambda r: httpx.Response(200, json={"status": "degraded"})
    ).health()
    assert not await make_client(lambda r: httpx.Response(503)).health()


async def test_shared_client_reused_and_closed() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, json=found())

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    async with SemanticClient("http://api.test", "t", http=http) as client:
        for _ in range(3):
            await client.search("u", "q")
    assert calls == 3
    assert not http.is_closed  # caller-owned client is not closed

    owned = SemanticClient.from_config(SemanticConfig(url="http://api.test", token="t", limit=7))
    assert owned.limit == 7
    await owned.aclose()
    assert owned._http.is_closed
