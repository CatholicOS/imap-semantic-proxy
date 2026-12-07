"""Semantic SEARCH interception, end to end: client -> proxy -> fake Dovecot + mock API."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator
from dataclasses import dataclass, field

import httpx
import pytest

from imap_semantic_proxy.imap.response import search_response, tagged
from imap_semantic_proxy.proxy.server import ProxyServer
from imap_semantic_proxy.semantic.client import SemanticClient
from tests.fake_imap import FakeImapServer, _Session, make_message
from tests.helpers import make_config, start_proxy
from tests.imap_client import ImapClient

USER = "alice@example.com"


@dataclass
class MockApi:
    """Scriptable stand-in for the semantic search API."""

    results: list[dict] = field(default_factory=list)
    indexed: bool = True
    status: int = 200
    delay: float = 0.0
    requests: list[dict] = field(default_factory=list)

    async def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(json.loads(request.content))
        if self.delay:
            await asyncio.sleep(self.delay)
        body = self.requests[-1]
        return httpx.Response(
            self.status,
            json={
                "mailbox": body.get("mailbox"),
                "indexed": self.indexed,
                "total": len(self.results) if self.indexed else 0,
                "query_ms": 1,
                "results": self.results if self.indexed else [],
            },
        )

    def client(self, timeout_s: float = 1.0) -> SemanticClient:
        http = httpx.AsyncClient(transport=httpx.MockTransport(self.handler))
        return SemanticClient("http://api.test", "token", timeout_s=timeout_s, http=http)


@pytest.fixture
async def fake() -> AsyncIterator[FakeImapServer]:
    server = FakeImapServer()
    inbox = server.mailboxes["INBOX"]
    inbox.add(make_message("Rerum novarum", "On capital and labour."))  # uid 1
    inbox.add(make_message("Laborem exercens", "On human work."))  # uid 2
    inbox.add(make_message("Laudato si'", "On care for our common home."))  # uid 3
    inbox.add(make_message("Centesimus annus", "On the hundredth anniversary of labour."))  # 4
    server.mailboxes["Archive"].add(make_message("Old", "Archived work notes."))  # uid 1
    await server.start()
    yield server
    await server.stop()


@pytest.fixture
def api() -> MockApi:
    return MockApi()


@pytest.fixture
async def proxy(fake: FakeImapServer, api: MockApi) -> AsyncIterator[ProxyServer]:
    server = await start_proxy(make_config(fake.port), semantic=api.client())
    yield server
    await server.close()


async def session(proxy: ProxyServer, mailbox: str | None = "INBOX") -> ImapClient:
    c = await ImapClient.connect(proxy.port)
    await c.command("l", f"LOGIN {USER} secret")
    if mailbox:
        await c.command("s", f"SELECT {mailbox}")
    return c


def hits(*pairs: tuple[str, int]) -> list[dict]:
    return [{"folder": f, "uid": u, "score": 1.0 - i / 10} for i, (f, u) in enumerate(pairs)]


def search_commands(fake: FakeImapServer) -> list[bytes]:
    return [c for c in fake.commands() if b"SEARCH" in c.upper()]


# -- semantic path ----------------------------------------------------------------------------


def test_response_synthesis() -> None:
    assert search_response([9, 2, 7, 2]) == b"* SEARCH 2 7 9\r\n"
    assert search_response([]) == b"* SEARCH\r\n"
    assert tagged("A1", "OK", "done") == b"A1 OK done\r\n"


async def test_uid_search_semantic(fake: FakeImapServer, api: MockApi, proxy: ProxyServer) -> None:
    api.results = hits(("INBOX", 4), ("Archive", 1), ("INBOX", 2), ("INBOX", 99))
    c = await session(proxy)
    resp = await c.command("a1", 'UID SEARCH TEXT "~papal encyclicals on work"')
    # Ascending, scoped to INBOX, and UID 99 (not in the mailbox) dropped by Dovecot.
    assert resp == [b"* SEARCH 2 4\r\n", b"a1 OK SEARCH completed (semantic)\r\n"]
    assert api.requests == [{"mailbox": USER, "query": "papal encyclicals on work", "limit": 50}]
    # Dovecot never saw the ~ query, only the proxy's UID lookup.
    assert search_commands(fake) == [b"UID SEARCH UID 2,4,99\r\n"]
    await c.close()
    text = proxy.metrics.render()
    assert 'imap_semantic_proxy_searches_total{path="semantic"} 1\n' in text
    assert 'imap_semantic_proxy_semantic_api_requests_total{outcome="ok"} 1\n' in text


async def test_semantic_search_log_fields(
    api: MockApi, proxy: ProxyServer, caplog: pytest.LogCaptureFixture
) -> None:
    api.results = hits(("INBOX", 4), ("Archive", 1), ("INBOX", 99))
    c = await session(proxy)
    with caplog.at_level(logging.INFO, logger="imap_semantic_proxy"):
        await c.command("a1", 'UID SEARCH TEXT "~papal encyclicals"')
    (record,) = [r for r in caplog.records if getattr(r, "event", None) == "search"]
    assert (record.path, record.hits, record.in_mailbox, record.matched) == ("semantic", 3, 2, 1)
    assert record.api_ms >= 0
    assert "papal" not in record.getMessage()  # queries are never logged
    await c.close()


async def test_sequence_search_after_expunge(
    fake: FakeImapServer, api: MockApi, proxy: ProxyServer
) -> None:
    c = await session(proxy)
    await c.command("d1", "UID STORE 1 +FLAGS (\\Deleted)")
    await c.command("d2", "EXPUNGE")
    api.results = hits(("INBOX", 3), ("INBOX", 4), ("INBOX", 1))
    resp = await c.command("a1", 'SEARCH TEXT "~labour and work"')
    # UID 1 is gone; UIDs 3 and 4 are now messages 2 and 3.
    assert resp == [b"* SEARCH 2 3\r\n", b"a1 OK SEARCH completed (semantic)\r\n"]
    await c.close()


async def test_no_hits_in_mailbox(fake: FakeImapServer, api: MockApi, proxy: ProxyServer) -> None:
    api.results = hits(("Archive", 1))
    c = await session(proxy)
    resp = await c.command("a1", "UID SEARCH CHARSET UTF-8 BODY ~nothing")
    assert resp == [b"* SEARCH\r\n", b"a1 OK SEARCH completed (semantic)\r\n"]
    assert search_commands(fake) == []
    await c.close()


async def test_synchronizing_literal_query(api: MockApi, proxy: ProxyServer) -> None:
    api.results = hits(("INBOX", 3))
    c = await session(proxy)
    query = "~cura della casa comune è".encode()
    resp = await c.command_with_literal("a1", b"UID SEARCH CHARSET UTF-8 TEXT", query)
    assert resp[0].startswith(b"+")  # the proxy itself asked for the literal
    assert resp[1:] == [b"* SEARCH 3\r\n", b"a1 OK SEARCH completed (semantic)\r\n"]
    assert api.requests[0]["query"] == "cura della casa comune è"
    await c.close()


async def test_pipelined_select_then_search(
    fake: FakeImapServer, api: MockApi, proxy: ProxyServer
) -> None:
    api.results = hits(("INBOX", 2), ("Archive", 1))
    c = await session(proxy, mailbox=None)
    await c.send(b'p1 SELECT Archive\r\np2 UID SEARCH TEXT "~work"\r\np3 NOOP\r\n')
    first = await c.until_tagged("p1")
    second = await c.until_tagged("p2")
    third = await c.until_tagged("p3")
    assert first[-1].startswith(b"p1 OK")
    # The search ran after the pipelined SELECT completed, so it is scoped to Archive.
    assert second == [b"* SEARCH 1\r\n", b"p2 OK SEARCH completed (semantic)\r\n"]
    assert third[-1].startswith(b"p3 OK")
    await c.close()


async def test_search_after_select_change(api: MockApi, proxy: ProxyServer) -> None:
    api.results = hits(("INBOX", 2), ("Archive", 1))
    c = await session(proxy)
    assert (await c.command("a1", 'UID SEARCH TEXT "~work"'))[0] == b"* SEARCH 2\r\n"
    await c.command("a2", "EXAMINE Archive")
    assert (await c.command("a3", 'UID SEARCH TEXT "~work"'))[0] == b"* SEARCH 1\r\n"
    await c.close()


# -- pass-through and fallback ----------------------------------------------------------------


async def test_non_semantic_search_passes_through(
    fake: FakeImapServer, api: MockApi, proxy: ProxyServer
) -> None:
    c = await session(proxy)
    resp = await c.command("a1", 'UID SEARCH TEXT "labour"')
    assert resp == [b"* SEARCH 1 4\r\n", b"a1 OK Search completed.\r\n"]
    resp = await c.command_with_literal("a2", b"SEARCH TEXT", b"common")
    assert resp[0].startswith(b"+")
    assert resp[1:] == [b"* SEARCH 3\r\n", b"a2 OK Search completed.\r\n"]
    assert api.requests == []
    assert search_commands(fake) == [
        b'UID SEARCH TEXT "labour"\r\n',
        b"SEARCH TEXT {6+}\r\ncommon\r\n",
    ]
    await c.close()


@pytest.mark.parametrize("failure", ["status", "timeout", "not_indexed"])
async def test_api_failure_falls_back_to_dovecot(
    fake: FakeImapServer, api: MockApi, proxy: ProxyServer, failure: str
) -> None:
    if failure == "status":
        api.status = 500
    elif failure == "not_indexed":
        api.indexed = False  # no semantic index yet: keyword search still finds mail
        api.results = hits(("INBOX", 2))
    else:
        api.delay = 2.0  # client timeout is 1 s
    c = await session(proxy)
    resp = await c.command("a1", 'UID SEARCH TEXT "~labour"')
    # Ordinary keyword results for the query without "~", and no error.
    assert resp == [b"* SEARCH 1 4\r\n", b"a1 OK Search completed.\r\n"]
    assert search_commands(fake) == [b'UID SEARCH TEXT "labour"\r\n']
    await c.close()


async def test_no_mailbox_selected_falls_back(
    fake: FakeImapServer, api: MockApi, proxy: ProxyServer
) -> None:
    c = await session(proxy, mailbox=None)
    resp = await c.command("a1", 'SEARCH TEXT "~labour"')
    assert resp[-1].startswith(b"a1 BAD")  # Dovecot's own answer
    assert api.requests == []
    assert search_commands(fake) == [b'SEARCH TEXT "labour"\r\n']
    await c.close()


async def test_desynchronized_session_falls_back(
    fake: FakeImapServer, api: MockApi, proxy: ProxyServer
) -> None:
    c = await session(proxy)
    await c.send(b"x NOOP\r\nx NOOP\r\n")
    await c.until_tagged("x")
    await c.until_tagged("x")
    resp = await c.command("a1", 'UID SEARCH TEXT "~labour"')
    assert resp[-1] == b"a1 OK Search completed.\r\n"
    assert api.requests == []
    await c.close()


async def test_esearch_return_falls_back_stripped(
    fake: FakeImapServer, api: MockApi, proxy: ProxyServer
) -> None:
    c = await session(proxy)
    await c.command("a1", 'UID SEARCH RETURN (ALL) TEXT "~labour"')
    assert search_commands(fake) == [b'UID SEARCH RETURN (ALL) TEXT "labour"\r\n']
    assert api.requests == []
    await c.close()


async def test_semantic_disabled_is_fully_transparent(fake: FakeImapServer) -> None:
    proxy = await start_proxy(make_config(fake.port))  # no semantic client
    try:
        c = await session(proxy)
        await c.command_with_literal("a1", b"UID SEARCH TEXT", b"~labour")
        # Forwarded exactly as sent, synchronizing literal included.
        assert search_commands(fake) == [b"UID SEARCH TEXT {7}\r\n~labour\r\n"]
        await c.close()
    finally:
        await proxy.close()


async def test_upstream_traffic_continues_after_semantic(
    fake: FakeImapServer, api: MockApi, proxy: ProxyServer
) -> None:
    api.results = hits(("INBOX", 1))
    c = await session(proxy)
    for i in range(5):
        assert (await c.command(f"s{i}", 'UID SEARCH TEXT "~x"'))[0] == b"* SEARCH 1\r\n"
        fetched = await c.command(f"f{i}", "UID FETCH 1 (BODY.PEEK[])")
        assert b"Rerum novarum" in fetched[0]
    await c.command("z", "LOGOUT")
    await c.close()


async def test_fallback_waits_for_timed_out_lookup(
    fake: FakeImapServer, api: MockApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Dovecot answers the proxy's UID lookup late, after the fallback SEARCH that follows it.
    original = _Session.cmd_search

    async def slow_lookup(self: _Session, tag: str, args: list, uid: bool) -> None:
        if not tag.startswith("isp"):
            await original(self, tag, args, uid)
            return

        async def later() -> None:
            await asyncio.sleep(
                0.45
            )  # after the lookup times out (0.3 s), within the bound (0.6 s)
            await original(self, tag, args, uid)
            await self.w.drain()

        tasks.add(asyncio.create_task(later()))

    tasks: set[asyncio.Task[None]] = set()
    monkeypatch.setattr(_Session, "cmd_search", slow_lookup)
    proxy = await start_proxy(
        make_config(fake.port, connection_timeout_s=0.3), semantic=api.client()
    )
    try:
        api.results = hits(("INBOX", 2))
        c = await session(proxy)
        resp = await c.command("a1", 'UID SEARCH TEXT "~labour"')
        # The fallback's own result reaches the client; the lookup's late one does not.
        assert resp == [b"* SEARCH 1 4\r\n", b"a1 OK Search completed.\r\n"]
        assert (await c.command("n", "NOOP")) == [b"n OK NOOP completed.\r\n"]
        assert 'searches_total{path="fallback",reason="lookup_timeout"} 1' in (
            proxy.metrics.render()
        )
        await c.close()
    finally:
        await proxy.close()
        await asyncio.gather(*tasks)


async def test_slow_search_literal_counts_as_activity(fake: FakeImapServer, api: MockApi) -> None:
    proxy = await start_proxy(make_config(fake.port, idle_timeout_s=0.5), semantic=api.client())
    try:
        api.results = hits(("INBOX", 3))
        c = await session(proxy)
        query = b"~cura della casa comune"
        await c.send(b"a1 UID SEARCH TEXT {%d}\r\n" % len(query))
        assert (await c.read_response()).startswith(b"+")
        # Sent over about 1.4 s, well past the idle timeout, but never idle for long.
        for i in range(0, len(query), 4):
            await asyncio.sleep(0.2)
            await c.send(query[i : i + 4])
        await asyncio.sleep(0.2)
        await c.send(b"\r\n")
        assert await c.until_tagged("a1") == [
            b"* SEARCH 3\r\n",
            b"a1 OK SEARCH completed (semantic)\r\n",
        ]
        await c.close()
    finally:
        await proxy.close()


async def test_semantic_search_with_reused_tag_falls_back(
    fake: FakeImapServer, api: MockApi, proxy: ProxyServer
) -> None:
    api.results = hits(("INBOX", 3))
    c = await session(proxy)
    await c.send(b'x NOOP\r\nx UID SEARCH TEXT "~labour"\r\n')
    await c.until_tagged("x")
    resp = await c.until_tagged("x")
    assert resp[-1] == b"x OK Search completed.\r\n"
    assert api.requests == []
    await c.close()


async def test_other_search_keys_filter_semantic_hits(
    fake: FakeImapServer, api: MockApi, proxy: ProxyServer
) -> None:
    c = await session(proxy)
    await c.command("d1", "UID STORE 2 +FLAGS (\\Deleted)")
    api.results = hits(("INBOX", 2), ("INBOX", 4))
    resp = await c.command("a1", 'UID SEARCH UNDELETED TEXT "~labour"')
    assert resp == [b"* SEARCH 4\r\n", b"a1 OK SEARCH completed (semantic)\r\n"]
    assert search_commands(fake)[-1] == b"UID SEARCH UID 2,4 UNDELETED\r\n"
    await c.close()


async def test_lookup_never_answered_closes_session(
    fake: FakeImapServer, api: MockApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = _Session.cmd_search

    async def no_answer(self: _Session, tag: str, args: list, uid: bool) -> None:
        if not tag.startswith("isp"):
            await original(self, tag, args, uid)

    monkeypatch.setattr(_Session, "cmd_search", no_answer)
    proxy = await start_proxy(
        make_config(fake.port, connection_timeout_s=0.2), semantic=api.client()
    )
    try:
        api.results = hits(("INBOX", 2))
        c = await session(proxy)
        await c.send(b'a1 UID SEARCH TEXT "~labour"\r\n')
        assert await c.read_response() == b"* BYE Upstream server not responding\r\n"
        with pytest.raises(ConnectionError):
            await c.read_response()
        # The fallback was never sent: its results could not have been told apart.
        assert all(b"labour" not in cmd for cmd in search_commands(fake))
        await c.close()
    finally:
        await proxy.close()


async def test_rejected_lookup_falls_back(
    fake: FakeImapServer, api: MockApi, proxy: ProxyServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = _Session.cmd_search

    async def reject_lookup(self: _Session, tag: str, args: list, uid: bool) -> None:
        if tag.startswith("isp"):
            self.send(f"{tag} NO Lookup refused\r\n")
        else:
            await original(self, tag, args, uid)

    monkeypatch.setattr(_Session, "cmd_search", reject_lookup)
    api.results = hits(("INBOX", 2))
    c = await session(proxy)
    resp = await c.command("a1", 'UID SEARCH TEXT "~labour"')
    assert resp == [b"* SEARCH 1 4\r\n", b"a1 OK Search completed.\r\n"]
    text = proxy.metrics.render()
    assert 'searches_total{path="fallback",reason="lookup_rejected"} 1' in text
    assert "lookup_timeout" not in text
    await c.close()


async def test_bytes_sent_counts_what_the_client_receives(
    fake: FakeImapServer, api: MockApi, proxy: ProxyServer
) -> None:
    api.results = hits(("INBOX", 4), ("INBOX", 2))
    c = await session(proxy)
    await c.command("a1", 'UID SEARCH TEXT "~work"')  # diverted lookup + local reply
    api.results = []
    await c.command("a2", 'UID SEARCH TEXT "~nothing"')  # local empty reply, no lookup
    await c.command("a3", 'SEARCH TEXT "labour"')  # forwarded
    await c.command("z", "LOGOUT")
    await c.close()
    sent = [
        line
        for line in proxy.metrics.render().splitlines()
        if line.startswith("imap_semantic_proxy_bytes_sent_total ")
    ]
    assert sent == [f"imap_semantic_proxy_bytes_sent_total {len(c.transcript)}"]
