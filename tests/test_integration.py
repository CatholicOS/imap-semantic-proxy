"""End-to-end tests: real IMAP sessions through the TLS proxy to a fake Dovecot.

The central check is transparency. The same scripted session runs once directly against the
fake server and once through the proxy, and the client must see byte-identical transcripts.
"""

from __future__ import annotations

import asyncio
import base64
import os
import statistics
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path

import pytest
import trustme

from imap_semantic_proxy.proxy.server import ProxyServer
from imap_semantic_proxy.proxy.tls import ServerTLS
from tests.fake_imap import FakeImapServer, make_message
from tests.helpers import client_context, make_config, start_proxy, write_cert
from tests.imap_client import ImapClient

Session = Callable[[ImapClient], Awaitable[None]]


def seed(server: FakeImapServer) -> None:
    inbox = server.mailboxes["INBOX"]
    inbox.add(make_message("Rerum novarum", "On capital and labour."), {"\\Seen"})
    inbox.add(make_message("Laudato si'", "On care for our common home."))
    inbox.add(make_message("Fratelli tutti", "On fraternity and social friendship."))
    server.mailboxes["Archive"].add(make_message("Old", "Archived message."))


@pytest.fixture
async def fake() -> AsyncIterator[FakeImapServer]:
    server = FakeImapServer()
    seed(server)
    await server.start()
    yield server
    await server.stop()


@pytest.fixture
def ca() -> trustme.CA:
    return trustme.CA()


@pytest.fixture
async def proxy(fake: FakeImapServer, ca: trustme.CA, tmp_path: Path) -> AsyncIterator[ProxyServer]:
    cert, key = write_cert(ca, tmp_path)
    server = await start_proxy(make_config(fake.port), ServerTLS(cert, key))
    yield server
    await server.close()


async def via_proxy(proxy: ProxyServer, ca: trustme.CA) -> ImapClient:
    return await ImapClient.connect(
        proxy.port, ssl_context=client_context(ca), server_hostname="localhost"
    )


async def transcripts_match(session: Session, ca: trustme.CA, tmp_path: Path) -> None:
    """Run ``session`` directly and through the proxy against identical fake servers."""
    transcripts = []
    for proxied in (False, True):
        server = FakeImapServer()
        seed(server)
        await server.start()
        proxy: ProxyServer | None = None
        try:
            if proxied:
                cert, key = write_cert(ca, tmp_path)
                proxy = await start_proxy(make_config(server.port), ServerTLS(cert, key))
                client = await via_proxy(proxy, ca)
            else:
                client = await ImapClient.connect(server.port)
            await session(client)
            await client.close()
            transcripts.append(bytes(client.greeting + client.transcript))
        finally:
            if proxy is not None:
                await proxy.close()
            await server.stop()
    direct, proxied_t = transcripts
    assert proxied_t == direct


async def thunderbird_like(c: ImapClient) -> None:
    await c.command("1", "CAPABILITY")
    await c.send(b"2 AUTHENTICATE PLAIN\r\n")
    assert (await c.read_response()).startswith(b"+")
    await c.send(base64.b64encode(b"\x00alice@example.com\x00secret") + b"\r\n")
    assert (await c.until_tagged("2"))[-1].startswith(b"2 OK")
    await c.command("3", 'LIST "" "*"')
    await c.command("4", "SELECT INBOX")
    await c.command("5", "UID FETCH 1:* (UID FLAGS RFC822.SIZE)")
    await c.command("6", "UID FETCH 2 (UID BODY.PEEK[])")
    resp = await c.command_with_literal(
        "7", b"APPEND INBOX (\\Seen)", make_message("Sent", "Hello from Thunderbird.")
    )
    assert resp[-1].startswith(b"7 OK [APPENDUID")
    await c.command("8", "NOOP")
    await c.send(b"9 IDLE\r\n")
    assert (await c.read_response()).startswith(b"+ idling")
    await c.send(b"DONE\r\n")
    assert (await c.until_tagged("9"))[-1].startswith(b"9 OK")
    await c.command("10", "UID STORE 1 +FLAGS (\\Deleted)")
    await c.command("11", "EXPUNGE")
    await c.command("12", "CLOSE")
    await c.command("13", "LOGOUT")


async def fairemail_like(c: ImapClient) -> None:
    sasl = base64.b64encode(b"\x00alice@example.com\x00secret").decode()
    await c.command("a1", f"AUTHENTICATE PLAIN {sasl}")
    await c.command("a2", "EXAMINE Archive")
    await c.command("a3", "UID SEARCH ALL")
    await c.command("a4", "SELECT INBOX")
    # Pipelined: several commands before reading any response.
    await c.send(b"a5 UID FETCH 1:* (FLAGS)\r\na6 UID SEARCH TEXT common\r\na7 NOOP\r\n")
    await c.until_tagged("a7")
    await c.command_with_literal("a8", b"UID SEARCH CHARSET UTF-8 TEXT", b"fraternity", sync=False)
    await c.command("a9", "FETCH 1:* (UID BODY[])")
    await c.command("a10", "LOGOUT")


async def test_thunderbird_like_session_is_transparent(ca: trustme.CA, tmp_path: Path) -> None:
    await transcripts_match(thunderbird_like, ca, tmp_path)


async def test_fairemail_like_session_is_transparent(ca: trustme.CA, tmp_path: Path) -> None:
    await transcripts_match(fairemail_like, ca, tmp_path)


async def test_login_failure_is_transparent(ca: trustme.CA, tmp_path: Path) -> None:
    async def session(c: ImapClient) -> None:
        resp = await c.command("a1", "LOGIN alice@example.com wrong")
        assert resp[-1].startswith(b"a1 NO [AUTHENTICATIONFAILED]")
        await c.command("a2", "LOGOUT")

    await transcripts_match(session, ca, tmp_path)


async def test_large_message_round_trip(
    fake: FakeImapServer, proxy: ProxyServer, ca: trustme.CA
) -> None:
    # 5 MiB of binary-ish content with embedded CRLFs and literal-looking text.
    body = b"Subject: big\r\n\r\n" + b"{12}\r\n" + os.urandom(5 * 1024 * 1024) + b"\r\n"
    c = await via_proxy(proxy, ca)
    await c.command("a1", "LOGIN alice@example.com secret")
    resp = await c.command_with_literal("a2", b"APPEND INBOX", body)
    assert resp[-1].startswith(b"a2 OK")
    assert fake.mailboxes["INBOX"].messages[-1].body == body
    await c.command("a3", "SELECT INBOX")
    fetched = await c.command("a4", "UID FETCH 4 (BODY.PEEK[])")
    assert body in fetched[0]
    await c.command("a5", "LOGOUT")
    await c.close()


async def test_rejected_synchronizing_literal(
    fake: FakeImapServer, proxy: ProxyServer, ca: trustme.CA
) -> None:
    fake.max_append = 10
    c = await via_proxy(proxy, ca)
    await c.command("a1", "LOGIN alice@example.com secret")
    resp = await c.command_with_literal("a2", b"APPEND INBOX", b"x" * 100)
    assert resp[-1].startswith(b"a2 NO [TOOBIG]")
    # The session keeps working after the server declined the literal.
    assert (await c.command("a3", "NOOP"))[-1].startswith(b"a3 OK")
    assert (await c.command("a4", "SELECT INBOX"))[-1].startswith(b"a4 OK")
    await c.close()


async def test_rejected_non_synchronizing_literal(
    fake: FakeImapServer, proxy: ProxyServer, ca: trustme.CA
) -> None:
    fake.max_append = 10
    c = await via_proxy(proxy, ca)
    await c.command("a1", "LOGIN alice@example.com secret")
    resp = await c.command_with_literal("a2", b"APPEND INBOX", b"x" * 100, sync=False)
    assert resp[-1].startswith(b"a2 NO [TOOBIG]")
    assert len(fake.mailboxes["INBOX"].messages) == 3
    # The literal bytes were consumed, so the next command is read as a command.
    assert (await c.command("a3", "NOOP"))[-1].startswith(b"a3 OK")
    await c.close()


async def test_close_expunges_only_writable_mailbox(
    fake: FakeImapServer, proxy: ProxyServer, ca: trustme.CA
) -> None:
    c = await via_proxy(proxy, ca)
    await c.command("a1", "LOGIN alice@example.com secret")
    await c.command("a2", "EXAMINE INBOX")
    resp = await c.command("a3", "STORE 1 +FLAGS (\\Deleted)")
    assert resp[-1].startswith(b"a3 NO [READ-ONLY]")
    assert (await c.command("a4", "EXPUNGE"))[-1].startswith(b"a4 NO [READ-ONLY]")
    await c.command("a5", "SELECT INBOX")
    await c.command("a6", "STORE 1 +FLAGS.SILENT (\\Deleted)")
    resp = await c.command("a7", "CLOSE")
    assert resp == [b"a7 OK Close completed.\r\n"]  # no untagged EXPUNGE
    assert len(fake.mailboxes["INBOX"].messages) == 2
    await c.close()


async def test_concurrent_sessions(
    fake: FakeImapServer, proxy: ProxyServer, ca: trustme.CA
) -> None:
    async def one(i: int) -> bytes:
        c = await via_proxy(proxy, ca)
        await c.command("a1", "LOGIN alice@example.com secret")
        await c.command("a2", "EXAMINE INBOX")
        resp = await c.command("a3", f"UID FETCH {i % 3 + 1} (BODY.PEEK[])")
        await c.command("a4", "LOGOUT")
        await c.close()
        return resp[0]

    results = await asyncio.gather(*(one(i) for i in range(40)))
    bodies = fake.mailboxes["INBOX"].messages
    for i, resp in enumerate(results):
        assert bodies[i % 3].body in resp
    assert fake.sessions == 40


async def test_latency_overhead(fake: FakeImapServer, proxy: ProxyServer, ca: trustme.CA) -> None:
    async def round_trips(c: ImapClient) -> float:
        await c.command("a0", "LOGIN alice@example.com secret")
        samples = []
        for i in range(100):
            start = time.perf_counter()
            await c.command(f"n{i}", "NOOP")
            samples.append(time.perf_counter() - start)
        await c.close()
        return statistics.median(samples)

    direct = await round_trips(await ImapClient.connect(fake.port))
    proxied = await round_trips(await via_proxy(proxy, ca))
    # Loopback plus TLS: the proxy hop should add well under a few milliseconds per command.
    assert proxied - direct < 0.01, f"direct {direct * 1e3:.2f} ms, proxied {proxied * 1e3:.2f} ms"
