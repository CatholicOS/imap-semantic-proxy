"""Forwarding the client's address to Dovecot (IMAP ID), and listening on every interface."""

from __future__ import annotations

import asyncio
import logging
import socket
from collections.abc import AsyncIterator
from dataclasses import replace

import pytest

from imap_semantic_proxy.proxy.server import ProxyServer
from tests.fake_imap import FakeImapServer, _Session, make_message
from tests.helpers import make_config, start_proxy
from tests.imap_client import ImapClient


@pytest.fixture
async def fake() -> AsyncIterator[FakeImapServer]:
    server = FakeImapServer()
    server.mailboxes["INBOX"].add(make_message("Rerum novarum", "On capital and labour."))
    await server.start()
    yield server
    await server.stop()


async def forwarding_proxy(fake: FakeImapServer, *, forward: bool = True) -> ProxyServer:
    config = make_config(fake.port)
    config = replace(config, upstream=replace(config.upstream, forward_client_ip=forward))
    return await start_proxy(config)


async def test_client_address_sent_before_login(fake: FakeImapServer) -> None:
    proxy = await forwarding_proxy(fake)
    try:
        c = await ImapClient.connect(proxy.port)
        assert (await c.command("l", "LOGIN alice@example.com secret"))[-1].startswith(b"l OK")
        assert (await c.command("n", "NOOP")) == [b"n OK NOOP completed.\r\n"]
        port = c.writer.get_extra_info("sockname")[1]
        await c.close()
        first, login = fake.received[:2]
        assert first.startswith(b"isp")
        assert first.split(b" ", 1)[1] == (
            b'ID ("x-originating-ip" "127.0.0.1" "x-originating-port" "%d"'
            b' "x-connected-ip" "127.0.0.1" "x-connected-port" "%d")\r\n' % (port, proxy.port)
        )
        assert login.startswith(b"l LOGIN ")
        # The exchange never reaches the client.
        assert b"* ID" not in bytes(c.transcript)
        assert b"isp" not in bytes(c.transcript)
    finally:
        await proxy.close()


async def test_client_id_never_reaches_dovecot(fake: FakeImapServer) -> None:
    """Dovecot trusts x- fields from the proxy, so a client ID could spoof its address."""
    proxy = await forwarding_proxy(fake)
    try:
        c = await ImapClient.connect(proxy.port)
        resp = await c.command("i1", 'ID ("x-originating-ip" "10.9.8.7")')
        assert resp == [b"* ID NIL\r\n", b"i1 OK ID completed\r\n"]
        # With a synchronizing literal, the literal is consumed too.
        resp = await c.command_with_literal("i2", b'ID ("x-forward-x" ', b"v", b")")
        assert resp[0].startswith(b"+")
        assert resp[1:] == [b"* ID NIL\r\n", b"i2 OK ID completed\r\n"]
        assert (await c.command("l", "LOGIN alice@example.com secret"))[-1].startswith(b"l OK")
        await c.close()
        sent = [cmd for cmd in fake.received if b" ID " in cmd]
        assert len(sent) == 1 and sent[0].startswith(b"isp")  # only the proxy's own
    finally:
        await proxy.close()


async def test_client_id_forwarded_when_not_forwarding_address(fake: FakeImapServer) -> None:
    proxy = await forwarding_proxy(fake, forward=False)
    try:
        c = await ImapClient.connect(proxy.port)
        resp = await c.command("i1", 'ID ("name" "Thunderbird")')
        assert resp[-1] == b"i1 OK ID completed.\r\n"  # Dovecot's answer
        await c.close()
    finally:
        await proxy.close()


async def test_refused_id_is_logged_and_session_continues(
    fake: FakeImapServer, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    async def refuse(self: _Session, tag: str, args: list, uid: bool) -> None:
        self.send(f"{tag} BAD ID not allowed\r\n")

    monkeypatch.setattr(_Session, "cmd_id", refuse)
    proxy = await forwarding_proxy(fake)
    try:
        with caplog.at_level(logging.WARNING):
            c = await ImapClient.connect(proxy.port)
            assert (await c.command("l", "LOGIN alice@example.com secret"))[-1].startswith(b"l OK")
            await c.close()
        assert b"BAD" not in bytes(c.transcript)
        assert any("refused ID" in r.getMessage() for r in caplog.records)
    finally:
        await proxy.close()


async def test_id_response_literals_are_not_forwarded(
    fake: FakeImapServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def literal_id(self: _Session, tag: str, args: list, uid: bool) -> None:
        self.send(
            b'* ID ("name" {5}\r\nCaf\xc3\xa9 "vendor" {3}\r\nX{})\r\n'
            + f"{tag} OK ID completed.\r\n".encode()
        )

    monkeypatch.setattr(_Session, "cmd_id", literal_id)
    proxy = await forwarding_proxy(fake)
    try:
        c = await ImapClient.connect(proxy.port)
        login = await c.command("l", "LOGIN alice@example.com secret")
        assert login[-1].startswith(b"l OK")
        assert all(line.startswith((b"* ", b"l ")) for line in login), login
        assert (await c.command("n", "NOOP")) == [b"n OK NOOP completed.\r\n"]
        await c.close()
        transcript = bytes(c.transcript)
        assert b"Caf" not in transcript and b"vendor" not in transcript
    finally:
        await proxy.close()


async def test_id_completion_text_is_not_a_literal(
    fake: FakeImapServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A ``{5}`` at the end of the tagged completion's text announces nothing."""

    async def braces(self: _Session, tag: str, args: list, uid: bool) -> None:
        self.send(f'* ID ("name" "Fake")\r\n{tag} OK ID completed {{5}}\r\n')

    monkeypatch.setattr(_Session, "cmd_id", braces)
    proxy = await forwarding_proxy(fake)
    try:
        c = await ImapClient.connect(proxy.port)
        login = await asyncio.wait_for(c.command("l", "LOGIN alice@example.com secret"), 5)
        assert login[-1].startswith(b"l OK")
        assert (await c.command("n", "NOOP")) == [b"n OK NOOP completed.\r\n"]
        await c.close()
    finally:
        await proxy.close()


async def test_no_id_by_default(fake: FakeImapServer) -> None:
    proxy = await forwarding_proxy(fake, forward=False)
    try:
        c = await ImapClient.connect(proxy.port)
        await c.command("n", "NOOP")
        await c.close()
        assert fake.commands() == [b"NOOP\r\n"]
    finally:
        await proxy.close()


def ipv6_loopback() -> bool:
    if not socket.has_ipv6:
        return False
    try:
        with socket.socket(socket.AF_INET6) as s:
            s.bind(("::1", 0))
    except OSError:
        return False
    return True


async def test_listen_on_every_interface(fake: FakeImapServer) -> None:
    config = make_config(fake.port)
    config = replace(config, listen=replace(config.listen, host="*"))
    proxy = await start_proxy(config)
    try:
        # With port 0 each address family gets its own port; on 993 they share it.
        bound = dict(proxy.sockets)
        expected = {"0.0.0.0": "127.0.0.1"} | ({"::": "::1"} if ipv6_loopback() else {})
        assert set(expected) <= set(bound)
        for wildcard, loopback in expected.items():
            r, w = await asyncio.open_connection(loopback, bound[wildcard])
            assert (await asyncio.wait_for(r.readline(), 2)).startswith(b"* OK")
            w.close()
    finally:
        await proxy.close()
