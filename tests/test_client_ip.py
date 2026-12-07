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
