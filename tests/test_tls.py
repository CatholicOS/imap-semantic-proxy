from __future__ import annotations

import asyncio
import ssl
from dataclasses import replace
from pathlib import Path

import pytest
import trustme

from imap_semantic_proxy.config import UpstreamConfig, parse_config
from imap_semantic_proxy.config.loader import ConfigError
from imap_semantic_proxy.imap.capability import CapabilityPolicy, rewrite_capabilities
from imap_semantic_proxy.proxy.tls import ServerTLS
from tests.helpers import (
    Upstream,
    client_context,
    make_config,
    start_proxy,
    with_tls,
    write_cert,
)

GREETING = b"* OK [CAPABILITY IMAP4rev1 STARTTLS COMPRESS=DEFLATE AUTH=PLAIN] Dovecot ready.\r\n"


class CapUpstream(Upstream):
    """Fake Dovecot that advertises STARTTLS and COMPRESS and records received commands."""

    def __init__(self, ssl_context: ssl.SSLContext | None = None) -> None:
        super().__init__(self.handler_impl, ssl_context)
        self.received: list[bytes] = []

    async def handler_impl(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        w.write(GREETING)
        await w.drain()
        while line := await r.readline():
            self.received.append(line)
            tag, _, rest = line.partition(b" ")
            cmd = rest.split()[0].upper() if rest.split() else b""
            if cmd == b"CAPABILITY":
                w.write(b"* CAPABILITY IMAP4rev1 STARTTLS COMPRESS=DEFLATE AUTH=PLAIN\r\n")
                w.write(tag + b" OK Capability completed.\r\n")
            elif cmd == b"LOGIN":
                w.write(tag + b" OK [CAPABILITY IMAP4rev1 COMPRESS=DEFLATE IDLE] Logged in\r\n")
            elif cmd == b"LOGOUT":
                w.write(b"* BYE Logging out\r\n" + tag + b" OK Logout completed.\r\n")
                await w.drain()
                return
            else:
                w.write(tag + b" OK done\r\n")
            await w.drain()


async def command(
    r: asyncio.StreamReader, w: asyncio.StreamWriter, tag: bytes, text: bytes
) -> list[bytes]:
    w.write(tag + b" " + text + b"\r\n")
    await w.drain()
    lines = []
    while True:
        line = await asyncio.wait_for(r.readline(), 2)
        assert line, "connection closed"
        lines.append(line)
        if line.startswith(tag + b" "):
            return lines


@pytest.fixture
def ca() -> trustme.CA:
    return trustme.CA()


# -- capability rewriting -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (
            b"* CAPABILITY IMAP4rev1 STARTTLS COMPRESS=DEFLATE IDLE\r\n",
            b"* CAPABILITY IMAP4rev1 IDLE\r\n",
        ),
        (GREETING, b"* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] Dovecot ready.\r\n"),
        (
            b"a1 OK [CAPABILITY IMAP4rev1 compress=deflate] Logged in\r\n",
            b"a1 OK [CAPABILITY IMAP4rev1] Logged in\r\n",
        ),
        (b"* 1 FETCH (BODY[] {5}\r\n", b"* 1 FETCH (BODY[] {5}\r\n"),
        (b"* OK [UIDVALIDITY 3] UIDs valid\r\n", b"* OK [UIDVALIDITY 3] UIDs valid\r\n"),
    ],
)
def test_rewrite_remove(line: bytes, expected: bytes) -> None:
    policy = CapabilityPolicy(remove=["STARTTLS", "COMPRESS="])
    assert rewrite_capabilities(line, policy) == expected


def test_rewrite_add_is_idempotent() -> None:
    policy = CapabilityPolicy(add=["STARTTLS", "LOGINDISABLED"])
    assert (
        rewrite_capabilities(b"* CAPABILITY IMAP4rev1 STARTTLS\r\n", policy)
        == b"* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED\r\n"
    )


# -- config ---------------------------------------------------------------------------------


def test_config_tls_options() -> None:
    config = parse_config(
        {
            "listen": {"tls": {"cert": "/c.pem", "key": "/k.pem", "starttls": True}},
            "upstream": {
                "tls": True,
                "tls_verify": False,
                "ca_file": "/ca.pem",
                "server_hostname": "mail.example.com",
            },
        }
    )
    assert config.listen.tls.starttls
    assert config.upstream == UpstreamConfig(
        tls=True,
        tls_verify=False,
        ca_file=Path("/ca.pem"),
        server_hostname="mail.example.com",
    )


def test_config_starttls_requires_cert() -> None:
    with pytest.raises(ConfigError, match="starttls"):
        parse_config({"listen": {"tls": {"starttls": True}}})


# -- implicit TLS ---------------------------------------------------------------------------


async def test_implicit_tls_rewrites_caps_and_refuses_starttls(
    ca: trustme.CA, tmp_path: Path
) -> None:
    up = CapUpstream()
    await up.start()
    cert, key = write_cert(ca, tmp_path)
    proxy = await start_proxy(make_config(up.port), ServerTLS(cert, key))
    try:
        r, w = await asyncio.open_connection(
            "127.0.0.1", proxy.port, ssl=client_context(ca), server_hostname="localhost"
        )
        greeting = await r.readline()
        assert b"STARTTLS" not in greeting
        assert b"COMPRESS" not in greeting
        caps = await command(r, w, b"a1", b"CAPABILITY")
        assert caps[0] == b"* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n"
        assert (await command(r, w, b"a2", b"STARTTLS"))[-1].startswith(b"a2 BAD")
        assert (await command(r, w, b"a3", b"COMPRESS DEFLATE"))[-1].startswith(b"a3 NO")
        login = await command(r, w, b"a4", b"LOGIN user pass")
        assert login[-1] == b"a4 OK [CAPABILITY IMAP4rev1 IDLE] Logged in\r\n"
        # STARTTLS and COMPRESS never reached upstream.
        assert [line.split()[1] for line in up.received] == [b"CAPABILITY", b"LOGIN"]
        w.close()
    finally:
        await proxy.close()
        await up.stop()


async def test_certificate_reload_keeps_existing_sessions(ca: trustme.CA, tmp_path: Path) -> None:
    up = CapUpstream()
    await up.start()
    cert, key = write_cert(ca, tmp_path, "localhost")
    tls = ServerTLS(cert, key)
    proxy = await start_proxy(make_config(up.port), tls)
    ctx = client_context(ca)
    try:
        r1, w1 = await asyncio.open_connection(
            "127.0.0.1", proxy.port, ssl=ctx, server_hostname="localhost"
        )
        await r1.readline()
        first_serial = w1.get_extra_info("ssl_object").getpeercert()["serialNumber"]

        write_cert(ca, tmp_path, "localhost")  # renewal overwrites the files
        assert proxy.reload_tls()

        r2, w2 = await asyncio.open_connection(
            "127.0.0.1", proxy.port, ssl=ctx, server_hostname="localhost"
        )
        await r2.readline()
        second_serial = w2.get_extra_info("ssl_object").getpeercert()["serialNumber"]
        assert first_serial != second_serial

        # The session established before the reload is still alive.
        assert (await command(r1, w1, b"a1", b"NOOP"))[-1] == b"a1 OK done\r\n"
        w1.close()
        w2.close()
    finally:
        await proxy.close()
        await up.stop()


async def test_failed_reload_keeps_old_certificate(ca: trustme.CA, tmp_path: Path) -> None:
    up = CapUpstream()
    await up.start()
    cert, key = write_cert(ca, tmp_path)
    proxy = await start_proxy(make_config(up.port), ServerTLS(cert, key))
    ctx = client_context(ca)
    try:
        _r1, w1 = await asyncio.open_connection(
            "127.0.0.1", proxy.port, ssl=ctx, server_hostname="localhost"
        )
        serial = w1.get_extra_info("ssl_object").getpeercert()["serialNumber"]
        key.write_text("not a key")
        assert not proxy.reload_tls()
        r2, w2 = await asyncio.open_connection(
            "127.0.0.1", proxy.port, ssl=ctx, server_hostname="localhost"
        )
        assert (await r2.readline()).startswith(b"* OK")
        assert w2.get_extra_info("ssl_object").getpeercert()["serialNumber"] == serial
        w1.close()
        w2.close()
    finally:
        await proxy.close()
        await up.stop()


# -- STARTTLS -------------------------------------------------------------------------------


async def test_starttls_upgrade(ca: trustme.CA, tmp_path: Path) -> None:
    up = CapUpstream()
    await up.start()
    cert, key = write_cert(ca, tmp_path)
    config = with_tls(make_config(up.port), cert, key, starttls=True)
    proxy = await start_proxy(config, ServerTLS(cert, key))
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        greeting = await r.readline()
        assert b"STARTTLS" in greeting
        assert b"LOGINDISABLED" in greeting
        refused = await command(r, w, b"a1", b"LOGIN user pass")
        assert refused[-1].startswith(b"a1 NO [PRIVACYREQUIRED]")
        assert (await command(r, w, b"a2", b"STARTTLS"))[-1].startswith(b"a2 OK")
        await w.start_tls(client_context(ca), server_hostname="localhost")
        caps = await command(r, w, b"a3", b"CAPABILITY")
        assert caps[0] == b"* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n"
        assert (await command(r, w, b"a4", b"STARTTLS"))[-1].startswith(b"a4 BAD")
        assert (await command(r, w, b"a5", b"LOGIN user pass"))[-1].startswith(b"a5 OK")
        assert [line.split()[1] for line in up.received] == [b"CAPABILITY", b"LOGIN"]
        w.close()
    finally:
        await proxy.close()
        await up.stop()


async def test_starttls_rejects_pipelined_plaintext(ca: trustme.CA, tmp_path: Path) -> None:
    up = CapUpstream()
    await up.start()
    cert, key = write_cert(ca, tmp_path)
    config = with_tls(make_config(up.port), cert, key, starttls=True)
    proxy = await start_proxy(config, ServerTLS(cert, key))
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        await r.readline()
        w.write(b"a1 STARTTLS\r\na2 LOGIN injected pass\r\n")
        await w.drain()
        assert (await asyncio.wait_for(r.readline(), 2)).startswith(b"a1 BAD")
        assert await asyncio.wait_for(r.read(), 2) == b""
        assert up.received == []
    finally:
        await proxy.close()
        await up.stop()


async def test_plain_listener_without_tls_refuses_starttls() -> None:
    up = CapUpstream()
    await up.start()
    proxy = await start_proxy(make_config(up.port))
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        assert b"STARTTLS" not in await r.readline()
        assert (await command(r, w, b"a1", b"STARTTLS"))[-1].startswith(b"a1 BAD")
        w.close()
    finally:
        await proxy.close()
        await up.stop()


# -- upstream TLS ---------------------------------------------------------------------------


async def test_upstream_tls(ca: trustme.CA, tmp_path: Path) -> None:
    up_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ca.issue_cert("dovecot.test").configure_cert(up_ctx)
    up = CapUpstream(up_ctx)
    await up.start()
    ca_file = tmp_path / "ca.pem"
    ca.cert_pem.write_to_path(str(ca_file))
    config = replace(
        make_config(up.port),
        upstream=UpstreamConfig(
            host="127.0.0.1",
            port=up.port,
            tls=True,
            ca_file=ca_file,
            server_hostname="dovecot.test",
        ),
    )
    proxy = await start_proxy(config)
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        assert (await r.readline()).startswith(b"* OK")
        assert (await command(r, w, b"a1", b"NOOP"))[-1] == b"a1 OK done\r\n"
        w.close()
    finally:
        await proxy.close()
        await up.stop()


async def test_upstream_tls_verification_failure(ca: trustme.CA, tmp_path: Path) -> None:
    up_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    trustme.CA().issue_cert("dovecot.test").configure_cert(up_ctx)  # untrusted CA
    up = CapUpstream(up_ctx)
    await up.start()
    ca_file = tmp_path / "ca.pem"
    ca.cert_pem.write_to_path(str(ca_file))
    config = replace(
        make_config(up.port),
        upstream=UpstreamConfig(
            host="127.0.0.1",
            port=up.port,
            tls=True,
            ca_file=ca_file,
            server_hostname="dovecot.test",
        ),
    )
    proxy = await start_proxy(config)
    try:
        r, _w = await asyncio.open_connection("127.0.0.1", proxy.port)
        assert (await asyncio.wait_for(r.readline(), 3)).startswith(b"* BYE")
    finally:
        await proxy.close()
        await up.stop()
