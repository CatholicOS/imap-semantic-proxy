from __future__ import annotations

import asyncio
import contextlib
import gc
import logging
import os
import ssl
import sys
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


# -- atomic TLS reload (tls.py) ----------------------------------------------------------------


async def test_failed_reload_keeps_context_object(ca: trustme.CA, tmp_path: Path) -> None:
    """A failed reload must leave self.context unchanged (atomic replace)."""
    up = CapUpstream()
    await up.start()
    cert, key = write_cert(ca, tmp_path)
    tls = ServerTLS(cert, key)
    original_ctx = tls.context
    proxy = await start_proxy(make_config(up.port), tls)
    try:
        key.write_text("not a key")
        assert not proxy.reload_tls()
        # The context object itself must not have changed.
        assert tls.context is original_ctx
    finally:
        await proxy.close()
        await up.stop()


async def test_successful_reload_replaces_context_object(ca: trustme.CA, tmp_path: Path) -> None:
    """A successful reload must replace self.context with the newly loaded context."""
    up = CapUpstream()
    await up.start()
    cert, key = write_cert(ca, tmp_path, "localhost")
    tls = ServerTLS(cert, key)
    original_ctx = tls.context
    proxy = await start_proxy(make_config(up.port), tls)
    try:
        write_cert(ca, tmp_path, "localhost")  # renewal overwrites files
        assert proxy.reload_tls()
        assert tls.context is not original_ctx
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


# -- admission before TLS handshake (server.py) ------------------------------------------------


async def test_max_connections_implicit_tls_rejection(ca: trustme.CA, tmp_path: Path) -> None:
    """With implicit TLS, max_connections must be enforced before the TLS handshake."""
    up = CapUpstream()
    await up.start()
    cert, key = write_cert(ca, tmp_path)
    proxy = await start_proxy(make_config(up.port, max_connections=1), ServerTLS(cert, key))
    ctx = client_context(ca)
    try:
        r1, _w1 = await asyncio.open_connection(
            "127.0.0.1", proxy.port, ssl=ctx, server_hostname="localhost"
        )
        assert (await r1.readline()).startswith(b"* OK")
        # Second connection must be rejected before the TLS handshake completes.
        # A successful open_connection means the proxy admitted the connection, which fails
        # the requirement that admission is enforced before the handshake.
        with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
            await asyncio.open_connection(
                "127.0.0.1", proxy.port, ssl=ctx, server_hostname="localhost"
            )
    finally:
        await proxy.close()
        await up.stop()


# -- malformed line while TLS required (connection.py) ----------------------------------------


async def test_malformed_line_before_starttls_replied_locally(
    ca: trustme.CA, tmp_path: Path
) -> None:
    """Unparseable lines while TLS is required must be answered locally, not forwarded."""
    up = CapUpstream()
    await up.start()
    cert, key = write_cert(ca, tmp_path)
    config = with_tls(make_config(up.port), cert, key, starttls=True)
    proxy = await start_proxy(config, ServerTLS(cert, key))
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        await r.readline()  # greeting
        # Send a line with an invalid tag character (double-quote)
        w.write(b'"bad tag CAPABILITY\r\n')
        await w.drain()
        resp = await asyncio.wait_for(r.readline(), 2)
        assert resp.startswith(b"* BAD")
        assert up.received == []  # malformed line never reached upstream
        w.close()
    finally:
        await proxy.close()
        await up.stop()


async def test_malformed_tag_login_before_starttls_not_forwarded(
    ca: trustme.CA, tmp_path: Path
) -> None:
    """A LOGIN whose tag holds an invalid character must not bypass the pre-TLS refusal."""
    up = CapUpstream()
    await up.start()
    cert, key = write_cert(ca, tmp_path)
    config = with_tls(make_config(up.port), cert, key, starttls=True)
    proxy = await start_proxy(config, ServerTLS(cert, key))
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        await r.readline()  # greeting
        w.write(b't"1 LOGIN user pass\r\n')
        await w.drain()
        resp = await asyncio.wait_for(r.readline(), 2)
        assert resp.startswith(b"* BAD")
        # The session stays usable and the credentials never reached upstream.
        assert (await command(r, w, b"a2", b"NOOP"))[-1].startswith(b"a2 OK")
        assert all(b"LOGIN" not in line for line in up.received)
        w.close()
    finally:
        await proxy.close()
        await up.stop()


# -- LOGIN with non-synchronizing literal (connection.py) -------------------------------------


async def test_login_nonsync_literal_framing_preserved(ca: trustme.CA, tmp_path: Path) -> None:
    """After refusing LOGIN with a non-sync literal, the next command must not be misread."""
    up = CapUpstream()
    await up.start()
    cert, key = write_cert(ca, tmp_path)
    config = with_tls(make_config(up.port), cert, key, starttls=True)
    proxy = await start_proxy(config, ServerTLS(cert, key))
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        await r.readline()  # greeting
        # LOGIN with a 7-byte non-synchronizing literal password ({7+}).
        # The literal bytes are "secret\n" — the "\n" means a naive parser would read
        # "secret" as an IMAP line and try to execute it as a command.
        # The command is properly terminated with CRLF after the literal data.
        w.write(b"a1 LOGIN user {7+}\r\nsecret\n\r\n")
        await w.drain()
        resp = await asyncio.wait_for(r.readline(), 2)
        # Must be a tagged NO/BAD — the proxy must NOT emit an untagged * BAD first.
        assert not resp.startswith(b"*"), (
            f"Got untagged response instead of tagged refusal: {resp!r}"
        )
        assert b"NO" in resp or b"BAD" in resp
        # Proxy must still be alive: attempt STARTTLS to verify framing is intact.  No
        # untagged response may precede the tagged OK (a stray "* BAD" would mean the
        # trailing CRLF after the literal was misread as a new command).
        starttls = await command(r, w, b"a2", b"STARTTLS")
        assert len(starttls) == 1, f"stray response after refused LOGIN: {starttls!r}"
        assert starttls[0].startswith(b"a2 OK")
        # "secret\n" bytes were part of the literal — they must NOT reach upstream.
        assert all(b"secret" not in line for line in up.received)
        w.close()
    finally:
        await proxy.close()
        await up.stop()


# -- synchronizing literal upstream rejection (connection.py) ---------------------------------


async def test_sync_literal_upstream_rejection_unblocks_parser(
    tmp_path: Path,
) -> None:
    """When upstream rejects a command before '+', the parser must unblock and read on."""

    class RejectLiteralUpstream(Upstream):
        """Fake Dovecot that returns BAD for any APPEND command."""

        def __init__(self) -> None:
            super().__init__(self.handler_impl)
            self.received: list[bytes] = []

        async def handler_impl(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            w.write(b"* OK ready\r\n")
            await w.drain()
            while line := await r.readline():
                self.received.append(line)
                tag, _, rest = line.partition(b" ")
                cmd = rest.split()[0].upper() if rest.split() else b""
                if cmd == b"APPEND":
                    w.write(tag + b" BAD [OVERQUOTA] Quota exceeded\r\n")
                elif cmd == b"NOOP":
                    w.write(tag + b" OK done\r\n")
                else:
                    w.write(tag + b" OK ok\r\n")
                await w.drain()

    up = RejectLiteralUpstream()
    await up.start()
    proxy = await start_proxy(make_config(up.port))
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        assert (await r.readline()).startswith(b"* OK")

        # Send APPEND with synchronizing literal; upstream will reject without sending '+'
        w.write(b"a1 APPEND INBOX {20}\r\n")
        await w.drain()
        # Proxy must not hang; the BAD response must arrive.
        resp = await asyncio.wait_for(r.readline(), 3)
        assert resp.startswith(b"a1 BAD")

        # Proxy must have returned to command-parsing mode.
        noop = await asyncio.wait_for(command(r, w, b"a2", b"NOOP"), 3)
        assert noop[-1] == b"a2 OK done\r\n"
        w.close()
    finally:
        await proxy.close()
        await up.stop()


# -- pipelined command during sync literal wait (connection.py) --------------------------------


async def test_sync_literal_unrelated_response_forwarded_before_rejection(
    tmp_path: Path,
) -> None:
    """Pipelined response for another tag must be forwarded without releasing the literal wait.

    When the client sends ``a0 NOOP`` followed by ``a1 APPEND INBOX {20}``, upstream may
    answer ``a0 OK`` before it answers ``a1``.  That ``a0 OK`` must be forwarded to the client
    immediately; it must NOT be mistaken for a rejection of the ``a1`` literal.  Only the
    ``a1 BAD`` (or ``a1 OK``) from upstream should end the literal wait.
    """

    class PipelinedUpstream(Upstream):
        """Answers NOOP immediately, then rejects APPEND without granting the literal."""

        def __init__(self) -> None:
            super().__init__(self.handler_impl)
            self.received: list[bytes] = []

        async def handler_impl(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            w.write(b"* OK ready\r\n")
            await w.drain()
            while line := await r.readline():
                self.received.append(line)
                tag, _, rest = line.partition(b" ")
                cmd = rest.split()[0].upper() if rest.split() else b""
                if cmd == b"NOOP":
                    w.write(tag + b" OK done\r\n")
                elif cmd == b"APPEND":
                    # Reject without sending '+', so the literal is never granted.
                    w.write(tag + b" BAD [OVERQUOTA] Quota exceeded\r\n")
                else:
                    w.write(tag + b" OK ok\r\n")
                await w.drain()

    up = PipelinedUpstream()
    await up.start()
    proxy = await start_proxy(make_config(up.port))
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        assert (await r.readline()).startswith(b"* OK")

        # Pipeline NOOP before APPEND.  Upstream will answer a0 OK before a1 BAD.
        w.write(b"a0 NOOP\r\na1 APPEND INBOX {20}\r\n")
        await w.drain()

        # First response must be the NOOP completion (a0 OK), NOT an a1 rejection.
        first = await asyncio.wait_for(r.readline(), 3)
        assert first == b"a0 OK done\r\n", f"Expected a0 OK, got {first!r}"

        # Second response is the APPEND rejection (a1 BAD).
        second = await asyncio.wait_for(r.readline(), 3)
        assert second.startswith(b"a1 BAD"), f"Expected a1 BAD, got {second!r}"

        # Proxy must have returned to command-parsing mode.
        noop2 = await asyncio.wait_for(command(r, w, b"a2", b"NOOP"), 3)
        assert noop2[-1] == b"a2 OK done\r\n"
        w.close()
    finally:
        await proxy.close()
        await up.stop()


async def test_status_response_with_brace_text_not_misframed(tmp_path: Path) -> None:
    """Status text ending in {N} must not trigger literal ingestion."""

    class BraceUpstream(Upstream):
        """Returns a status response whose text ends with {5} (legal status text)."""

        def __init__(self) -> None:
            super().__init__(self.handler_impl)

        async def handler_impl(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            w.write(b"* OK Server is running {1000}\r\n")
            await w.drain()
            while line := await r.readline():
                tag, _, _ = line.partition(b" ")
                w.write(tag + b" OK done\r\n")
                await w.drain()

    up = BraceUpstream()
    await up.start()
    proxy = await start_proxy(make_config(up.port))
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        # Greeting contains {1000}; proxy must NOT try to read 1000 bytes from upstream.
        greeting = await asyncio.wait_for(r.readline(), 3)
        assert b"OK" in greeting
        assert b"1000" in greeting
        # Proxy must still be functional after the greeting.
        noop = await asyncio.wait_for(command(r, w, b"a1", b"NOOP"), 3)
        assert noop[-1] == b"a1 OK done\r\n"
        w.close()
    finally:
        await proxy.close()
        await up.stop()


# -- second pipelined-data check in STARTTLS (connection.py) ----------------------------------


async def test_starttls_second_pipeline_check(ca: trustme.CA, tmp_path: Path) -> None:
    """Data sent after STARTTLS OK but before the TLS handshake must close the connection."""
    up = CapUpstream()
    await up.start()
    cert, key = write_cert(ca, tmp_path)
    config = with_tls(make_config(up.port), cert, key, starttls=True)
    proxy = await start_proxy(config, ServerTLS(cert, key))
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        await r.readline()  # greeting
        w.write(b"a1 STARTTLS\r\n")
        await w.drain()
        ok = await asyncio.wait_for(r.readline(), 2)
        assert ok.startswith(b"a1 OK")
        # Inject plaintext before the client performs the TLS handshake.
        w.write(b"a2 LOGIN injected pass\r\n")
        await w.drain()
        # Proxy must close the connection.
        result = await asyncio.wait_for(r.read(), 3)
        assert result == b""
        assert up.received == []
    finally:
        await proxy.close()
        await up.stop()


# -- STARTTLS after certificate reload (server.py / connection.py) ----------------------------


async def test_starttls_after_reload_presents_new_certificate(
    ca: trustme.CA, tmp_path: Path
) -> None:
    """A STARTTLS upgrade on a pre-reload session must present the new certificate.

    Connection must not capture the SSLContext at accept time.  It must call the
    ``starttls_context`` callable at upgrade time so a reloaded certificate is
    presented even to sessions that were accepted before the reload.
    """
    up = CapUpstream()
    await up.start()
    cert, key = write_cert(ca, tmp_path, "localhost")
    tls = ServerTLS(cert, key)
    config = with_tls(make_config(up.port), cert, key, starttls=True)
    proxy = await start_proxy(config, tls)
    ctx = client_context(ca)
    try:
        # Open a connection BEFORE reload — this is the session under test.
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        await r.readline()  # greeting

        # Open a second connection and upgrade it to record the OLD certificate serial.
        r2, w2 = await asyncio.open_connection("127.0.0.1", proxy.port)
        await r2.readline()
        assert (await command(r2, w2, b"p1", b"STARTTLS"))[-1].startswith(b"p1 OK")
        await w2.start_tls(ctx, server_hostname="localhost")
        old_serial = w2.get_extra_info("ssl_object").getpeercert()["serialNumber"]
        w2.close()

        # Reload to a fresh certificate (overwrites the cert/key files in-place).
        write_cert(ca, tmp_path, "localhost")
        assert proxy.reload_tls()

        # STARTTLS on the pre-reload plaintext session must present the NEW cert.
        assert (await command(r, w, b"s1", b"STARTTLS"))[-1].startswith(b"s1 OK")
        await w.start_tls(ctx, server_hostname="localhost")
        new_serial = w.get_extra_info("ssl_object").getpeercert()["serialNumber"]
        assert new_serial != old_serial, (
            "STARTTLS after reload presented the old certificate (serial unchanged)"
        )
        w.close()
    finally:
        await proxy.close()
        await up.stop()


# -- synchronizing literal in _drain_command_rest (connection.py) ------------------------------


async def test_login_sync_literal_in_continuation_closes_connection(
    ca: trustme.CA, tmp_path: Path
) -> None:
    """A synchronizing literal inside a LOGIN continuation must close the connection.

    When STARTTLS is required, the proxy refuses LOGIN and drains any non-synchronizing
    literals already in flight.  If the continuation line itself announces a synchronizing
    literal, the client is waiting for '+' that will never arrive.  The proxy must close
    the connection instead of hanging.

    Command sent::

        a1 LOGIN user {4+}
        pass {5}

    The first literal {4+} is non-synchronizing (bytes arrive immediately).
    The continuation announces {5} — a synchronizing literal — so the client will
    stall waiting for '+'.  The proxy must close the connection cleanly.
    """
    up = CapUpstream()
    await up.start()
    cert, key = write_cert(ca, tmp_path)
    config = with_tls(make_config(up.port), cert, key, starttls=True)
    proxy = await start_proxy(config, ServerTLS(cert, key))
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        await r.readline()  # greeting

        # First line: LOGIN with a 4-byte non-synchronizing literal username.
        # Continuation line: sync literal {5} for the password (client will stall
        # waiting for '+' that the proxy will never send).
        w.write(b"a1 LOGIN {4+}\r\nuser {5}\r\n")
        await w.drain()

        # Proxy should send a tagged NO/BAD then close the connection.
        resp = await asyncio.wait_for(r.readline(), 2)
        assert b"NO" in resp or b"BAD" in resp, f"Expected rejection, got {resp!r}"

        # Connection must close — not hang waiting for literal bytes.
        eof = await asyncio.wait_for(r.read(), 2)
        assert eof == b"", "Proxy must close connection after sync literal in continuation"

        # Nothing must have reached upstream.
        assert up.received == []
        w.close()
    finally:
        await proxy.close()
        await up.stop()


# -- session closed while a STARTTLS handshake is pending (connection.py) ---------------------


async def test_close_during_starttls_handshake_is_clean(
    ca: trustme.CA, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Closing a session whose STARTTLS handshake is still pending ends it quietly.

    Regression: when the transport is closed locally mid-handshake (here by server shutdown),
    ``loop.start_tls()`` returns ``None`` instead of raising, and ``StreamWriter.start_tls()``
    then fails with ``AttributeError``. The session was logged as a relay error, and the
    writer, left without a transport, raised again when it was garbage-collected; closing the
    session also stalled until the close timeout.
    """
    up = CapUpstream()
    await up.start()
    cert, key = write_cert(ca, tmp_path)
    config = with_tls(make_config(up.port), cert, key, starttls=True)
    proxy = await start_proxy(config, ServerTLS(cert, key))
    unraisable: list[sys.UnraisableHookArgs] = []
    previous_hook = sys.unraisablehook
    sys.unraisablehook = unraisable.append
    try:
        with caplog.at_level(logging.DEBUG, logger="imap_semantic_proxy"):
            r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
            await r.readline()  # greeting
            assert (await command(r, w, b"a1", b"STARTTLS"))[-1].startswith(b"a1 OK")
            # The client never starts the handshake; shut down while the proxy waits for it.
            await asyncio.sleep(0.05)
            # Well under the 5 s close timeout: the session must not wait for a close that the
            # TLS layer never reports.
            await asyncio.wait_for(proxy.close(), 2)
            w.close()
            del r, w
            gc.collect()
    finally:
        sys.unraisablehook = previous_hook
        await proxy.close()
        await up.stop()
    errors = [rec for rec in caplog.records if rec.levelno >= logging.ERROR]
    assert errors == [], [rec.getMessage() for rec in errors]
    assert unraisable == [], [repr(u.exc_value) for u in unraisable]


# -- server built from configuration alone (server.py) ----------------------------------------


async def test_server_without_explicit_tls_enforces_starttls_from_config(
    ca: trustme.CA, tmp_path: Path
) -> None:
    """``ProxyServer(config)`` must honour ``listen.tls.starttls`` without a ``ServerTLS``."""
    up = CapUpstream()
    await up.start()
    cert, key = write_cert(ca, tmp_path)
    proxy = await start_proxy(with_tls(make_config(up.port), cert, key, starttls=True))
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        greeting = await r.readline()
        assert b"STARTTLS" in greeting
        assert b"LOGINDISABLED" in greeting
        refused = await command(r, w, b"a1", b"LOGIN user pass")
        assert refused[-1].startswith(b"a1 NO [PRIVACYREQUIRED]")
        assert up.received == []
        w.close()
    finally:
        await proxy.close()
        await up.stop()


async def test_server_without_explicit_tls_uses_implicit_tls_from_config(
    ca: trustme.CA, tmp_path: Path
) -> None:
    """``ProxyServer(config)`` with a certificate configured must not listen in plain text."""
    up = CapUpstream()
    await up.start()
    cert, key = write_cert(ca, tmp_path)
    proxy = await start_proxy(with_tls(make_config(up.port), cert, key))
    try:
        r, w = await asyncio.open_connection(
            "127.0.0.1", proxy.port, ssl=client_context(ca), server_hostname="localhost"
        )
        assert (await r.readline()).startswith(b"* OK")
        w.close()
    finally:
        await proxy.close()
        await up.stop()


# -- PREAUTH greeting while STARTTLS is required (connection.py) ------------------------------


class PreauthUpstream(Upstream):
    """Fake Dovecot that starts every session pre-authenticated."""

    def __init__(self) -> None:
        super().__init__(self.handler_impl)
        self.received: list[bytes] = []

    async def handler_impl(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        w.write(b"* PREAUTH [CAPABILITY IMAP4rev1] Logged in as user\r\n")
        await w.drain()
        while line := await r.readline():
            self.received.append(line)
            w.write(line.split(b" ", 1)[0] + b" OK done\r\n")
            await w.drain()


async def test_preauth_greeting_refused_while_starttls_required(
    ca: trustme.CA, tmp_path: Path
) -> None:
    """A PREAUTH session would skip STARTTLS, which is only valid before authentication."""
    up = PreauthUpstream()
    await up.start()
    cert, key = write_cert(ca, tmp_path)
    proxy = await start_proxy(with_tls(make_config(up.port), cert, key, starttls=True))
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        greeting = await asyncio.wait_for(r.readline(), 2)
        assert greeting.startswith(b"* BYE [PRIVACYREQUIRED]")
        w.write(b"a1 SELECT INBOX\r\n")
        with contextlib.suppress(ConnectionError):
            await w.drain()
        # The session is closed: a clean EOF, or a reset if the proxy closed its socket
        # with the SELECT still unread.
        try:
            rest = await asyncio.wait_for(r.read(), 2)
        except ConnectionResetError:
            rest = b""
        assert rest == b""
        assert up.received == []
        w.close()
    finally:
        await proxy.close()
        await up.stop()


async def test_preauth_greeting_forwarded_over_implicit_tls(ca: trustme.CA, tmp_path: Path) -> None:
    """Over an encrypted client connection, PREAUTH needs no STARTTLS and passes through."""
    up = PreauthUpstream()
    await up.start()
    cert, key = write_cert(ca, tmp_path)
    proxy = await start_proxy(with_tls(make_config(up.port), cert, key))
    try:
        r, w = await asyncio.open_connection(
            "127.0.0.1", proxy.port, ssl=client_context(ca), server_hostname="localhost"
        )
        assert (await r.readline()).startswith(b"* PREAUTH")
        assert (await command(r, w, b"a1", b"SELECT INBOX"))[-1] == b"a1 OK done\r\n"
        w.close()
    finally:
        await proxy.close()
        await up.stop()


# -- several synchronizing literals in one command (connection.py) ----------------------------


async def test_untagged_response_before_second_literal_grant_is_not_a_rejection() -> None:
    """The waiting command's tag comes from its first line, not from a continuation line.

    ``a1 APPEND {5}`` sends the mailbox as a literal, so the next line (`` {N}``) has no
    command head. An untagged response before the second ``+`` must not be taken as the
    rejection of ``a1``; otherwise the message data is parsed as command lines.
    """
    message = b"x" * (2 * 1024 * 1024)  # no newline: longer than the command-line limit

    class TwoLiteralUpstream(Upstream):
        def __init__(self) -> None:
            super().__init__(self.handler_impl)
            self.received: list[bytes] = []

        async def handler_impl(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            w.write(b"* OK ready\r\n")
            await w.drain()
            assert await r.readline() == b"a1 APPEND {5}\r\n"
            w.write(b"+ go\r\n")
            await w.drain()
            self.received.append(await r.readexactly(5))
            assert await r.readline() == b" {%d}\r\n" % len(message)
            w.write(b"* 3 EXISTS\r\n")  # unrelated untagged update before the grant
            await w.drain()
            await asyncio.sleep(0.05)
            w.write(b"+ go\r\n")
            await w.drain()
            self.received.append(await r.readexactly(len(message)))
            assert await r.readline() == b"\r\n"
            w.write(b"a1 OK APPEND completed\r\n")
            await w.drain()
            await r.read()

    up = TwoLiteralUpstream()
    await up.start()
    proxy = await start_proxy(make_config(up.port))
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        await r.readline()  # greeting
        w.write(b"a1 APPEND {5}\r\n")
        await w.drain()
        assert await asyncio.wait_for(r.readline(), 2) == b"+ go\r\n"
        w.write(b"INBOX {%d}\r\n" % len(message))
        await w.drain()
        assert await asyncio.wait_for(r.readline(), 2) == b"* 3 EXISTS\r\n"
        assert await asyncio.wait_for(r.readline(), 2) == b"+ go\r\n"
        w.write(message + b"\r\n")
        await w.drain()
        assert await asyncio.wait_for(r.readline(), 5) == b"a1 OK APPEND completed\r\n"
        assert up.received == [b"INBOX", message]
        w.close()
    finally:
        await proxy.close()
        await up.stop()


# -- continuation text that looks like a literal marker (connection.py) -----------------------


async def test_continuation_text_ending_in_braces_is_not_a_literal() -> None:
    """A ``+`` continuation carries free text; ``{N}`` at its end announces no literal."""

    class IdleUpstream(Upstream):
        def __init__(self) -> None:
            super().__init__(self.handler_impl)

        async def handler_impl(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            w.write(b"* OK ready\r\n")
            await w.drain()
            assert await r.readline() == b"a1 IDLE\r\n"
            w.write(b"+ idling {1000}\r\n")
            await w.drain()
            assert await r.readline() == b"DONE\r\n"
            w.write(b"a1 OK IDLE terminated\r\n")
            await w.drain()
            await r.read()

    up = IdleUpstream()
    await up.start()
    proxy = await start_proxy(make_config(up.port))
    try:
        r, w = await asyncio.open_connection("127.0.0.1", proxy.port)
        await r.readline()  # greeting
        w.write(b"a1 IDLE\r\n")
        await w.drain()
        assert await asyncio.wait_for(r.readline(), 2) == b"+ idling {1000}\r\n"
        w.write(b"DONE\r\n")
        await w.drain()
        assert await asyncio.wait_for(r.readline(), 2) == b"a1 OK IDLE terminated\r\n"
        # A reply from the proxy itself needs the client lock, which a phantom literal wait
        # would hold until 1000 more bytes arrived from upstream.
        w.write(b"a2 COMPRESS DEFLATE\r\n")
        await w.drain()
        assert (await asyncio.wait_for(r.readline(), 2)).startswith(b"a2 NO")
        w.close()
    finally:
        await proxy.close()
        await up.stop()


# -- certificates by server name (SNI) ------------------------------------------------------


def write_sni(ca: trustme.CA, directory: Path, *names: str) -> None:
    """Write one combined certificate-and-key file per name, as the certificate helper does."""
    directory.mkdir(parents=True, exist_ok=True)
    for name in names:
        ca.issue_cert(name).private_key_and_cert_chain_pem.write_to_path(
            str(directory / f"{name}.pem")
        )


async def served_name(port: int, ca: trustme.CA, server_name: str | None) -> str:
    """Connect with ``server_name`` as SNI and return the certificate's first DNS name."""
    ctx = client_context(ca)
    ctx.check_hostname = False  # the chain is verified; the name is what the test checks
    _r, w = await asyncio.open_connection("127.0.0.1", port, ssl=ctx, server_hostname=server_name)
    cert = w.get_extra_info("ssl_object").getpeercert()
    w.close()
    with contextlib.suppress(ConnectionError, ssl.SSLError):
        await w.wait_closed()
    return next(value for kind, value in cert["subjectAltName"] if kind == "DNS")


async def test_certificate_chosen_by_server_name(ca: trustme.CA, tmp_path: Path) -> None:
    up = CapUpstream()
    await up.start()
    cert, key = write_cert(ca, tmp_path, "default.example")
    write_sni(ca, tmp_path / "sni", "mail.example.com", "example.org")
    (tmp_path / "sni" / "README").write_text("not a certificate")
    (tmp_path / "sni" / "Upper.example.pem").write_text("ignored: not lowercase")
    tls = ServerTLS(cert, key, tmp_path / "sni")
    assert tls.server_names == ("example.org", "mail.example.com")
    proxy = await start_proxy(make_config(up.port), tls)
    try:
        assert await served_name(proxy.port, ca, "mail.example.com") == "mail.example.com"
        assert await served_name(proxy.port, ca, "example.org") == "example.org"
        # Names are matched without regard to case.
        ctx = client_context(ca)
        ctx.check_hostname = False
        _r, w = await asyncio.open_connection(
            "127.0.0.1", proxy.port, ssl=ctx, server_hostname="MAIL.Example.COM"
        )
        sans = w.get_extra_info("ssl_object").getpeercert()["subjectAltName"]
        assert ("DNS", "mail.example.com") in sans
        w.close()
        # Other names, and clients without SNI, get the default certificate.
        assert await served_name(proxy.port, ca, "other.example") == "default.example"
        assert await served_name(proxy.port, ca, None) == "default.example"
    finally:
        await proxy.close()
        await up.stop()


async def test_reload_reads_the_sni_folder_again(ca: trustme.CA, tmp_path: Path) -> None:
    up = CapUpstream()
    await up.start()
    cert, key = write_cert(ca, tmp_path, "default.example")
    sni = tmp_path / "sni"
    write_sni(ca, sni, "a.example")
    proxy = await start_proxy(make_config(up.port), ServerTLS(cert, key, sni))
    try:
        assert await served_name(proxy.port, ca, "b.example") == "default.example"
        write_sni(ca, sni, "b.example")  # Plesk added a domain
        assert proxy.reload_tls()
        assert await served_name(proxy.port, ca, "b.example") == "b.example"

        # A broken file fails the whole reload; the previous certificates stay in use.
        (sni / "c.example.pem").write_text("broken")
        (sni / "b.example.pem").unlink()
        assert not proxy.reload_tls()
        assert await served_name(proxy.port, ca, "b.example") == "b.example"
        assert proxy.tls is not None and proxy.tls.server_names == ("a.example", "b.example")
    finally:
        await proxy.close()
        await up.stop()


def test_missing_sni_folder_is_an_error(ca: trustme.CA, tmp_path: Path) -> None:
    cert, key = write_cert(ca, tmp_path)
    with pytest.raises(FileNotFoundError):
        ServerTLS(cert, key, tmp_path / "nope")


def test_sni_dir_config(tmp_path: Path) -> None:
    config = parse_config(
        {
            "listen": {"tls": {"cert": "/c.pem", "key": "/k.pem", "sni_dir": "/etc/x/sni"}},
            "semantic": {"token": "t"},
        }
    )
    assert config.listen.tls.sni_dir == Path("/etc/x/sni")
    with pytest.raises(ConfigError, match="sni_dir requires"):
        parse_config({"listen": {"tls": {"sni_dir": "/etc/x/sni"}}, "semantic": {"token": "t"}})


@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="needs POSIX non-root")
def test_unlistable_sni_folder_fails_the_reload(ca: trustme.CA, tmp_path: Path) -> None:
    cert, key = write_cert(ca, tmp_path, "default.example")
    sni = tmp_path / "sni"
    write_sni(ca, sni, "a.example")
    tls = ServerTLS(cert, key, sni)
    sni.chmod(0o311)  # files still reachable, but the folder cannot be listed
    try:
        assert not tls.reload()
        assert tls.server_names == ("a.example",)
    finally:
        sni.chmod(0o755)
