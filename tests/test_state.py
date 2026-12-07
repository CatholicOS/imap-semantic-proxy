from __future__ import annotations

import asyncio
import base64
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
import trustme

from imap_semantic_proxy.imap.parser import parse_command
from imap_semantic_proxy.imap.state import (
    Phase,
    SessionState,
    decode_mailbox_name,
    sasl_user,
)
from imap_semantic_proxy.proxy.connection import Connection
from imap_semantic_proxy.proxy.server import ProxyServer
from imap_semantic_proxy.proxy.tls import ServerTLS
from tests.fake_imap import FakeImapServer, Mailbox, make_message
from tests.helpers import client_context, make_config, start_proxy, with_tls, write_cert
from tests.imap_client import ImapClient


def b64(data: bytes) -> bytes:
    return base64.b64encode(data)


def feed(state: SessionState, command: bytes, *responses: bytes) -> None:
    state.on_command(parse_command(command))
    for r in responses:
        state.on_response(r)


# -- unit: SessionState ---------------------------------------------------------------------


def test_login_select_logout() -> None:
    s = SessionState()
    feed(s, b"a1 LOGIN alice@example.com secret\r\n", b"a1 OK Logged in\r\n")
    assert (s.phase, s.user) == (Phase.AUTHENTICATED, "alice@example.com")
    feed(
        s,
        b"a2 SELECT inbox\r\n",
        b"* 3 EXISTS\r\n",
        b"* OK [UIDVALIDITY 1001] UIDs valid\r\n",
        b"a2 OK [READ-WRITE] Select completed.\r\n",
    )
    assert s.phase is Phase.SELECTED
    assert s.selected is not None
    assert (s.selected.name, s.selected.uidvalidity, s.selected.exists) == ("INBOX", 1001, 3)
    assert not s.selected.read_only
    feed(s, b"a3 LOGOUT\r\n", b"* BYE Logging out\r\n", b"a3 OK Logout completed.\r\n")
    assert s.phase is Phase.LOGOUT
    assert s.selected is None


def test_failed_login_keeps_state() -> None:
    s = SessionState()
    feed(s, b"a1 LOGIN alice bad\r\n", b"a1 NO [AUTHENTICATIONFAILED] Failed\r\n")
    assert (s.phase, s.user) == (Phase.NOT_AUTHENTICATED, None)


def test_login_with_literal_and_quoted() -> None:
    s = SessionState()
    feed(s, b'a1 LOGIN {17}\r\nalice@example.com "p w"\r\n', b"a1 OK\r\n")
    assert s.user == "alice@example.com"


def test_examine_and_read_only() -> None:
    s = SessionState()
    feed(s, b"a1 LOGIN u p\r\n", b"a1 OK\r\n")
    feed(s, b"a2 EXAMINE Archive\r\n", b"* 1 EXISTS\r\n", b"a2 OK Examine completed.\r\n")
    assert s.selected is not None and s.selected.read_only
    feed(s, b"a3 SELECT Sent\r\n", b"* 0 EXISTS\r\n", b"a3 OK [READ-ONLY] Select done\r\n")
    assert s.selected is not None and s.selected.read_only and s.selected.name == "Sent"


def test_failed_select_deselects() -> None:
    s = SessionState()
    feed(s, b"a1 LOGIN u p\r\n", b"a1 OK\r\n")
    feed(s, b"a2 SELECT INBOX\r\n", b"* 5 EXISTS\r\n", b"a2 OK\r\n")
    # Untagged data during the pending SELECT belongs to the new mailbox, not the old one.
    feed(s, b"a3 SELECT Nope\r\n", b"* 9 EXISTS\r\n")
    assert s.selected is not None and s.selected.exists == 5
    s.on_response(b"a3 NO [NONEXISTENT] Mailbox doesn't exist\r\n")
    assert s.selected is None
    assert s.phase is Phase.AUTHENTICATED


def test_exists_and_expunge_tracking() -> None:
    s = SessionState()
    feed(s, b"a1 LOGIN u p\r\n", b"a1 OK\r\n")
    feed(s, b"a2 SELECT INBOX\r\n", b"* 3 EXISTS\r\n", b"a2 OK\r\n")
    s.on_response(b"* 4 EXISTS\r\n")
    s.on_response(b"* 2 EXPUNGE\r\n")
    assert s.selected is not None and s.selected.exists == 3


def test_close_and_unselect() -> None:
    for cmd in (b"CLOSE", b"UNSELECT"):
        s = SessionState()
        feed(s, b"a1 LOGIN u p\r\n", b"a1 OK\r\n")
        feed(s, b"a2 SELECT INBOX\r\n", b"a2 OK\r\n")
        feed(s, b"a3 " + cmd + b"\r\n", b"a3 OK\r\n")
        assert (s.phase, s.selected) == (Phase.AUTHENTICATED, None)


def test_preauth_and_bye() -> None:
    s = SessionState()
    s.on_response(b"* PREAUTH IMAP4rev1 server logged in as alice\r\n")
    assert s.authenticated
    s.on_response(b"* BYE Server shutting down\r\n")
    assert s.phase is Phase.LOGOUT


def test_untracked_and_unknown_tags_ignored() -> None:
    s = SessionState()
    feed(s, b"a1 NOOP\r\n", b"a1 OK\r\n")
    assert s.on_response(b"zz OK whatever\r\n") == "zz"
    assert s.phase is Phase.NOT_AUTHENTICATED


def test_authenticate_plain_with_continuation() -> None:
    s = SessionState()
    s.on_command(parse_command(b"a1 AUTHENTICATE PLAIN\r\n"))
    s.on_response(b"+ \r\n")
    s.on_auth_continuation(b64(b"\x00alice@example.com\x00secret") + b"\r\n")
    s.on_response(b"a1 OK Logged in\r\n")
    assert (s.phase, s.user) == (Phase.AUTHENTICATED, "alice@example.com")


def test_authenticate_sasl_ir() -> None:
    s = SessionState()
    ir = b64(b"\x00bob@example.com\x00pw")
    feed(s, b"a1 AUTHENTICATE PLAIN " + ir + b"\r\n", b"a1 OK\r\n")
    assert s.user == "bob@example.com"


def test_tag_reuse_cannot_misattribute_login() -> None:
    # Pipelined: Dovecot answers the first LOGIN OK and rejects the second, but both completions
    # carry tag x, so the proxy must not credit the success to the victim.
    s = SessionState()
    s.on_command(parse_command(b"x LOGIN attacker@example.com pw\r\n"))
    s.on_command(parse_command(b"x LOGIN victim@example.com wrong\r\n"))
    s.on_response(b"x OK Logged in\r\n")
    s.on_response(b"x BAD Already logged in\r\n")
    assert s.desynchronized
    assert s.user is None
    feed(s, b"y SELECT INBOX\r\n", b"* 3 EXISTS\r\n", b"y OK\r\n")
    assert s.selected is None


def test_tag_reuse_with_untracked_command() -> None:
    s = SessionState()
    s.on_untracked("x")
    s.on_command(parse_command(b"x LOGIN victim@example.com wrong\r\n"))
    s.on_response(b"x OK NOOP completed\r\n")
    assert s.desynchronized and s.user is None


def test_tag_reuse_after_completion_is_fine() -> None:
    s = SessionState()
    feed(s, b"a NOOP\r\n", b"a OK\r\n")
    feed(s, b"a LOGIN alice pw\r\n", b"a OK\r\n")
    assert not s.desynchronized and s.user == "alice"


@pytest.mark.parametrize(
    ("mech", "responses", "user"),
    [
        ("PLAIN", [b64(b"\x00alice\x00pw")], "alice"),
        ("PLAIN", [b64(b"shared@x\x00admin\x00pw")], "shared@x"),
        ("LOGIN", [b64(b"alice@x"), b64(b"pw")], "alice@x"),
        ("XOAUTH2", [b64(b"user=alice@x\x01auth=Bearer t\x01\x01")], "alice@x"),
        ("OAUTHBEARER", [b64(b"n,a=alice@x,\x01host=h\x01auth=Bearer t\x01\x01")], "alice@x"),
        ("SCRAM-SHA-256", [b64(b"n,,n=al=2Cice,r=abc")], "al,ice"),
        ("CRAM-MD5", [b64(b"alice@x 0123456789abcdef0123456789abcdef")], "alice@x"),
        ("CRAM-MD5", [b64(b"alice@x")], None),
        ("CRAM-MD5", [b64(b"alice@x not-a-digest")], None),
        (
            "DIGEST-MD5",
            [b64(b'username="alice@x",realm="x",nonce="n,o",nc=00000001,response=abc'), b"="],
            "alice@x",
        ),
        ("DIGEST-MD5", [b64(b'username="al\\"ice",authzid="shared@x",qop=auth')], "shared@x"),
        ("DIGEST-MD5", [b64(b'realm="x",nonce="username=victim"')], None),
        ("DIGEST-MD5", [b64(b'username="unterminated')], None),
        ("PLAIN", [b"!!notbase64"], None),
        ("GSSAPI", [b64(b"opaque")], None),
        ("PLAIN", [], None),
        # SCRAM: only the GS2 header's a= is the authzid; a trailing a= is an extension.
        ("SCRAM-SHA-256", [b64(b"n,,n=attacker,r=abc,a=victim")], "attacker"),
        ("SCRAM-SHA-256", [b64(b"n,a=admin,n=alice,r=abc")], "admin"),
        ("OAUTHBEARER", [b64(b"n,,\x01a=victim\x01auth=Bearer x\x01\x01")], None),
    ],
)
def test_sasl_user(mech: str, responses: list[bytes], user: str | None) -> None:
    assert sasl_user(mech, responses) == user


@pytest.mark.parametrize(
    ("raw", "name"),
    [
        (b"INBOX", "INBOX"),
        (b"Posta inviata", "Posta inviata"),
        (b"&AMk-l&AOk-ments", "Éléments"),
        (b"Tom &- Jerry", "Tom & Jerry"),
        (b"&ZeVnLIqe-", "日本語"),
        ("Café".encode(), "Café"),
    ],
)
def test_decode_mailbox_name(raw: bytes, name: str) -> None:
    assert decode_mailbox_name(raw) == name


# -- integration: state observed through the relay ------------------------------------------


def test_pipelined_selects_attribute_responses_in_order() -> None:
    s = SessionState()
    feed(s, b"a1 LOGIN alice secret\r\n", b"a1 OK done\r\n")
    s.on_command(parse_command(b"a2 SELECT INBOX\r\n"))
    s.on_command(parse_command(b"a3 SELECT Archive\r\n"))
    for r in (b"* 3 EXISTS\r\n", b"* OK [UIDVALIDITY 1001] ok\r\n", b"a2 OK done\r\n"):
        s.on_response(r)
    assert s.selected is not None
    assert (s.selected.name, s.selected.exists, s.selected.uidvalidity) == ("INBOX", 3, 1001)
    for r in (b"* 5 EXISTS\r\n", b"* OK [UIDVALIDITY 2002] ok\r\n", b"a3 OK done\r\n"):
        s.on_response(r)
    assert s.selected is not None
    assert (s.selected.name, s.selected.exists, s.selected.uidvalidity) == ("Archive", 5, 2002)


def test_bad_select_clears_selection() -> None:
    s = SessionState()
    feed(s, b"a1 LOGIN alice secret\r\n", b"a1 OK done\r\n")
    feed(s, b"a2 SELECT INBOX\r\n", b"a2 OK done\r\n")
    feed(s, b"a3 SELECT INBOX junk\r\n", b"a3 BAD unexpected argument\r\n")
    assert s.selected is None
    assert s.phase is Phase.AUTHENTICATED


def test_reserved_tag_reuse_desynchronizes() -> None:
    s = SessionState()
    s.on_untracked("x")  # x NOOP outstanding
    s.on_unparsed("x", "SELECT")  # first line of x SELECT {7}
    assert s.desynchronized


def test_reserved_command_filled_in_when_complete() -> None:
    s = SessionState()
    feed(s, b"a1 LOGIN alice secret\r\n", b"a1 OK done\r\n")
    s.on_unparsed("a2", "SELECT")
    s.on_command(parse_command(b"a2 SELECT {7}\r\nArchive\r\n"))
    s.on_response(b"a2 OK done\r\n")
    assert not s.desynchronized
    assert s.selected is not None and s.selected.name == "Archive"


@pytest.fixture
def ca() -> trustme.CA:
    return trustme.CA()


@pytest.fixture
async def fake() -> AsyncIterator[FakeImapServer]:
    server = FakeImapServer()
    for i in range(3):
        server.mailboxes["INBOX"].add(make_message(f"m{i}", "text"))
    await server.start()
    yield server
    await server.stop()


@pytest.fixture
async def proxy(fake: FakeImapServer, ca: trustme.CA, tmp_path: Path) -> AsyncIterator[ProxyServer]:
    cert, key = write_cert(ca, tmp_path)
    server = await start_proxy(make_config(fake.port), ServerTLS(cert, key))
    yield server
    await server.close()


async def connect(proxy: ProxyServer, ca: trustme.CA) -> tuple[ImapClient, Connection]:
    client = await ImapClient.connect(
        proxy.port, ssl_context=client_context(ca), server_hostname="localhost"
    )
    (conn,) = proxy.connections
    return client, conn


async def test_relay_tracks_session(proxy: ProxyServer, ca: trustme.CA) -> None:
    c, conn = await connect(proxy, ca)
    await c.send(b"a1 AUTHENTICATE PLAIN\r\n")
    await c.read_response()
    await c.send(b64(b"\x00alice@example.com\x00secret") + b"\r\n")
    await c.until_tagged("a1")
    assert conn.state.user == "alice@example.com"
    await c.command("a2", "SELECT INBOX")
    sel = conn.state.selected
    assert sel is not None
    assert (sel.name, sel.uidvalidity, sel.exists) == ("INBOX", 1001, 3)
    await c.command_with_literal("a3", b"APPEND INBOX", make_message("new", "x"))
    assert sel.exists == 4
    await c.command("a4", "STORE 1 +FLAGS (\\Deleted)")
    await c.command("a5", "EXPUNGE")
    assert sel.exists == 3
    await c.command("a6", "EXAMINE Archive")
    assert conn.state.selected is not None and conn.state.selected.name == "Archive"
    assert conn.state.selected.read_only
    await c.command("a7", "LOGOUT")
    assert conn.state.phase is Phase.LOGOUT
    await c.close()


async def test_idle_done_is_not_parsed_as_command(proxy: ProxyServer, ca: trustme.CA) -> None:
    c, conn = await connect(proxy, ca)
    await c.command("a1", "LOGIN alice@example.com secret")
    await c.command("a2", "SELECT INBOX")
    await c.send(b"a3 IDLE\r\n")
    assert (await c.read_response()).startswith(b"+")
    await c.send(b"DONE\r\n")
    assert (await c.until_tagged("a3"))[-1].startswith(b"a3 OK")
    assert conn.state.selected is not None
    await c.close()


async def test_framing_survives_rejected_literal(
    fake: FakeImapServer, proxy: ProxyServer, ca: trustme.CA
) -> None:
    fake.max_append = 10
    c, conn = await connect(proxy, ca)
    await c.command("a1", "LOGIN alice@example.com secret")
    resp = await c.command_with_literal("a2", b"APPEND INBOX", b"x" * 1000)
    assert resp[-1].startswith(b"a2 NO [TOOBIG]")
    # Commands after the refused literal are still recognized: the proxy answers COMPRESS
    # itself and tracks SELECT.
    assert (await c.command("a3", "COMPRESS DEFLATE"))[-1].startswith(b"a3 NO")
    await c.command("a4", "SELECT INBOX")
    assert conn.state.selected is not None and conn.state.selected.name == "INBOX"
    assert b"COMPRESS DEFLATE\r\n" not in fake.commands()
    await c.close()


async def test_pipelined_tag_reuse_through_proxy(proxy: ProxyServer, ca: trustme.CA) -> None:
    c, conn = await connect(proxy, ca)
    await c.send(b"x NOOP\r\nx LOGIN alice@example.com secret\r\n")
    await c.until_tagged("x")
    await c.until_tagged("x")
    assert conn.state.desynchronized
    assert conn.state.user is None
    await c.close()


def test_unparsed_select_clears_known_mailbox() -> None:
    s = SessionState()
    feed(s, b"a1 LOGIN alice secret\r\n", b"a1 OK done\r\n")
    feed(s, b"a2 SELECT INBOX\r\n", b"* 3 EXISTS\r\n", b"a2 OK [READ-WRITE] done\r\n")
    assert s.selected is not None
    s.on_unparsed("a3", "SELECT")
    s.on_response(b"* 7 EXISTS\r\n")
    assert s.selected is not None and s.selected.exists == 3  # not the new mailbox's count
    s.on_response(b"a3 OK [READ-WRITE] done\r\n")
    assert s.selected is None
    assert s.phase is Phase.SELECTED


def test_unparsed_login_leaves_user_unknown() -> None:
    s = SessionState()
    s.on_unparsed("a1", "LOGIN")
    s.on_response(b"a1 OK done\r\n")
    assert s.authenticated
    assert s.user is None


async def test_oversized_select_is_not_ignored(
    fake: FakeImapServer, proxy: ProxyServer, ca: trustme.CA
) -> None:
    huge = "x" * 70_000  # too large for the proxy to capture and parse
    fake.mailboxes[huge] = Mailbox(uidvalidity=7)
    c, conn = await connect(proxy, ca)
    await c.command("a1", "LOGIN alice@example.com secret")
    await c.command("a2", "SELECT INBOX")
    assert conn.state.selected is not None
    resp = await c.command_with_literal("a3", b"SELECT", huge.encode())
    assert resp[-1].startswith(b"a3 OK")
    # Dovecot switched mailboxes; the proxy must not keep reporting INBOX.
    assert conn.state.selected is None
    await c.close()


async def test_disconnect_clears_state(proxy: ProxyServer, ca: trustme.CA) -> None:
    c, conn = await connect(proxy, ca)
    await c.command("a1", "LOGIN alice@example.com secret")
    await c.command("a2", "SELECT INBOX")
    await c.close()
    for _ in range(100):
        if conn.state.phase is Phase.LOGOUT:
            break
        await asyncio.sleep(0.01)
    assert conn.state.phase is Phase.LOGOUT
    assert conn.state.selected is None


async def test_idle_before_continuation_keeps_starttls_guard(
    fake: FakeImapServer, ca: trustme.CA, tmp_path: Path
) -> None:
    cert, key = write_cert(ca, tmp_path)
    config = with_tls(make_config(fake.port), cert, key, starttls=True)
    proxy = await start_proxy(config, ServerTLS(cert, key))
    try:
        c = await ImapClient.connect(proxy.port)
        # IDLE is not accepted yet when LOGIN arrives, so LOGIN is still a command.
        await c.send(b"a IDLE\r\nb LOGIN alice@example.com secret\r\n")
        resp = await c.until_tagged("b")
        assert resp[-1].startswith(b"b NO [PRIVACYREQUIRED]")
        assert not any(cmd.startswith(b"LOGIN") for cmd in fake.commands())
        await c.close()
    finally:
        await proxy.close()


async def test_done_ends_idle_continuation(proxy: ProxyServer, ca: trustme.CA) -> None:
    c, conn = await connect(proxy, ca)
    await c.command("a1", "LOGIN alice@example.com secret")
    await c.command("a2", "SELECT INBOX")
    await c.send(b"a3 IDLE\r\n")
    assert (await c.read_response()).startswith(b"+")
    await c.send(b"DONE\r\na4 SELECT Archive\r\n")
    await c.until_tagged("a3")
    assert (await c.until_tagged("a4"))[-1].startswith(b"a4 OK")
    assert conn.state.selected is not None and conn.state.selected.name == "Archive"
    await c.close()


async def test_slow_captured_literal_counts_as_activity(
    fake: FakeImapServer, ca: trustme.CA, tmp_path: Path
) -> None:
    cert, key = write_cert(ca, tmp_path)
    proxy = await start_proxy(make_config(fake.port, idle_timeout_s=1.0), ServerTLS(cert, key))
    try:
        c, _ = await connect(proxy, ca)
        await c.send(b"a1 LOGIN alice@example.com {6}\r\n")
        assert (await c.read_response()).startswith(b"+")
        for byte in b"secret":  # 1.8 s in all, longer than the idle timeout
            await c.send(bytes([byte]))
            await asyncio.sleep(0.3)
        await c.send(b"\r\n")
        assert (await c.until_tagged("a1"))[-1].startswith(b"a1 OK")
        await c.close()
    finally:
        await proxy.close()
