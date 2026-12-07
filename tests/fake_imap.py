"""A small, scriptable IMAP4rev1 server that stands in for Dovecot in tests.

It implements just enough of RFC 3501 to drive realistic client sessions through the proxy:
LOGIN, AUTHENTICATE PLAIN (with and without SASL-IR), CAPABILITY, LIST, SELECT/EXAMINE,
FETCH/UID FETCH (with literal bodies), SEARCH/UID SEARCH (ALL, TEXT/BODY/SUBJECT substring,
UID sets, CHARSET), STORE, EXPUNGE, APPEND (synchronizing and LITERAL+ literals), IDLE, NOOP,
CLOSE, UNSELECT and LOGOUT. Every complete command it receives is recorded in ``received``.
"""

from __future__ import annotations

import asyncio
import base64
import re
import ssl
from dataclasses import dataclass, field

CAPABILITIES = "IMAP4rev1 LITERAL+ SASL-IR AUTH=PLAIN IDLE UIDPLUS UNSELECT"
_LITERAL_RE = re.compile(rb"\{(\d+)(\+?)\}\r\n\Z")


@dataclass
class Message:
    uid: int
    body: bytes
    flags: set[str] = field(default_factory=set)

    @property
    def subject(self) -> bytes:
        m = re.search(rb"^Subject: (.*)$", self.body, re.M | re.I)
        return m.group(1).strip() if m else b""


@dataclass
class Mailbox:
    uidvalidity: int
    messages: list[Message] = field(default_factory=list)
    uidnext: int = 1

    def add(self, body: bytes, flags: set[str] | None = None) -> Message:
        msg = Message(self.uidnext, body, flags or set())
        self.uidnext += 1
        self.messages.append(msg)
        return msg


def make_message(subject: str, text: str, sender: str = "alice@example.com") -> bytes:
    return (
        f"From: {sender}\r\nTo: bob@example.com\r\nSubject: {subject}\r\n"
        f"Message-ID: <{abs(hash((subject, text)))}@example.com>\r\n\r\n{text}\r\n"
    ).encode()


def tokenize(data: bytes) -> list[bytes | list]:
    """Tokenize a command's arguments into atoms/strings and nested lists."""
    out: list = []
    stack = [out]
    i = 0
    while i < len(data):
        c = data[i : i + 1]
        if c in (b" ", b"\r", b"\n"):
            i += 1
        elif c == b"(":
            new: list = []
            stack[-1].append(new)
            stack.append(new)
            i += 1
        elif c == b")":
            stack.pop()
            i += 1
        elif c == b'"':
            j = i + 1
            buf = bytearray()
            while data[j : j + 1] != b'"':
                if data[j : j + 1] == b"\\":
                    j += 1
                buf += data[j : j + 1]
                j += 1
            stack[-1].append(bytes(buf))
            i = j + 1
        elif c == b"{":
            m = re.match(rb"\{(\d+)\+?\}\r\n", data[i:])
            assert m, data[i:]
            n = int(m.group(1))
            start = i + m.end()
            stack[-1].append(data[start : start + n])
            i = start + n
        else:
            m = re.match(rb"[^ ()\r\n]+(\[[^\]]*\])?[^ ()\r\n]*", data[i:])
            assert m
            stack[-1].append(m.group(0))
            i += m.end()
    return out


def parse_set(spec: bytes, maximum: int) -> set[int]:
    result: set[int] = set()
    for part in spec.split(b","):
        lo, _, hi = part.partition(b":")
        a = maximum if lo == b"*" else int(lo)
        b = a if not hi else maximum if hi == b"*" else int(hi)
        result.update(range(min(a, b), max(a, b) + 1))
    return result


class FakeImapServer:
    """In-process fake Dovecot.

    Attributes:
        users: Valid ``user -> password`` pairs.
        mailboxes: Mailboxes shared by all sessions, by name.
        received: Every complete command received, in order, across sessions.
        max_append: APPEND literals larger than this are refused with ``NO [TOOBIG]``.
    """

    def __init__(
        self,
        *,
        users: dict[str, str] | None = None,
        capabilities: str = CAPABILITIES,
        ssl_context: ssl.SSLContext | None = None,
        max_append: int = 50 * 1024 * 1024,
    ) -> None:
        self.users = users if users is not None else {"alice@example.com": "secret"}
        self.capabilities = capabilities
        self.ssl_context = ssl_context
        self.max_append = max_append
        self.mailboxes: dict[str, Mailbox] = {"INBOX": Mailbox(1001), "Archive": Mailbox(2002)}
        self.received: list[bytes] = []
        self.sessions = 0
        self._server: asyncio.Server | None = None

    @property
    def port(self) -> int:
        assert self._server is not None
        return self._server.sockets[0].getsockname()[1]

    def commands(self) -> list[bytes]:
        """Received commands without their tags."""
        return [c.split(b" ", 1)[1] for c in self.received]

    async def start(self) -> FakeImapServer:
        self._server = await asyncio.start_server(
            self._session, "127.0.0.1", 0, ssl=self.ssl_context
        )
        return self

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()

    async def __aenter__(self) -> FakeImapServer:
        return await self.start()

    async def __aexit__(self, *exc: object) -> None:
        await self.stop()

    # -- session --------------------------------------------------------------------------

    async def _session(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        self.sessions += 1
        session = _Session(self, r, w)
        try:
            await session.run()
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            w.close()


class _Session:
    def __init__(self, server: FakeImapServer, r: asyncio.StreamReader, w: asyncio.StreamWriter):
        self.server = server
        self.r = r
        self.w = w
        self.user: str | None = None
        self.selected: Mailbox | None = None
        self.read_only = False

    def send(self, data: bytes | str) -> None:
        self.w.write(data.encode() if isinstance(data, str) else data)

    async def read_command(self) -> bytes | None:
        line = await self.r.readline()
        if not line:
            return None
        buf = bytearray(line)
        too_big = False
        while m := _LITERAL_RE.search(line):
            n = int(m.group(1))
            if n > self.server.max_append and bytes(buf).split(b" ", 2)[1].upper() == b"APPEND":
                if not m.group(2):
                    # Refuse before the client sends the synchronizing literal.
                    return bytes(buf) + b"\x00TOOBIG"
                # A non-synchronizing literal is already on its way: consume the whole
                # command, then refuse it.
                too_big = True
            elif not m.group(2):
                self.send(b"+ Ready for literal data\r\n")
                await self.w.drain()
            buf += await self.r.readexactly(n)
            line = await self.r.readline()
            buf += line
        return bytes(buf) + b"\x00TOOBIG" if too_big else bytes(buf)

    async def run(self) -> None:
        self.send(f"* OK [CAPABILITY {self.server.capabilities}] Fake Dovecot ready.\r\n")
        await self.w.drain()
        while (data := await self.read_command()) is not None:
            if data.endswith(b"\x00TOOBIG"):
                tag = data.split(b" ", 1)[0].decode()
                self.server.received.append(data[:-7])
                self.send(f"{tag} NO [TOOBIG] Message too large\r\n")
                await self.w.drain()
                continue
            self.server.received.append(data)
            tag_b, _, rest = data.partition(b" ")
            tag = tag_b.decode()
            toks = tokenize(rest)
            if not toks:
                self.send(f"{tag} BAD Empty command\r\n")
                continue
            cmd = toks[0].upper()
            args = toks[1:]
            uid = False
            if cmd == b"UID" and args:
                uid = True
                cmd = args[0].upper()
                args = args[1:]
            handler = getattr(self, f"cmd_{cmd.decode().lower()}", None)
            if handler is None:
                self.send(f"{tag} BAD Unknown command\r\n")
            else:
                keep_going = await handler(tag, args, uid)
                if keep_going is False:
                    await self.w.drain()
                    return
            await self.w.drain()

    def _need_selected(self, tag: str) -> bool:
        if self.selected is None:
            self.send(f"{tag} BAD No mailbox selected\r\n")
            return False
        return True

    # -- commands -------------------------------------------------------------------------

    async def cmd_capability(self, tag: str, args: list, uid: bool) -> None:
        self.send(f"* CAPABILITY {self.server.capabilities}\r\n{tag} OK Capability completed.\r\n")

    async def cmd_noop(self, tag: str, args: list, uid: bool) -> None:
        self.send(f"{tag} OK NOOP completed.\r\n")

    async def cmd_login(self, tag: str, args: list, uid: bool) -> None:
        user, password = args[0].decode(), args[1].decode()
        if self.server.users.get(user) == password:
            self.user = user
            self.send(f"{tag} OK [CAPABILITY {self.server.capabilities}] Logged in\r\n")
        else:
            self.send(f"{tag} NO [AUTHENTICATIONFAILED] Authentication failed.\r\n")

    async def cmd_authenticate(self, tag: str, args: list, uid: bool) -> None:
        if args[0].upper() != b"PLAIN":
            self.send(f"{tag} NO Unsupported mechanism\r\n")
            return
        if len(args) > 1:
            response = args[1]
        else:
            self.send(b"+ \r\n")
            await self.w.drain()
            response = (await self.r.readline()).strip()
        if response == b"*":
            self.send(f"{tag} BAD Authentication aborted\r\n")
            return
        _authz, user, password = base64.b64decode(response).split(b"\x00")
        if self.server.users.get(user.decode()) == password.decode():
            self.user = user.decode()
            self.send(f"{tag} OK Logged in\r\n")
        else:
            self.send(f"{tag} NO [AUTHENTICATIONFAILED] Authentication failed.\r\n")

    async def cmd_list(self, tag: str, args: list, uid: bool) -> None:
        for name in self.server.mailboxes:
            self.send(f'* LIST (\\HasNoChildren) "/" {name}\r\n')
        self.send(f"{tag} OK List completed.\r\n")

    async def _select(self, tag: str, args: list, read_only: bool) -> None:
        name = args[0].decode()
        key = "INBOX" if name.upper() == "INBOX" else name
        self.selected = None
        box = self.server.mailboxes.get(key)
        if box is None:
            self.send(f"{tag} NO [NONEXISTENT] Mailbox doesn't exist: {name}\r\n")
            return
        self.selected = box
        self.read_only = read_only
        self.send(
            "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n"
            f"* {len(box.messages)} EXISTS\r\n* 0 RECENT\r\n"
            f"* OK [UIDVALIDITY {box.uidvalidity}] UIDs valid\r\n"
            f"* OK [UIDNEXT {box.uidnext}] Predicted next UID\r\n"
            f"{tag} OK [{'READ-ONLY' if read_only else 'READ-WRITE'}] Select completed.\r\n"
        )

    async def cmd_select(self, tag: str, args: list, uid: bool) -> None:
        await self._select(tag, args, False)

    async def cmd_examine(self, tag: str, args: list, uid: bool) -> None:
        await self._select(tag, args, True)

    async def cmd_close(self, tag: str, args: list, uid: bool) -> None:
        if self._need_selected(tag):
            assert self.selected is not None
            if not self.read_only:
                # CLOSE expunges silently: no untagged EXPUNGE responses (RFC 3501 6.4.2).
                self.selected.messages = [
                    m for m in self.selected.messages if "\\Deleted" not in m.flags
                ]
            self.selected = None
            self.send(f"{tag} OK Close completed.\r\n")

    async def cmd_unselect(self, tag: str, args: list, uid: bool) -> None:
        if self._need_selected(tag):
            self.selected = None
            self.send(f"{tag} OK Unselect completed.\r\n")

    def _need_writable(self, tag: str) -> bool:
        if self.read_only:
            self.send(f"{tag} NO [READ-ONLY] Mailbox is read-only.\r\n")
            return False
        return True

    def _resolve(self, spec: bytes, uid: bool) -> list[tuple[int, Message]]:
        assert self.selected is not None
        msgs = self.selected.messages
        if uid:
            top = msgs[-1].uid if msgs else 0
            wanted = parse_set(spec, top)
            return [(i + 1, m) for i, m in enumerate(msgs) if m.uid in wanted]
        wanted = parse_set(spec, len(msgs))
        return [(i + 1, m) for i, m in enumerate(msgs) if i + 1 in wanted]

    async def cmd_fetch(self, tag: str, args: list, uid: bool) -> None:
        if not self._need_selected(tag):
            return
        items = args[1] if isinstance(args[1], list) else [args[1]]
        names = [i.upper() if isinstance(i, bytes) else b"" for i in items]
        for seq, msg in self._resolve(args[0], uid):
            parts = []
            if uid or b"UID" in names:
                parts.append(f"UID {msg.uid}".encode())
            if b"FLAGS" in names:
                parts.append(f"FLAGS ({' '.join(sorted(msg.flags))})".encode())
            if b"RFC822.SIZE" in names:
                parts.append(f"RFC822.SIZE {len(msg.body)}".encode())
            if any(
                n.startswith((b"BODY[]", b"BODY.PEEK[]", b"RFC822"))
                for n in names
                if n != b"RFC822.SIZE"
            ):
                parts.append(b"BODY[] {%d}\r\n" % len(msg.body) + msg.body)
                if b"BODY[]" in names:
                    msg.flags.add("\\Seen")
            self.send(b"* %d FETCH (" % seq + b" ".join(parts) + b")\r\n")
        self.send(f"{tag} OK Fetch completed.\r\n")

    async def cmd_search(self, tag: str, args: list, uid: bool) -> None:
        if not self._need_selected(tag):
            return
        assert self.selected is not None
        msgs = list(enumerate(self.selected.messages, start=1))
        i = 0
        while i < len(args):
            key = args[i].upper() if isinstance(args[i], bytes) else b""
            if key == b"CHARSET":
                i += 2
                continue
            if key in (b"ALL", b"UNDELETED"):
                if key == b"UNDELETED":
                    msgs = [(s, m) for s, m in msgs if "\\Deleted" not in m.flags]
                i += 1
            elif key in (b"TEXT", b"BODY"):
                needle = args[i + 1].lower()
                msgs = [(s, m) for s, m in msgs if needle in m.body.lower()]
                i += 2
            elif key == b"SUBJECT":
                needle = args[i + 1].lower()
                msgs = [(s, m) for s, m in msgs if needle in m.subject.lower()]
                i += 2
            elif key == b"UID":
                top = self.selected.messages[-1].uid if self.selected.messages else 0
                wanted = parse_set(args[i + 1], top)
                msgs = [(s, m) for s, m in msgs if m.uid in wanted]
                i += 2
            else:
                self.send(f"{tag} BAD Unsupported search key\r\n")
                return
        hits = [m.uid if uid else s for s, m in msgs]
        self.send(
            "* SEARCH" + "".join(f" {h}" for h in hits) + f"\r\n{tag} OK Search completed.\r\n"
        )

    async def cmd_store(self, tag: str, args: list, uid: bool) -> None:
        if not self._need_selected(tag) or not self._need_writable(tag):
            return
        action = args[1].upper()
        flags = {f.decode() for f in (args[2] if isinstance(args[2], list) else [args[2]])}
        for seq, msg in self._resolve(args[0], uid):
            if action.startswith(b"+"):
                msg.flags |= flags
            elif action.startswith(b"-"):
                msg.flags -= flags
            else:
                msg.flags = set(flags)
            if not action.endswith(b".SILENT"):
                flag_list = " ".join(sorted(msg.flags))
                extra = f"UID {msg.uid} " if uid else ""
                self.send(f"* {seq} FETCH ({extra}FLAGS ({flag_list}))\r\n")
        self.send(f"{tag} OK Store completed.\r\n")

    async def cmd_expunge(self, tag: str, args: list, uid: bool) -> None:
        if not self._need_selected(tag) or not self._need_writable(tag):
            return
        assert self.selected is not None
        seq = 1
        for msg in list(self.selected.messages):
            if "\\Deleted" in msg.flags:
                self.selected.messages.remove(msg)
                self.send(f"* {seq} EXPUNGE\r\n")
            else:
                seq += 1
        self.send(f"{tag} OK Expunge completed.\r\n")

    async def cmd_append(self, tag: str, args: list, uid: bool) -> None:
        box = self.server.mailboxes.get(args[0].decode())
        if box is None:
            self.send(f"{tag} NO [TRYCREATE] Mailbox doesn't exist\r\n")
            return
        flags = {f.decode() for f in args[1]} if isinstance(args[1], list) else set()
        msg = box.add(args[-1], flags)
        if box is self.selected:
            self.send(f"* {len(box.messages)} EXISTS\r\n")
        self.send(f"{tag} OK [APPENDUID {box.uidvalidity} {msg.uid}] Append completed.\r\n")

    async def cmd_idle(self, tag: str, args: list, uid: bool) -> None:
        self.send(b"+ idling\r\n")
        await self.w.drain()
        line = await self.r.readline()
        if line.strip().upper() == b"DONE":
            self.send(f"{tag} OK Idle completed.\r\n")
        else:
            self.send(f"{tag} BAD Expected DONE\r\n")

    async def cmd_id(self, tag: str, args: list, uid: bool) -> None:
        self.send(f'* ID ("name" "Fake Dovecot")\r\n{tag} OK ID completed.\r\n')

    async def cmd_logout(self, tag: str, args: list, uid: bool) -> bool:
        self.send(f"* BYE Logging out\r\n{tag} OK Logout completed.\r\n")
        return False
