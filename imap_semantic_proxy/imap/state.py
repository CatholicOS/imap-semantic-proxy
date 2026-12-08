"""Per-connection IMAP session state, tracked by observing the relayed traffic.

The proxy never originates these state changes. It watches commands going to Dovecot and the
responses coming back, and keeps just enough state to scope semantic searches: who is logged
in, which mailbox is selected, its UIDVALIDITY, and its message count.

Only ``LOGIN``, ``AUTHENTICATE``, ``SELECT``, ``EXAMINE``, ``CLOSE``, ``UNSELECT`` and
``LOGOUT`` are interpreted. A state change takes effect when Dovecot's tagged ``OK`` arrives,
not when the command is sent, so a failed command leaves the state as Dovecot sees it.

The tag is what ties a response to its command, so the tags of *all* outstanding commands are
tracked. If a client reuses a tag that is still outstanding, the proxy can no longer tell which
command a completion belongs to. The session is then marked desynchronized and stops reporting a
user or a selected mailbox. Otherwise a client could, for example, pipeline
``x LOGIN self pw`` and ``x LOGIN victim wrong`` and get its own successful login credited to
the victim.
"""

from __future__ import annotations

import base64
import binascii
import enum
import logging
import re
from dataclasses import dataclass, field

from imap_semantic_proxy.imap.parser import Atom, Command, String

__all__ = [
    "TRACKED_COMMANDS",
    "Phase",
    "SelectedMailbox",
    "SessionState",
    "decode_mailbox_name",
    "sasl_user",
]

logger = logging.getLogger(__name__)

#: Commands whose full text the relay should pass to :meth:`SessionState.on_command`.
TRACKED_COMMANDS = frozenset(
    {"LOGIN", "AUTHENTICATE", "SELECT", "EXAMINE", "CLOSE", "UNSELECT", "LOGOUT"}
)

_TAGGED_RE = re.compile(rb"^([^\s*+]\S*) (OK|NO|BAD)\b", re.I)
_EXISTS_RE = re.compile(rb"^\* (\d+) EXISTS\b", re.I)
_EXPUNGE_RE = re.compile(rb"^\* (\d+) EXPUNGE\b", re.I)
_UIDVALIDITY_RE = re.compile(rb"^\* OK \[UIDVALIDITY (\d+)\]", re.I)
_READ_ONLY_RE = re.compile(rb"^\S+ OK \[READ-ONLY\]", re.I)


class Phase(enum.Enum):
    """RFC 3501 connection states."""

    NOT_AUTHENTICATED = "not-authenticated"
    AUTHENTICATED = "authenticated"
    SELECTED = "selected"
    LOGOUT = "logout"


@dataclass
class SelectedMailbox:
    """The currently selected mailbox.

    Attributes:
        name: The mailbox name as sent on the wire (modified UTF-7), with ``INBOX`` normalized
            to upper case.
        display_name: The name decoded to Unicode.
        read_only: ``True`` if opened with ``EXAMINE`` or reported ``[READ-ONLY]``.
        uidvalidity: The mailbox's UIDVALIDITY, if Dovecot reported it.
        exists: The current number of messages.
    """

    name: str
    display_name: str
    read_only: bool = False
    uidvalidity: int | None = None
    exists: int = 0


@dataclass
class _Pending:
    kind: str
    user: str | None = None
    mechanism: str | None = None
    mailbox: SelectedMailbox | None = None
    sasl_responses: list[bytes] = field(default_factory=list)
    # Reserved by on_unparsed when the first line was sent; on_command may fill in details.
    reserved: bool = False


@dataclass
class SessionState:
    """Mutable session state for one proxied connection.

    Attributes:
        phase: The current RFC 3501 state.
        user: The authenticated user, once known. Always ``None`` once desynchronized.
        selected: The selected mailbox, or ``None``. Always ``None`` once desynchronized.
        desynchronized: Set permanently when a client reuses an outstanding tag, so responses
            can no longer be attributed to commands.
    """

    phase: Phase = Phase.NOT_AUTHENTICATED
    user: str | None = None
    selected: SelectedMailbox | None = None
    desynchronized: bool = False
    _pending: dict[str, _Pending] = field(default_factory=dict, repr=False)
    # Outstanding SELECT/EXAMINE commands in the order sent. Dovecot answers them in order,
    # so untagged responses describe the first one.
    _selecting: list[_Pending] = field(default_factory=list, repr=False)
    _authenticating: _Pending | None = field(default=None, repr=False)

    @property
    def authenticated(self) -> bool:
        """Whether a user is logged in (authenticated or selected state)."""
        return self.phase in (Phase.AUTHENTICATED, Phase.SELECTED)

    # -- client side ------------------------------------------------------------------------

    def on_command(self, command: Command) -> None:
        """Record a tracked command that is being forwarded upstream.

        Args:
            command: The parsed command. Commands not in :data:`TRACKED_COMMANDS` only have
                their tag recorded.
        """
        name = command.name
        if name not in TRACKED_COMMANDS:
            self.on_untracked(command.tag)
            return
        reserved = self._pending.get(command.tag)
        if reserved is not None and reserved.reserved and reserved.kind == name:
            # The tag was claimed when the command's first line was sent.
            pending = reserved
            pending.reserved = False
        elif not self._claim_tag(command.tag):
            return
        else:
            pending = _Pending(kind=name)
        args = command.args
        if name == "LOGIN" and args:
            pending.user = _text(args[0])
        elif name == "AUTHENTICATE" and args:
            pending.mechanism = (_text(args[0]) or "").upper()
            if len(args) > 1 and isinstance(args[1], Atom | String):
                pending.sasl_responses.append(args[1].value)  # SASL-IR
            self._authenticating = pending
        elif name in ("SELECT", "EXAMINE") and args:
            raw = args[0].value if isinstance(args[0], Atom | String) else b""
            wire = raw.decode("utf-8", "replace")
            if wire.upper() == "INBOX":
                wire = "INBOX"
            pending.mailbox = SelectedMailbox(
                name=wire, display_name=decode_mailbox_name(raw), read_only=name == "EXAMINE"
            )
            if not any(p is pending for p in self._selecting):
                self._selecting.append(pending)
        self._pending[command.tag] = pending

    def on_unparsed(self, tag: str, name: str) -> None:
        """Record a tracked command whose arguments are not (yet) known.

        The relay calls this when it sends a tracked command's first line, so the tag is
        claimed before Dovecot can answer. :meth:`on_command` later fills in the details. If it
        never does, because the command is malformed or too large to capture, the effect is
        applied with the details unknown: a successful ``SELECT`` / ``EXAMINE`` leaves no
        known mailbox selected, and a successful ``LOGIN`` / ``AUTHENTICATE`` leaves no known
        user. Semantic searches then fall back.

        Args:
            tag: The command's tag.
            name: The upper-cased command name, one of :data:`TRACKED_COMMANDS`.
        """
        if not self._claim_tag(tag):
            return
        pending = _Pending(kind=name, reserved=True)
        if name == "AUTHENTICATE":
            self._authenticating = pending
        elif name in ("SELECT", "EXAMINE"):
            self._selecting.append(pending)
        self._pending[tag] = pending

    def on_untracked(self, tag: str) -> None:
        """Record the tag of a forwarded command that does not affect session state.

        Args:
            tag: The command's tag.
        """
        if self._claim_tag(tag):
            self._pending[tag] = _Pending(kind="OTHER")

    def on_local(self, tag: str) -> None:
        """Check the tag of a command the proxy answers itself, without forwarding it.

        A tag reused while still outstanding desynchronizes the session, as for forwarded
        commands. Nothing is recorded otherwise, since Dovecot will not complete the tag.

        Args:
            tag: The command's tag.
        """
        self._claim_tag(tag)

    def _claim_tag(self, tag: str) -> bool:
        if tag in self._pending:
            self._desynchronize(f"tag {tag!r} reused while still outstanding")
            return False
        return not self.desynchronized

    def _desynchronize(self, reason: str) -> None:
        if not self.desynchronized:
            logger.warning("session state desynchronized (%s); semantic search disabled", reason)
        self.desynchronized = True
        self.user = None
        self.selected = None
        self._selecting = []
        self._authenticating = None

    def on_auth_continuation(self, line: bytes) -> None:
        """Record a SASL client response sent during ``AUTHENTICATE``.

        Args:
            line: The client's continuation line (base64 plus CRLF).
        """
        if self._authenticating is not None:
            self._authenticating.sasl_responses.append(line.strip())

    # -- server side ------------------------------------------------------------------------

    def on_response(self, line: bytes) -> str | None:
        """Update state from one upstream response line.

        Args:
            line: The first line of an upstream response.

        Returns:
            The tag if this was a tagged completion, else ``None``.
        """
        if line.startswith(b"* "):
            self._on_untagged(line)
            return None
        m = _TAGGED_RE.match(line)
        if m is None:
            return None
        tag = m.group(1).decode("ascii", "replace")
        self._on_tagged(tag, m.group(2).upper().decode(), line)
        return tag

    def on_disconnect(self) -> None:
        """Mark the session as ended."""
        self.phase = Phase.LOGOUT
        self.selected = None
        self._pending.clear()
        self._selecting = []
        self._authenticating = None

    def _on_untagged(self, line: bytes) -> None:
        if self.desynchronized:
            if line[2:6].upper() == b"BYE ":
                self.phase = Phase.LOGOUT
            return
        # While a SELECT is pending, its responses describe the new mailbox, which is
        # unknown (None) if the command could not be parsed.
        target = self._selecting[0].mailbox if self._selecting else self.selected
        if m := _EXISTS_RE.match(line):
            if target is not None:
                target.exists = int(m.group(1))
        elif _EXPUNGE_RE.match(line):
            if target is not None and target.exists > 0:
                target.exists -= 1
        elif m := _UIDVALIDITY_RE.match(line):
            if target is not None:
                target.uidvalidity = int(m.group(1))
        elif line[2:10].upper() == b"PREAUTH ":
            self.phase = Phase.AUTHENTICATED
        elif line[2:6].upper() == b"BYE ":
            self.phase = Phase.LOGOUT

    def _on_tagged(self, tag: str, status: str, line: bytes) -> None:
        pending = self._pending.pop(tag, None)
        if pending is None or self.desynchronized:
            return
        self._selecting = [p for p in self._selecting if p is not pending]
        if pending is self._authenticating:
            self._authenticating = None
        ok = status == "OK"
        kind = pending.kind
        if kind in ("LOGIN", "AUTHENTICATE") and ok:
            self.phase = Phase.AUTHENTICATED
            if kind == "LOGIN":
                self.user = pending.user
            else:
                self.user = sasl_user(pending.mechanism or "", pending.sasl_responses)
            logger.debug("authenticated as %s", self.user)
        elif kind in ("SELECT", "EXAMINE"):
            if ok:
                if pending.mailbox is not None and _READ_ONLY_RE.match(line):
                    pending.mailbox.read_only = True
                self.selected = pending.mailbox  # None if the name could not be read
                self.phase = Phase.SELECTED
                logger.debug("selected %s", self.selected)
            else:
                # RFC 3501 6.3.1: a failed SELECT leaves no mailbox selected. A BAD may mean
                # Dovecot never processed the command and kept the old mailbox, but either
                # way the selection is no longer known for certain, so treat it as cleared.
                self.selected = None
                if self.authenticated:
                    self.phase = Phase.AUTHENTICATED
        elif kind in ("CLOSE", "UNSELECT") and ok:
            self.selected = None
            self.phase = Phase.AUTHENTICATED
        elif kind == "LOGOUT" and ok:
            self.on_disconnect()


def _text(tok: object) -> str | None:
    if isinstance(tok, Atom | String):
        return tok.value.decode("utf-8", "replace")
    return None


_CRAM_DIGEST_RE = re.compile(rb"[0-9a-f]{32}")
_DIGEST_DIRECTIVE_RE = re.compile(
    rb'\s*([A-Za-z0-9-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^,"]*))\s*(?:,|$)'
)


def _digest_directives(data: bytes) -> dict[bytes, bytes]:
    """Parse a DIGEST-MD5 response into its directives (names lower-cased, values unquoted)."""
    fields: dict[bytes, bytes] = {}
    pos = 0
    while pos < len(data):
        m = _DIGEST_DIRECTIVE_RE.match(data, pos)
        if m is None or m.end() == pos:
            return {}  # malformed: trust none of it
        quoted, plain = m.group(2), m.group(3)
        value = re.sub(rb"\\(.)", rb"\1", quoted) if quoted is not None else plain.strip()
        fields.setdefault(m.group(1).lower(), value)
        pos = m.end()
    return fields


def sasl_user(mechanism: str, responses: list[bytes]) -> str | None:
    """Extract the user identity from a SASL exchange's client responses.

    Supports PLAIN, LOGIN, CRAM-MD5, DIGEST-MD5, XOAUTH2, OAUTHBEARER and SCRAM-* (``n=``).
    For PLAIN, DIGEST-MD5 and OAUTHBEARER the authorization identity wins when present,
    because that is the mailbox the session acts on.

    Args:
        mechanism: The upper-cased SASL mechanism name.
        responses: The client's base64 responses, in order (initial response first).

    Returns:
        The user name, or ``None`` if it cannot be determined.
    """
    decoded: list[bytes] = []
    for r in responses:
        if r == b"=":
            decoded.append(b"")
            continue
        try:
            decoded.append(base64.b64decode(r, validate=True))
        except (binascii.Error, ValueError):
            return None
    if not decoded:
        return None
    first = decoded[0]
    user: bytes | None = None
    if mechanism == "PLAIN":
        parts = first.split(b"\x00")
        if len(parts) == 3:
            user = parts[0] or parts[1]
    elif mechanism == "LOGIN":
        user = first
    elif mechanism == "CRAM-MD5":
        # RFC 2195: the user name, a space, and the digest as 32 lowercase hex digits.
        name, _, digest = first.rpartition(b" ")
        user = name if _CRAM_DIGEST_RE.fullmatch(digest) else None
    elif mechanism == "DIGEST-MD5":
        # RFC 2831 digest-response: comma-separated directives, values quoted or not.
        fields = _digest_directives(first)
        user = fields.get(b"authzid") or fields.get(b"username")
    elif mechanism == "XOAUTH2":
        m = re.match(rb"user=([^\x01]*)", first)
        user = m.group(1) if m else None
    elif mechanism == "OAUTHBEARER" or mechanism.startswith("SCRAM-"):
        # Both start with a GS2 header, "<cbind-flag>,[a=<authzid>],". Only that field is the
        # authorization identity; an "a=" later in the message is something else.
        parts = first.split(b",", 2)
        if len(parts) == 3:
            name: bytes | None = parts[1][2:] if parts[1].startswith(b"a=") else None
            if name is None and mechanism.startswith("SCRAM-"):
                attr = parts[2].split(b",", 1)[0]  # client-first-message-bare starts "n="
                name = attr[2:] if attr.startswith(b"n=") else None
            if name is not None:
                # SASL saslname escaping: =2C is ',' and =3D is '='.
                user = name.replace(b"=2C", b",").replace(b"=3D", b"=")
    if not user:
        return None
    return user.decode("utf-8", "replace")


def decode_mailbox_name(raw: bytes) -> str:
    """Decode an IMAP mailbox name from modified UTF-7 (RFC 3501 section 5.1.3).

    Names that are not valid modified UTF-7 (for example UTF-8 names under ``UTF8=ACCEPT``)
    are decoded as UTF-8.

    Args:
        raw: The mailbox name as sent on the wire.

    Returns:
        The Unicode mailbox name.
    """
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return raw.decode("utf-8", "replace")
    out: list[str] = []
    i = 0
    while i < len(text):
        c = text[i]
        if c != "&":
            out.append(c)
            i += 1
            continue
        end = text.find("-", i)
        if end < 0:
            return text
        chunk = text[i + 1 : end]
        if not chunk:
            out.append("&")
        else:
            b64 = chunk.replace(",", "/")
            b64 += "=" * (-len(b64) % 4)
            try:
                out.append(base64.b64decode(b64).decode("utf-16-be"))
            except (binascii.Error, UnicodeDecodeError):
                return text
        i = end + 1
    return "".join(out)
