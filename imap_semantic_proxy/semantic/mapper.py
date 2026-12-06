"""Map ranked ``(folder, uid)`` hits onto the IMAP mailbox the client has selected.

IMAP ``SEARCH`` responses list matches in ascending numeric order (RFC 3501 section 7.2.5), so
the ranking is dropped. The proxy cannot convert UIDs to message sequence numbers from the
mailbox's ``EXISTS`` count alone, because UIDs have gaps after expunges. Instead it asks Dovecot
with :func:`build_resolve_command`. The answer turns the candidate UIDs into sequence numbers
(``SEARCH UID <set>``), or into UIDs that still exist (``UID SEARCH UID <set>``), without
returning expunged messages.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from imap_semantic_proxy.imap.state import SelectedMailbox
from imap_semantic_proxy.semantic.client import SemanticResult

__all__ = [
    "build_resolve_command",
    "folder_matches",
    "format_sequence_set",
    "parse_search_response",
    "uids_for_mailbox",
]


def folder_matches(folder: str, mailbox: SelectedMailbox) -> bool:
    """Whether an API folder name refers to the selected mailbox.

    ``INBOX`` is case-insensitive (RFC 3501 section 5.1). Other names must equal either the
    wire form (modified UTF-7) or the decoded Unicode name.

    Args:
        folder: The folder name reported by the semantic API.
        mailbox: The selected mailbox.

    Returns:
        ``True`` if they are the same mailbox.
    """
    if _is_inbox(folder) or _is_inbox(mailbox.name):
        return _is_inbox(folder) and _is_inbox(mailbox.name)
    return folder in (mailbox.name, mailbox.display_name)


def _is_inbox(name: str) -> bool:
    # ASCII-only: str.upper() would also map, for example, "\u0131nbox" (dotless i) to "INBOX".
    return name.isascii() and name.upper() == "INBOX"


def uids_for_mailbox(results: Iterable[SemanticResult], mailbox: SelectedMailbox) -> list[int]:
    """Keep the hits in ``mailbox`` and return their UIDs in ascending order.

    Hits with a UIDVALIDITY that differs from the mailbox's belong to an earlier mailbox
    generation and are dropped.

    Args:
        results: Ranked semantic hits across all folders.
        mailbox: The currently selected mailbox.

    Returns:
        Unique UIDs, sorted ascending.
    """
    uids = set()
    for r in results:
        if not folder_matches(r.folder, mailbox):
            continue
        if (
            r.uidvalidity is not None
            and mailbox.uidvalidity is not None
            and r.uidvalidity != mailbox.uidvalidity
        ):
            continue
        uids.add(r.uid)
    return sorted(uids)


def format_sequence_set(numbers: Iterable[int]) -> bytes:
    """Format numbers as a compact IMAP sequence set, e.g. ``1:3,7,9:10``.

    Args:
        numbers: Positive integers in any order; duplicates are allowed.

    Returns:
        The sequence set. Empty input gives ``b""``.
    """
    ordered = sorted(set(numbers))
    parts: list[str] = []
    i = 0
    while i < len(ordered):
        start = end = ordered[i]
        while i + 1 < len(ordered) and ordered[i + 1] == end + 1:
            i += 1
            end = ordered[i]
        parts.append(str(start) if start == end else f"{start}:{end}")
        i += 1
    return ",".join(parts).encode("ascii")


def build_resolve_command(
    tag: str,
    uids: Iterable[int],
    *,
    uid_mode: bool,
    charset: bytes = b"",
    filters: bytes = b"",
) -> bytes:
    """Build the command that turns candidate UIDs into the client's answer.

    Args:
        tag: The proxy-internal tag to use.
        uids: Candidate UIDs (must be non-empty).
        uid_mode: ``True`` to get UIDs back (``UID SEARCH``), ``False`` for sequence numbers.
        charset: The client's ``CHARSET`` argument in wire form, used with ``filters``.
        filters: Further search criteria in wire form that matches must also satisfy.

    Returns:
        The complete command line including CRLF.

    Raises:
        ValueError: If ``uids`` is empty.
    """
    uid_set = format_sequence_set(uids)
    if not uid_set:
        raise ValueError("no UIDs to resolve")
    verb = b"UID SEARCH" if uid_mode else b"SEARCH"
    options = b" CHARSET " + charset if charset and filters else b""
    rest = b" " + filters if filters else b""
    return tag.encode("ascii") + b" " + verb + options + b" UID " + uid_set + rest + b"\r\n"


_SEARCH_RE = re.compile(rb"^\* SEARCH((?: \d+)*)(?: \(MODSEQ \d+\))?\s*\Z", re.I)


def parse_search_response(line: bytes) -> list[int] | None:
    """Parse an untagged ``* SEARCH`` response line.

    Args:
        line: One response line.

    Returns:
        The numbers in the response, or ``None`` if the line is not a ``* SEARCH`` response.
    """
    m = _SEARCH_RE.match(line)
    if m is None:
        return None
    return [int(n) for n in m.group(1).split()]
