"""Synthesize IMAP responses the proxy sends on Dovecot's behalf."""

from __future__ import annotations

from collections.abc import Iterable

__all__ = ["continuation", "search_response", "tagged"]


def search_response(numbers: Iterable[int]) -> bytes:
    """Build an untagged ``* SEARCH`` response.

    Args:
        numbers: Message sequence numbers or UIDs. They are emitted in ascending order without
            duplicates, as RFC 3501 requires.

    Returns:
        The response line including CRLF, e.g. ``* SEARCH 2 7 9``.
    """
    ordered = sorted(set(numbers))
    return b"* SEARCH" + b"".join(b" %d" % n for n in ordered) + b"\r\n"


def tagged(tag: str, status: str, text: str) -> bytes:
    """Build a tagged completion response.

    Args:
        tag: The client's command tag.
        status: ``OK``, ``NO`` or ``BAD``.
        text: Human-readable response text.

    Returns:
        The response line including CRLF.
    """
    return f"{tag} {status} {text}\r\n".encode()


def continuation(text: str = "Ready for literal data") -> bytes:
    """Build a ``+`` continuation request.

    Args:
        text: Human-readable text after the ``+``.

    Returns:
        The response line including CRLF.
    """
    return f"+ {text}\r\n".encode()
