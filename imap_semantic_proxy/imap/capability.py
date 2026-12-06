"""Rewrite capability lists in upstream responses.

The proxy sits between the client and Dovecot, so a few capabilities depend on the proxy, not on
Dovecot: STARTTLS (handled at the proxy) and COMPRESS (which would hide the protocol from the
proxy). Capability lists appear in untagged ``* CAPABILITY`` responses and in ``[CAPABILITY ...]``
response codes on the greeting and on tagged ``OK`` responses.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

__all__ = ["CapabilityPolicy", "rewrite_capabilities"]

_UNTAGGED_RE = re.compile(rb"^(\* CAPABILITY )([^\r\n]*)(\r?\n)?\Z", re.I)
_CODE_RE = re.compile(rb"^(\S+ (?:OK|PREAUTH) \[CAPABILITY )([^\]\r\n]*)(\].*)\Z", re.I | re.S)


class CapabilityPolicy:
    """Which capabilities to add to and remove from upstream capability lists.

    Attributes:
        add: Capabilities appended when not already present.
        remove: Capability names to drop. A name ending in ``=`` drops every capability with
            that prefix (``"COMPRESS="`` drops ``COMPRESS=DEFLATE``).
    """

    add: tuple[str, ...]
    remove: tuple[str, ...]

    def __init__(self, add: Iterable[str] = (), remove: Iterable[str] = ()) -> None:
        self.add = tuple(c.upper() for c in add)
        self.remove = tuple(c.upper() for c in remove)

    def apply(self, caps: list[str]) -> list[str]:
        """Return ``caps`` with the policy applied, preserving order.

        Args:
            caps: Capability names as sent by upstream.

        Returns:
            The rewritten list.
        """
        out = [c for c in caps if not self._removed(c.upper())]
        present = {c.upper() for c in out}
        out.extend(c for c in self.add if c not in present)
        return out

    def _removed(self, cap: str) -> bool:
        return any(cap.startswith(r) if r.endswith("=") else cap == r for r in self.remove)


def rewrite_capabilities(line: bytes, policy: CapabilityPolicy) -> bytes:
    """Apply ``policy`` to the capability list in ``line``, if it carries one.

    Args:
        line: One complete response line from upstream.
        policy: The capabilities to add and remove.

    Returns:
        The rewritten line, or ``line`` unchanged when it carries no capability list.
    """
    m = _UNTAGGED_RE.match(line) or _CODE_RE.match(line)
    if m is None:
        return line
    caps = m.group(2).decode("ascii", "replace").split()
    new = " ".join(policy.apply(caps)).encode("ascii", "replace")
    return m.group(1) + new + (m.group(3) or b"")
