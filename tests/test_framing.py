from __future__ import annotations

import pytest

from imap_semantic_proxy.imap.framing import LiteralSpec, literal_at_end


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (b"a LOGIN user {5}\r\n", LiteralSpec(5, True)),
        (b"a APPEND box {5+}\r\n", LiteralSpec(5, False)),
        (b"* 1 FETCH (BODY[] {12}\r\n", LiteralSpec(12, True)),
        (b"a APPEND box ({3}\r\n", LiteralSpec(3, True)),
        (b"a APPEND box ~{3}\r\n", LiteralSpec(3, True)),
        (b"{4}\r\n", LiteralSpec(4, True)),  # continuation line made of the marker alone
        (b"a SEARCH x{3}\r\n", None),  # "{" inside an atom is not a marker
        (b"a SEARCH x~{3}\r\n", None),
        (b"a NOOP\r\n", None),
    ],
)
def test_literal_at_end(line: bytes, expected: LiteralSpec | None) -> None:
    assert literal_at_end(line) == expected
