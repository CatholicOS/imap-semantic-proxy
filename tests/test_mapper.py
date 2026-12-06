from __future__ import annotations

import pytest

from imap_semantic_proxy.imap.state import SelectedMailbox
from imap_semantic_proxy.semantic.client import SemanticResult
from imap_semantic_proxy.semantic.mapper import (
    build_resolve_command,
    folder_matches,
    format_sequence_set,
    parse_search_response,
    uids_for_mailbox,
)


def mailbox(name: str = "INBOX", display: str | None = None, uidvalidity: int | None = 1001):
    return SelectedMailbox(name=name, display_name=display or name, uidvalidity=uidvalidity)


def test_filters_to_selected_folder_ascending_unique() -> None:
    results = [
        SemanticResult("INBOX", 1234, 0.92),
        SemanticResult("Archive", 5, 0.90),
        SemanticResult("INBOX", 17, 0.80),
        SemanticResult("inbox", 300, 0.70),
        SemanticResult("INBOX", 17, 0.60),
    ]
    assert uids_for_mailbox(results, mailbox()) == [17, 300, 1234]
    assert uids_for_mailbox(results, mailbox("Archive")) == [5]
    assert uids_for_mailbox(results, mailbox("Sent")) == []


def test_uidvalidity_mismatch_dropped() -> None:
    results = [
        SemanticResult("INBOX", 1, 0.9, uidvalidity=1001),
        SemanticResult("INBOX", 2, 0.9, uidvalidity=999),
        SemanticResult("INBOX", 3, 0.9),
    ]
    assert uids_for_mailbox(results, mailbox()) == [1, 3]
    assert uids_for_mailbox(results, mailbox(uidvalidity=None)) == [1, 2, 3]


def test_folder_matching() -> None:
    utf7 = mailbox("&AMk-l&AOk-ments", "Éléments")
    assert folder_matches("Éléments", utf7)
    assert folder_matches("&AMk-l&AOk-ments", utf7)
    assert not folder_matches("éléments", utf7)
    assert folder_matches("Inbox", mailbox("INBOX"))
    assert not folder_matches("INBOX/Sub", mailbox("INBOX"))
    assert not folder_matches("INBOX", mailbox("Archive"))
    assert folder_matches("Archive", mailbox("Archive"))
    assert not folder_matches("archive", mailbox("Archive"))


def test_inbox_match_is_ascii_only() -> None:
    dotless = mailbox("&ATE-nbox", "\u0131nbox")  # dotless i: str.upper() gives "INBOX"
    assert folder_matches("\u0131nbox", dotless)
    assert not folder_matches("INBOX", dotless)
    assert not folder_matches("\u0131nbox", mailbox("INBOX"))


@pytest.mark.parametrize(
    ("numbers", "expected"),
    [
        ([], b""),
        ([5], b"5"),
        ([3, 1, 2], b"1:3"),
        ([1, 2, 3, 7, 9, 10, 10], b"1:3,7,9:10"),
    ],
)
def test_format_sequence_set(numbers: list[int], expected: bytes) -> None:
    assert format_sequence_set(numbers) == expected


def test_build_resolve_command() -> None:
    assert build_resolve_command("P1", [9, 5, 6], uid_mode=True) == b"P1 UID SEARCH UID 5:6,9\r\n"
    assert build_resolve_command("P2", [4], uid_mode=False) == b"P2 SEARCH UID 4\r\n"
    with pytest.raises(ValueError):
        build_resolve_command("P3", [], uid_mode=True)
    assert (
        build_resolve_command("P4", [4], uid_mode=True, charset=b"UTF-8", filters=b"UNSEEN")
        == b"P4 UID SEARCH CHARSET UTF-8 UID 4 UNSEEN\r\n"
    )
    # CHARSET only matters for filters.
    assert build_resolve_command("P5", [4], uid_mode=True, charset=b"UTF-8") == (
        b"P5 UID SEARCH UID 4\r\n"
    )


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (b"* SEARCH 2 84 882\r\n", [2, 84, 882]),
        (b"* SEARCH\r\n", []),
        (b"* search 1\r\n", [1]),
        (b"* SEARCH 1 2 (MODSEQ 917162500)\r\n", [1, 2]),
        (b"* 3 EXISTS\r\n", None),
        (b'* ESEARCH (TAG "a") UID ALL 1:3\r\n', None),
    ],
)
def test_parse_search_response(line: bytes, expected: list[int] | None) -> None:
    assert parse_search_response(line) == expected
