from __future__ import annotations

import asyncio

import pytest

from imap_semantic_proxy.imap.parser import (
    Atom,
    CommandTooLargeError,
    ParenList,
    ParseError,
    PassThrough,
    SemanticSearch,
    String,
    classify_search,
    parse_command,
    read_command,
    render_tokens,
    to_nonsync_literals,
    tokenize,
)

# -- tokenizer ------------------------------------------------------------------------------


def test_tokenize_basic() -> None:
    assert tokenize(b'a1 SEARCH TEXT "hello world"\r\n') == [
        Atom(b"a1"),
        Atom(b"SEARCH"),
        Atom(b"TEXT"),
        String(b"hello world"),
    ]


def test_tokenize_escapes_and_empty_string() -> None:
    assert tokenize(rb'"a \"quoted\" \\ back" ""') == [
        String(b'a "quoted" \\ back'),
        String(b""),
    ]


def test_tokenize_nested_parens() -> None:
    assert tokenize(b"a OR (FROM x (SUBJECT y)) UNSEEN") == [
        Atom(b"a"),
        Atom(b"OR"),
        ParenList((Atom(b"FROM"), Atom(b"x"), ParenList((Atom(b"SUBJECT"), Atom(b"y"))))),
        Atom(b"UNSEEN"),
    ]


def test_tokenize_literals() -> None:
    data = b"a1 SEARCH TEXT {6}\r\n~hello SUBJECT {3+}\r\na b\r\n"
    assert tokenize(data)[3:] == [
        String(b"~hello", literal=True),
        Atom(b"SUBJECT"),
        String(b"a b", literal=True),
    ]


def test_tokenize_literal_contents_are_opaque() -> None:
    # Parentheses, quotes and CRLF inside a literal are data, not syntax.
    data = b'a1 SEARCH TEXT {8}\r\n(")\r\n{1}\r\n'
    assert tokenize(data)[3] == String(b'(")\r\n{1}', literal=True)


def test_tokenize_bracketed_atom() -> None:
    assert tokenize(b"a FETCH 1 BODY.PEEK[HEADER.FIELDS (FROM TO)]")[3] == Atom(
        b"BODY.PEEK[HEADER.FIELDS (FROM TO)]"
    )


@pytest.mark.parametrize(
    "data",
    [b"a SEARCH (TEXT x", b"a SEARCH TEXT x)", b'a SEARCH TEXT "open', b"a SEARCH {10}\r\nshort"],
)
def test_tokenize_errors(data: bytes) -> None:
    with pytest.raises(ParseError):
        tokenize(data)


def test_parse_command_uid() -> None:
    cmd = parse_command(b"A001 uid search TEXT x\r\n")
    assert (cmd.tag, cmd.name, cmd.args) == ("A001", "UID SEARCH", (Atom(b"TEXT"), Atom(b"x")))


def test_parse_command_requires_name() -> None:
    with pytest.raises(ParseError):
        parse_command(b"a1\r\n")


def test_render_round_trip() -> None:
    toks = tokenize(b'OR (SUBJECT "a \\"b\\"") BODY {4}\r\nc\r\nd')
    assert render_tokens(toks) == b'OR (SUBJECT "a \\"b\\"") BODY {4+}\r\nc\r\nd'
    assert render_tokens([String("café".encode())]) == b"{5+}\r\ncaf\xc3\xa9"


def test_to_nonsync_literals() -> None:
    data = b"a1 SEARCH TEXT {5}\r\n{3}\r\n SUBJECT {2+}\r\nab\r\n"
    assert to_nonsync_literals(data) == b"a1 SEARCH TEXT {5+}\r\n{3}\r\n SUBJECT {2+}\r\nab\r\n"
    assert to_nonsync_literals(b"a1 NOOP\r\n") == b"a1 NOOP\r\n"


# -- SEARCH classification ------------------------------------------------------------------


def test_semantic_text_quoted() -> None:
    result = classify_search(b'A001 SEARCH TEXT "~papal encyclicals on work"\r\n')
    assert result == SemanticSearch(
        tag="A001",
        query="papal encyclicals on work",
        uid_mode=False,
        fallback=b'A001 SEARCH TEXT "papal encyclicals on work"\r\n',
    )


def test_semantic_uid_search_with_charset() -> None:
    result = classify_search(b'a2 UID SEARCH CHARSET UTF-8 TEXT "~common good"\r\n')
    assert isinstance(result, SemanticSearch)
    assert result.uid_mode
    assert result.query == "common good"
    assert result.fallback == b'a2 UID SEARCH CHARSET UTF-8 TEXT "common good"\r\n'


def test_semantic_atom_and_whitespace() -> None:
    result = classify_search(b"a3 SEARCH BODY ~encyclicals\r\n")
    assert isinstance(result, SemanticSearch)
    assert result.query == "encyclicals"
    assert result.fallback == b"a3 SEARCH BODY encyclicals\r\n"
    result = classify_search(b'a3 SEARCH TEXT "~  spaced  "\r\n')
    assert isinstance(result, SemanticSearch)
    assert result.query == "spaced"


def test_semantic_literal_utf8() -> None:
    query = "~lavoro e dignità".encode()
    data = b"a4 UID SEARCH CHARSET UTF-8 TEXT {%d}\r\n" % len(query) + query + b"\r\n"
    result = classify_search(data)
    assert isinstance(result, SemanticSearch)
    assert result.query == "lavoro e dignità"
    stripped = "lavoro e dignità".encode()
    assert result.fallback == (
        b"a4 UID SEARCH CHARSET UTF-8 TEXT {%d+}\r\n" % len(stripped) + stripped + b"\r\n"
    )


def test_semantic_multi_field_or_nested() -> None:
    # Roundcube / FairEmail style: the same query OR-ed over several fields.
    data = b'a5 UID SEARCH UNDELETED OR OR (SUBJECT "~x y") (FROM "~x y") (BODY "~x y")\r\n'
    result = classify_search(data)
    assert isinstance(result, SemanticSearch)
    assert result.query == "x y"
    assert result.fallback == (
        b'a5 UID SEARCH UNDELETED OR OR (SUBJECT "x y") (FROM "x y") (BODY "x y")\r\n'
    )
    assert result.filters == b"UNDELETED"


@pytest.mark.parametrize(
    "data",
    [
        b'a1 SEARCH FROM "alice@example.com"\r\n',
        b"a1 UID SEARCH ALL\r\n",
        b'a1 SEARCH TEXT "not~semantic"\r\n',
        b"a1 SEARCH CHARSET ~weird ALL\r\n",
        b"a1 SEARCH UID 1:*\r\n",
        b"a1 FETCH 1 (BODY[])\r\n",
        b'a1 SEARCH TEXT "~unterminated\r\n',
    ],
)
def test_pass_through_unchanged(data: bytes) -> None:
    assert classify_search(data) == PassThrough(data)


def test_pass_through_converts_sync_literals() -> None:
    data = b"a1 SEARCH TEXT {5}\r\nhello\r\n"
    assert classify_search(data) == PassThrough(b"a1 SEARCH TEXT {5+}\r\nhello\r\n")


def test_empty_query_passes_through_stripped() -> None:
    assert classify_search(b'a1 SEARCH TEXT "~"\r\n') == PassThrough(b'a1 SEARCH TEXT ""\r\n')


def test_esearch_return_passes_through_stripped() -> None:
    result = classify_search(b'a1 UID SEARCH RETURN (MIN COUNT) TEXT "~query"\r\n')
    assert result == PassThrough(b'a1 UID SEARCH RETURN (MIN COUNT) TEXT "query"\r\n')


def test_bracket_in_search_value_is_not_a_section() -> None:
    result = classify_search(b"a1 SEARCH TEXT ~[draft SEEN\r\n")
    assert isinstance(result, SemanticSearch)
    assert result.query == "[draft"
    assert result.fallback == b"a1 SEARCH TEXT [draft SEEN\r\n"


def test_deep_nesting_passes_through() -> None:
    data = b"a1 SEARCH " + b"(" * 5000 + b'TEXT "~x"' + b")" * 5000 + b"\r\n"
    assert classify_search(data) == PassThrough(data)
    with pytest.raises(ParseError):
        tokenize(data)


def test_nesting_within_limit_is_parsed() -> None:
    data = b"a1 SEARCH " + b"(" * 60 + b'TEXT "~x"' + b")" * 60 + b"\r\n"
    result = classify_search(data)
    assert isinstance(result, SemanticSearch)
    assert result.query == "x"


def test_charset_only_in_option_prefix() -> None:
    result = classify_search(b'a1 SEARCH HEADER CHARSET "~x"\r\n')
    assert isinstance(result, SemanticSearch)
    assert result.query == "x"
    assert result.fallback == b'a1 SEARCH HEADER CHARSET "x"\r\n'
    result = classify_search(b'a1 SEARCH RETURN (COUNT) CHARSET UTF-8 TEXT "~x"\r\n')
    assert result == PassThrough(b'a1 SEARCH RETURN (COUNT) CHARSET UTF-8 TEXT "x"\r\n')


@pytest.mark.parametrize(
    "data",
    [
        b"a1 SEARCH KEYWORD ~review\r\n",
        b"a1 SEARCH UNKEYWORD ~review TEXT plain\r\n",
        b'a1 SEARCH X-GM-RAW "~x"\r\n',  # unknown key: operands unknown, so no trigger
    ],
)
def test_non_text_operands_do_not_trigger(data: bytes) -> None:
    assert classify_search(data) == PassThrough(data)


def test_flag_operand_kept_when_text_triggers() -> None:
    result = classify_search(b'a1 SEARCH KEYWORD ~review TEXT "~x"\r\n')
    assert isinstance(result, SemanticSearch)
    assert result.fallback == b'a1 SEARCH KEYWORD ~review TEXT "x"\r\n'


def test_query_decoded_with_declared_charset() -> None:
    data = b"a1 SEARCH CHARSET ISO-8859-1 TEXT {5}\r\n~caf\xe9\r\n"
    result = classify_search(data)
    assert isinstance(result, SemanticSearch)
    assert result.query == "café"
    assert result.fallback == b"a1 SEARCH CHARSET ISO-8859-1 TEXT {4+}\r\ncaf\xe9\r\n"


@pytest.mark.parametrize("charset", [b"X-UNKNOWN", b"BASE64", b"UTF-8"])
def test_undecodable_query_falls_back(charset: bytes) -> None:
    data = b"a1 SEARCH CHARSET %s TEXT {5}\r\n~caf\xe9\r\n" % charset
    assert classify_search(data) == PassThrough(
        b"a1 SEARCH CHARSET %s TEXT {4+}\r\ncaf\xe9\r\n" % charset
    )


def test_idna_unicode_error_falls_back() -> None:
    data = b'a1 SEARCH CHARSET IDNA TEXT "~xn--"\r\n'
    assert classify_search(data) == PassThrough(b'a1 SEARCH CHARSET IDNA TEXT "xn--"\r\n')


def test_quoted_value_starting_with_brace_triggers() -> None:
    result = classify_search(b'a1 SEARCH TEXT "~{draft"\r\n')
    assert isinstance(result, SemanticSearch)
    assert result.query == "{draft"
    result = classify_search(b"a1 SEARCH TEXT ~{draft\r\n")
    assert isinstance(result, SemanticSearch)
    assert result.query == "{draft"
    # "{" cannot start an atom, so the fallback quotes the value.
    assert result.fallback == b'a1 SEARCH TEXT "{draft"\r\n'


def test_fallback_keeps_whitespace() -> None:
    result = classify_search(b'a1 SEARCH RETURN (COUNT) TEXT "~ invoice"\r\n')
    assert result == PassThrough(b'a1 SEARCH RETURN (COUNT) TEXT " invoice"\r\n')


# -- stream reading / pipelining -------------------------------------------------------------


def reader_with(data: bytes) -> asyncio.StreamReader:
    r = asyncio.StreamReader()
    r.feed_data(data)
    r.feed_eof()
    return r


async def test_read_command_pipelined() -> None:
    stream = b"a1 SEARCH TEXT {6}\r\n~hello\r\na2 NOOP\r\na3 SEARCH TEXT {2+}\r\nhi SEEN\r\n"
    r = reader_with(stream)
    continuations = 0

    async def cont() -> None:
        nonlocal continuations
        continuations += 1

    first = await r.readline()
    cmd1 = await read_command(r, first, on_continuation=cont)
    assert cmd1 == b"a1 SEARCH TEXT {6}\r\n~hello\r\n"
    assert continuations == 1
    cmd2 = await read_command(r, await r.readline(), on_continuation=cont)
    assert cmd2 == b"a2 NOOP\r\n"
    cmd3 = await read_command(r, await r.readline(), on_continuation=cont)
    assert cmd3 == b"a3 SEARCH TEXT {2+}\r\nhi SEEN\r\n"
    assert continuations == 1  # LITERAL+ needs no continuation


async def test_read_command_multiple_literals() -> None:
    r = reader_with(b"x OR TEXT {1}\r\ny\r\n")
    cmd = await read_command(r, b"a SEARCH SUBJECT {1}\r\n", on_continuation=_noop)
    assert cmd == b"a SEARCH SUBJECT {1}\r\nx OR TEXT {1}\r\ny\r\n"
    assert classify_search(cmd) == PassThrough(b"a SEARCH SUBJECT {1+}\r\nx OR TEXT {1+}\r\ny\r\n")


async def test_read_command_too_large() -> None:
    r = reader_with(b"")
    called = False

    async def cont() -> None:
        nonlocal called
        called = True

    with pytest.raises(CommandTooLargeError):
        await read_command(r, b"a SEARCH TEXT {999999}\r\n", on_continuation=cont, max_size=1000)
    assert not called


async def test_read_command_eof() -> None:
    with pytest.raises(asyncio.IncompleteReadError):
        await read_command(reader_with(b"abc"), b"a SEARCH TEXT {5}\r\n", on_continuation=_noop)


async def test_read_command_eof_mid_line() -> None:
    with pytest.raises(asyncio.IncompleteReadError):
        await read_command(
            reader_with(b"abcde SEEN"), b"a SEARCH TEXT {5}\r\n", on_continuation=_noop
        )


async def test_read_command_line_after_literal_too_large() -> None:
    r = reader_with(b"abcde" + b"x" * 2000 + b"\r\n")
    with pytest.raises(CommandTooLargeError):
        await read_command(r, b"a SEARCH TEXT {5}\r\n", on_continuation=_noop, max_size=1000)


def test_non_ascii_tag_passes_through() -> None:
    data = b'\xc3\xa9 SEARCH TEXT "~x"\r\n'
    with pytest.raises(ParseError):
        parse_command(data)
    assert classify_search(data) == PassThrough(data)


async def test_read_command_first_line_too_large() -> None:
    with pytest.raises(CommandTooLargeError):
        await read_command(reader_with(b""), b"a NOOP\r\n", on_continuation=_noop, max_size=7)
    assert await read_command(reader_with(b""), b"a NOOP\r\n", on_continuation=_noop, max_size=8)


async def test_read_command_ignores_brace_inside_atom() -> None:
    r = reader_with(b"b NOOP\r\n")
    cmd = await read_command(r, b"a SEARCH x{3}\r\n", on_continuation=_noop)
    assert cmd == b"a SEARCH x{3}\r\n"
    assert await r.readline() == b"b NOOP\r\n"


async def _noop() -> None:
    return None


def test_other_criteria_become_filters() -> None:
    data = b'a1 UID SEARCH CHARSET UTF-8 UNSEEN SINCE 1-Jan-2026 TEXT "~x" NOT FROM "bob"\r\n'
    result = classify_search(data)
    assert isinstance(result, SemanticSearch)
    assert result.query == "x"
    assert result.charset == b"UTF-8"
    assert result.filters == b'UNSEEN SINCE 1-Jan-2026 NOT FROM "bob"'
    result = classify_search(b'a1 SEARCH (TEXT "~x")\r\n')
    assert isinstance(result, SemanticSearch)
    assert (result.charset, result.filters) == (b"", b"")


@pytest.mark.parametrize(
    ("data", "fallback"),
    [
        # The trigger negated, ORed with an ordinary key, or ANDed in a group with one.
        (b'a1 SEARCH NOT TEXT "~x"\r\n', b'a1 SEARCH NOT TEXT "x"\r\n'),
        (b'a1 SEARCH OR TEXT "~x" FROM bob\r\n', b'a1 SEARCH OR TEXT "x" FROM bob\r\n'),
        (b'a1 SEARCH (SEEN TEXT "~x")\r\n', b'a1 SEARCH (SEEN TEXT "x")\r\n'),
        # Different queries ORed together.
        (
            b'a1 SEARCH OR SUBJECT "~labour" BODY "~wages"\r\n',
            b'a1 SEARCH OR SUBJECT "labour" BODY "wages"\r\n',
        ),
        (
            b"a1 SEARCH OR OR SUBJECT ~a FROM ~a BODY ~b\r\n",
            b"a1 SEARCH OR OR SUBJECT a FROM a BODY b\r\n",
        ),
        # Two separate semantic criteria.
        (b"a1 SEARCH SUBJECT ~x BODY ~y\r\n", b"a1 SEARCH SUBJECT x BODY y\r\n"),
        # A key whose operands are unknown could filter anything.
        (b'a1 SEARCH TEXT "~x" X-GM-RAW y\r\n', b'a1 SEARCH TEXT "x" X-GM-RAW y\r\n'),
        (b'a1 SEARCH TEXT "~x" SINCE\r\n', b'a1 SEARCH TEXT "x" SINCE\r\n'),
    ],
)
def test_trigger_that_cannot_be_split_off_uses_keywords(data: bytes, fallback: bytes) -> None:
    assert classify_search(data) == PassThrough(fallback)


def test_deep_operator_chain_uses_keywords() -> None:
    data = b"a1 SEARCH " + b"NOT " * 100 + b"SEEN TEXT ~x\r\n"
    assert classify_search(data) == PassThrough(data.replace(b"~", b""))
