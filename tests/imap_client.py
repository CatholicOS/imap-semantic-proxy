"""Minimal IMAP test client that records the exact bytes it receives."""

from __future__ import annotations

import asyncio
import contextlib
import re
import ssl

_LITERAL_RE = re.compile(rb"\{(\d+)\}\r\n\Z")


class ImapClient:
    """A raw IMAP client for driving sessions in tests.

    Attributes:
        transcript: Every byte received from the server, in order.
    """

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader = reader
        self.writer = writer
        self.transcript = bytearray()
        self.greeting = b""

    @classmethod
    async def connect(
        cls,
        port: int,
        *,
        ssl_context: ssl.SSLContext | None = None,
        server_hostname: str | None = None,
    ) -> ImapClient:
        reader, writer = await asyncio.open_connection(
            "127.0.0.1",
            port,
            ssl=ssl_context,
            server_hostname=server_hostname if ssl_context else None,
        )
        client = cls(reader, writer)
        client.greeting = await client.read_response()
        return client

    async def read_response(self, timeout: float = 5) -> bytes:
        """Read one response line plus any literals it carries."""
        line = await asyncio.wait_for(self.reader.readline(), timeout)
        if not line:
            raise ConnectionError("server closed the connection")
        out = bytearray(line)
        while m := _LITERAL_RE.search(line):
            out += await asyncio.wait_for(self.reader.readexactly(int(m.group(1))), timeout)
            line = await asyncio.wait_for(self.reader.readline(), timeout)
            out += line
        self.transcript += out
        return bytes(out)

    async def until_tagged(self, tag: str, timeout: float = 5) -> list[bytes]:
        """Read responses until the tagged completion for ``tag``."""
        responses = []
        while True:
            resp = await self.read_response(timeout)
            responses.append(resp)
            if resp.startswith(tag.encode() + b" "):
                return responses

    async def send(self, data: bytes) -> None:
        self.writer.write(data)
        await self.writer.drain()

    async def command(self, tag: str, text: bytes | str, timeout: float = 5) -> list[bytes]:
        """Send a command without synchronizing literals and read its responses."""
        if isinstance(text, str):
            text = text.encode()
        await self.send(tag.encode() + b" " + text + b"\r\n")
        return await self.until_tagged(tag, timeout)

    async def command_with_literal(
        self, tag: str, prefix: bytes, literal: bytes, suffix: bytes = b"", *, sync: bool = True
    ) -> list[bytes]:
        """Send ``tag prefix {N}`` + literal + suffix, honoring the continuation if ``sync``."""
        marker = b"{%d}" % len(literal) if sync else b"{%d+}" % len(literal)
        await self.send(tag.encode() + b" " + prefix + b" " + marker + b"\r\n")
        responses: list[bytes] = []
        if sync:
            # Untagged data or other commands' completions may arrive first; only "+" or this
            # command's own completion decides whether the literal is sent.
            while True:
                resp = await self.read_response()
                responses.append(resp)
                if resp.startswith(b"+"):
                    break
                if resp.startswith(tag.encode() + b" "):
                    return responses  # rejected before the literal was sent
        await self.send(literal + suffix + b"\r\n")
        responses.extend(await self.until_tagged(tag))
        return responses

    async def close(self) -> None:
        self.writer.close()
        with contextlib.suppress(OSError, TimeoutError, ssl.SSLError):
            await asyncio.wait_for(self.writer.wait_closed(), 2)
