from __future__ import annotations

import asyncio
import ssl
from collections.abc import Awaitable, Callable
from dataclasses import replace
from pathlib import Path

import trustme

from imap_semantic_proxy.config import (
    Config,
    ListenConfig,
    ProxyConfig,
    TLSConfig,
    UpstreamConfig,
)
from imap_semantic_proxy.proxy.server import ProxyServer
from imap_semantic_proxy.proxy.tls import ServerTLS
from imap_semantic_proxy.semantic.client import SemanticClient

Handler = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


class Upstream:
    """A tiny scripted TCP server standing in for Dovecot."""

    def __init__(self, handler: Handler, ssl_context: ssl.SSLContext | None = None) -> None:
        self.ssl_context = ssl_context
        self.handler = handler
        self.server: asyncio.Server | None = None
        self.closed = asyncio.Event()
        self.connections = 0

    async def _handle(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        self.connections += 1
        try:
            await self.handler(r, w)
        finally:
            w.close()
            self.closed.set()

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0, ssl=self.ssl_context)
        return self.server.sockets[0].getsockname()[1]

    @property
    def port(self) -> int:
        assert self.server is not None
        return self.server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        assert self.server is not None
        self.server.close()


async def echo_handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
    w.write(b"* OK fake ready\r\n")
    await w.drain()
    while data := await r.read(65536):
        w.write(data)
        await w.drain()


def make_config(upstream_port: int, **proxy: float) -> Config:
    return Config(
        listen=ListenConfig(host="127.0.0.1", port=0),
        upstream=UpstreamConfig(host="127.0.0.1", port=upstream_port),
        proxy=replace(ProxyConfig(connection_timeout_s=5), **proxy),
    )


async def start_proxy(
    config: Config, tls: ServerTLS | None = None, semantic: SemanticClient | None = None
) -> ProxyServer:
    server = ProxyServer(config, tls, semantic)
    await server.start()
    return server


def write_cert(ca: trustme.CA, directory: Path, name: str = "localhost") -> tuple[Path, Path]:
    """Issue a server certificate and write it as PEM cert-chain and key files."""
    directory.mkdir(parents=True, exist_ok=True)
    leaf = ca.issue_cert(name)
    cert = directory / "fullchain.pem"
    key = directory / "privkey.pem"
    leaf.private_key_pem.write_to_path(str(key))
    cert.write_bytes(b"".join(blob.bytes() for blob in leaf.cert_chain_pems))
    return cert, key


def client_context(ca: trustme.CA) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ca.configure_trust(ctx)
    return ctx


def with_tls(config: Config, cert: Path, key: Path, *, starttls: bool = False) -> Config:
    return replace(
        config,
        listen=replace(config.listen, tls=TLSConfig(cert=cert, key=key, starttls=starttls)),
    )
