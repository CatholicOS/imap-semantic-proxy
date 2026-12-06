"""TLS contexts for both sides of the proxy, with certificate reload."""

from __future__ import annotations

import asyncio
import logging
import ssl
from pathlib import Path

from imap_semantic_proxy.config import Config, UpstreamConfig

__all__ = ["ServerTLS", "build_upstream_context", "upgrade_to_tls"]

logger = logging.getLogger(__name__)


class ServerTLS:
    """The client-facing TLS context, reloadable in place.

    On reload, the new certificate and key are loaded into a fresh :class:`ssl.SSLContext`,
    which replaces ``context`` only if loading succeeds. Callers must read ``context`` when a
    handshake starts, not keep a reference to it: handshakes that start after the reload,
    including STARTTLS upgrades of sessions accepted before it, then use the new certificate.
    Established TLS sessions are not touched.

    Attributes:
        cert: Path to the PEM certificate chain.
        key: Path to the PEM private key.
        context: The live server context.
    """

    cert: Path
    key: Path
    context: ssl.SSLContext

    def __init__(self, cert: Path, key: Path) -> None:
        self.cert = cert
        self.key = key
        self.context = self._new_context()
        self.context.load_cert_chain(str(cert), str(key))

    @classmethod
    def from_config(cls, config: Config) -> ServerTLS | None:
        """Build the client-facing TLS context from configuration.

        Args:
            config: The proxy configuration.

        Returns:
            The TLS holder, or ``None`` when no certificate is configured.

        Raises:
            OSError: If the certificate or key cannot be read.
            ssl.SSLError: If they are invalid or do not match.
        """
        tls = config.listen.tls
        if tls.cert is None or tls.key is None:
            return None
        return cls(tls.cert, tls.key)

    def reload(self) -> bool:
        """Reload the certificate and key from disk.

        The new certificate chain is loaded entirely into a fresh context.  Only if that
        succeeds is ``self.context`` replaced, so a failed reload leaves the live context
        unchanged and new handshakes continue to use the previous certificate.

        Returns:
            ``True`` on success. On failure the error is logged and the previous certificate
            stays in use.
        """
        try:
            new_ctx = self._new_context()
            new_ctx.load_cert_chain(str(self.cert), str(self.key))
        except (OSError, ssl.SSLError) as exc:
            logger.error("TLS reload failed, keeping previous certificate: %s", exc)
            return False
        self.context = new_ctx
        logger.info("TLS certificate reloaded from %s", self.cert)
        return True

    @staticmethod
    def _new_context() -> ssl.SSLContext:
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx


def build_upstream_context(upstream: UpstreamConfig) -> ssl.SSLContext | None:
    """Build the TLS context for the upstream connection.

    Args:
        upstream: The upstream settings.

    Returns:
        A client-side context, or ``None`` when upstream TLS is disabled.
    """
    if not upstream.tls:
        return None
    ctx = ssl.create_default_context(
        ssl.Purpose.SERVER_AUTH,
        cafile=str(upstream.ca_file) if upstream.ca_file else None,
    )
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if not upstream.tls_verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


async def upgrade_to_tls(
    writer: asyncio.StreamWriter, context: ssl.SSLContext, *, handshake_timeout: float
) -> None:
    """Upgrade an accepted connection to TLS, acting as the server side of the handshake.

    Wraps :meth:`asyncio.StreamWriter.start_tls` to turn one failure mode into an ordinary
    connection error. If the transport is closed locally while the handshake is pending (for
    example by server shutdown), ``loop.start_tls()`` returns ``None`` instead of raising, and
    ``StreamWriter.start_tls()`` fails with ``AttributeError`` after it has already cleared the
    writer's transport. The TLS layer also never reports the lost connection to the stream
    protocol, so ``writer.wait_closed()`` would wait forever. The original transport, which is
    closed by then, is put back so that ``writer.close()`` and the writer's finalizer keep
    working, and the stream protocol is told that the connection was lost.

    Args:
        writer: The writer of the connection to upgrade.
        context: The server TLS context.
        handshake_timeout: Seconds to allow for the handshake.

    Raises:
        ConnectionResetError: The connection was closed before the handshake completed.
        OSError: A network error occurred during the handshake.
        ssl.SSLError: The handshake failed.
        TimeoutError: The handshake did not complete in time.
    """
    transport = writer.transport
    try:
        await writer.start_tls(context, ssl_handshake_timeout=handshake_timeout)
    except AttributeError:
        if writer.transport is not None:
            raise
        writer._transport = transport  # type: ignore[attr-defined]
        # The TLS layer swallowed connection_lost; deliver it so that wait_closed() returns
        # and pending reads see EOF.
        writer._protocol.connection_lost(None)  # type: ignore[attr-defined]
        raise ConnectionResetError("connection closed during TLS handshake") from None
