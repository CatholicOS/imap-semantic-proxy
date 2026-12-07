"""TLS contexts for both sides of the proxy, with certificate reload."""

from __future__ import annotations

import asyncio
import logging
import re
import ssl
from pathlib import Path

from imap_semantic_proxy.config import Config, UpstreamConfig

__all__ = ["ServerTLS", "build_upstream_context", "upgrade_to_tls"]

logger = logging.getLogger(__name__)

# A server name as an SNI file name: lowercase DNS labels (IDNA A-labels), no trailing dot.
_SERVER_NAME_RE = re.compile(
    r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*"
)


class ServerTLS:
    """The client-facing TLS context, reloadable in place.

    With ``sni_dir``, each ``<server name>.pem`` file in that folder (certificate chain and
    private key in one file) is served to clients that ask for that name with SNI, like
    Dovecot's ``local_name`` blocks; other clients get the default certificate.

    On reload, the certificates and keys are loaded into fresh :class:`ssl.SSLContext` objects,
    which replace ``context`` only if all of them load. Callers must read ``context`` when a
    handshake starts, not keep a reference to it: handshakes that start after the reload,
    including STARTTLS upgrades of sessions accepted before it, then use the new certificate.
    Established TLS sessions are not touched.

    Attributes:
        cert: Path to the default PEM certificate chain.
        key: Path to the default PEM private key.
        sni_dir: Folder of per-name certificates, or ``None``.
        context: The live server context.
        server_names: The names with their own certificate, sorted.
    """

    cert: Path
    key: Path
    sni_dir: Path | None
    context: ssl.SSLContext
    server_names: tuple[str, ...]

    def __init__(self, cert: Path, key: Path, sni_dir: Path | None = None) -> None:
        self.cert = cert
        self.key = key
        self.sni_dir = sni_dir
        self.context, self.server_names = self._load()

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
        return cls(tls.cert, tls.key, tls.sni_dir)

    def reload(self) -> bool:
        """Reload the certificates and keys from disk, including the SNI folder.

        Everything is loaded into fresh contexts. Only if all of it loads is ``self.context``
        replaced, so a failed reload leaves the live context unchanged and new handshakes
        continue to use the previous certificates.

        Returns:
            ``True`` on success. On failure the error is logged and the previous certificate
            stays in use.
        """
        try:
            new_ctx, names = self._load()
        except (OSError, ssl.SSLError) as exc:
            logger.error("TLS reload failed, keeping previous certificate: %s", exc)
            return False
        self.context, self.server_names = new_ctx, names
        logger.info(
            "TLS certificate reloaded from %s (%d server names with their own)",
            self.cert,
            len(names),
        )
        return True

    def _load(self) -> tuple[ssl.SSLContext, tuple[str, ...]]:
        """Load the default certificate and the SNI folder into new contexts.

        Raises:
            OSError: If a file or the SNI folder cannot be read.
            ssl.SSLError: If a certificate or key is invalid or they do not match.
        """
        default = self._new_context()
        default.load_cert_chain(str(self.cert), str(self.key))
        by_name: dict[str, ssl.SSLContext] = {}
        if self.sni_dir is not None:
            if not self.sni_dir.is_dir():
                raise FileNotFoundError(f"SNI folder not found: {self.sni_dir}")
            # iterdir, not glob: glob reports a folder it cannot list as empty, which would
            # silently drop every per-name certificate.
            pems = sorted(p for p in self.sni_dir.iterdir() if p.name.endswith(".pem"))
            for path in pems:
                name = path.name[: -len(".pem")]
                if not _SERVER_NAME_RE.fullmatch(name):
                    logger.warning("ignoring %s: not a lowercase server name", path)
                    continue
                ctx = self._new_context()
                try:
                    ctx.load_cert_chain(str(path))
                except ssl.SSLError as exc:
                    raise ssl.SSLError(f"{path}: {exc}") from exc
                by_name[name] = ctx
        if by_name:

            def choose(
                conn: ssl.SSLSocket | ssl.SSLObject, server_name: str | None, _: ssl.SSLContext
            ) -> None:
                if server_name:
                    chosen = by_name.get(server_name.rstrip(".").lower())
                    if chosen is not None:
                        conn.context = chosen

            default.sni_callback = choose  # type: ignore[assignment]
        return default, tuple(sorted(by_name))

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
