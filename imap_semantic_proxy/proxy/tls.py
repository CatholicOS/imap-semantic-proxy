"""TLS contexts for both sides of the proxy, with certificate reload."""

from __future__ import annotations

import logging
import ssl
from pathlib import Path

from imap_semantic_proxy.config import Config, UpstreamConfig

__all__ = ["ServerTLS", "build_upstream_context"]

logger = logging.getLogger(__name__)


class ServerTLS:
    """The client-facing TLS context, reloadable in place.

    The same :class:`ssl.SSLContext` object stays in use for the server's lifetime. On reload,
    the new certificate and key are first loaded into a throwaway context to validate them, then
    into the live context. Handshakes that start after the reload use the new certificate, and
    established sessions are not touched.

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
