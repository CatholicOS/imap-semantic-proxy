"""A minimal HTTP endpoint for health checks and Prometheus scraping.

``GET /health`` answers JSON in the same shape as the semantic API's own ``/health``, with a
live check of Dovecot and of the semantic API:

- ``ok``: both answer (or semantic search is disabled).
- ``degraded``: the semantic API does not answer. Mail still works: ``~`` searches fall back
  to Dovecot keyword search.
- ``down`` (HTTP 503): Dovecot does not answer, so clients cannot use the proxy.

``GET /metrics`` answers the Prometheus text exposition format. The endpoint is meant for
loopback only: it has no authentication.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import ssl
import time
from collections.abc import Awaitable, Callable

from imap_semantic_proxy import __version__
from imap_semantic_proxy.config import Config
from imap_semantic_proxy.monitoring.metrics import Metrics

__all__ = ["MonitoringServer", "check_upstream"]

logger = logging.getLogger(__name__)

_MAX_REQUEST_HEAD = 8 * 1024
_REQUEST_TIMEOUT_S = 5.0
_CHECK_TIMEOUT_S = 3.0
_REASONS = {200: "OK", 400: "Bad Request", 404: "Not Found", 405: "Method Not Allowed"}
_REASONS[503] = "Service Unavailable"


async def check_upstream(
    host: str,
    port: int,
    limit_s: float,
    *,
    ssl_context: ssl.SSLContext | None = None,
    server_hostname: str | None = None,
) -> bool:
    """Check that Dovecot accepts a connection and greets with ``* OK``.

    The check logs out at once, so Dovecot records it as an aborted login.

    Args:
        host: Upstream host.
        port: Upstream port.
        limit_s: Overall time limit in seconds.
        ssl_context: Client TLS context when Dovecot uses implicit TLS, as for sessions.
        server_hostname: Name to verify and send as SNI with ``ssl_context``; defaults to
            ``host``.

    Returns:
        ``True`` if Dovecot answered with an ``OK`` greeting.
    """
    writer: asyncio.StreamWriter | None = None
    try:
        async with asyncio.timeout(limit_s):
            if ssl_context is None:
                reader, writer = await asyncio.open_connection(host, port)
            else:
                reader, writer = await asyncio.open_connection(
                    host, port, ssl=ssl_context, server_hostname=server_hostname or host
                )
            greeting = await reader.readline()
            writer.write(b"h LOGOUT\r\n")
            await writer.drain()
    except (OSError, ssl.SSLError, TimeoutError):
        return False
    finally:
        if writer is not None:
            writer.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(writer.wait_closed(), 1)
    return greeting.upper().startswith(b"* OK")


class MonitoringServer:
    """Serves ``/health`` and ``/metrics`` over plain HTTP.

    Attributes:
        config: The proxy configuration.
        metrics: The metrics to expose.
    """

    config: Config
    metrics: Metrics

    def __init__(
        self,
        config: Config,
        metrics: Metrics,
        semantic_health: Callable[[], Awaitable[bool]] | None = None,
        upstream_context: ssl.SSLContext | None = None,
    ) -> None:
        """Create the endpoint; call :meth:`start` to bind.

        Args:
            config: The proxy configuration (``monitoring`` and ``upstream`` are used).
            metrics: The metrics to expose.
            semantic_health: Checks the semantic API; ``None`` when semantic search is
                disabled.
            upstream_context: The client TLS context sessions use for Dovecot, if
                ``upstream.tls`` is on, so the check connects the same way.
        """
        self.config = config
        self.metrics = metrics
        self._semantic_health = semantic_health
        self._upstream_context = upstream_context
        self._server: asyncio.Server | None = None

    @property
    def port(self) -> int:
        """The bound port; useful when listening on port 0."""
        assert self._server is not None
        return self._server.sockets[0].getsockname()[1]

    async def start(self) -> None:
        """Bind the listening socket."""
        mon = self.config.monitoring
        self._server = await asyncio.start_server(self._handle, mon.host, mon.port)
        logger.info("monitoring endpoint on http://%s:%d", mon.host, self.port)

    async def close(self) -> None:
        """Stop serving."""
        if self._server is not None:
            self._server.close()
            with contextlib.suppress(Exception):
                await self._server.wait_closed()

    async def health(self) -> tuple[int, dict[str, object]]:
        """Run the health checks.

        Returns:
            The HTTP status and the JSON body.
        """
        up = self.config.upstream
        timeout = min(self.config.proxy.connection_timeout_s, _CHECK_TIMEOUT_S)
        upstream_check = check_upstream(
            up.host,
            up.port,
            timeout,
            ssl_context=self._upstream_context,
            server_hostname=up.server_hostname,
        )
        if self._semantic_health is None:
            upstream_ok = await upstream_check
            semantic = "disabled"
        else:
            upstream_ok, semantic_ok = await asyncio.gather(
                upstream_check, self._safe_semantic_health()
            )
            semantic = "ok" if semantic_ok else "down"
        if not upstream_ok:
            status = "down"
        elif semantic == "down":
            status = "degraded"
        else:
            status = "ok"
        body: dict[str, object] = {
            "status": status,
            "upstream": "ok" if upstream_ok else "down",
            "semantic_api": semantic,
            "active_connections": self.metrics.active_connections(),
            "uptime_s": int(time.time() - self.metrics.start_time),
            "version": __version__,
        }
        return (503 if status == "down" else 200), body

    async def _safe_semantic_health(self) -> bool:
        assert self._semantic_health is not None
        try:
            async with asyncio.timeout(_CHECK_TIMEOUT_S):
                return await self._semantic_health()
        except Exception:
            return False

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            async with asyncio.timeout(_REQUEST_TIMEOUT_S):
                head = await reader.readuntil(b"\r\n\r\n")
            status, content_type, body = await self._respond(head)
        except (asyncio.LimitOverrunError, asyncio.IncompleteReadError, ValueError):
            status, content_type, body = 400, "text/plain", b"bad request\n"
        except (TimeoutError, OSError):
            writer.close()
            return
        except Exception:
            logger.exception("monitoring request failed")
            writer.close()
            return
        reason = _REASONS.get(status, "")
        writer.write(
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n\r\n".encode("ascii")
            + body
        )
        with contextlib.suppress(Exception):
            await asyncio.wait_for(writer.drain(), _REQUEST_TIMEOUT_S)
        writer.close()

    async def _respond(self, head: bytes) -> tuple[int, str, bytes]:
        if len(head) > _MAX_REQUEST_HEAD:
            raise ValueError("request head too large")
        request_line = head.split(b"\r\n", 1)[0].decode("ascii")
        method, target, _version = request_line.split(" ")
        path = target.split("?", 1)[0]
        if path not in ("/health", "/metrics"):
            return 404, "text/plain", b"not found\n"
        if method != "GET":
            return 405, "text/plain", b"method not allowed\n"
        if path == "/health":
            status, payload = await self.health()
            return status, "application/json", json.dumps(payload).encode() + b"\n"
        return 200, "text/plain; version=0.0.4; charset=utf-8", self.metrics.render().encode()
