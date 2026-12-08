"""Async HTTP client for the mail-semantic-search API.

One :class:`SemanticClient` (and its ``httpx.AsyncClient`` connection pool) is shared by all
proxied connections. Every failure, including timeouts, connection errors, non-2xx statuses and
malformed bodies, raises :class:`SemanticSearchError`, so the caller has one exception to catch
before falling back to Dovecot.
"""

from __future__ import annotations

import asyncio
import logging
import math
from dataclasses import dataclass
from types import TracebackType
from typing import Any

import httpx

from imap_semantic_proxy.config import SemanticConfig

__all__ = ["SemanticClient", "SemanticResult", "SemanticSearchError", "SemanticTimeoutError"]

logger = logging.getLogger(__name__)


class SemanticSearchError(Exception):
    """The semantic search API could not answer a request."""


class SemanticTimeoutError(SemanticSearchError):
    """The semantic search API did not answer within the timeout."""


@dataclass(frozen=True)
class SemanticResult:
    """One ranked hit from the semantic search API.

    Attributes:
        folder: Mailbox name the message lives in.
        uid: The message's IMAP UID in that mailbox.
        score: Similarity score; higher is better.
        uidvalidity: The mailbox UIDVALIDITY the UID belongs to, if the API reports it.
    """

    folder: str
    uid: int
    score: float
    uidvalidity: int | None = None


class SemanticClient:
    """Client for ``POST /search`` and ``GET /health``.

    Attributes:
        base_url: API base URL without a trailing slash.
        limit: Default maximum number of results per search.
    """

    base_url: str
    limit: int

    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        timeout_s: float = 5.0,
        limit: int = 50,
        http: httpx.AsyncClient | None = None,
    ) -> None:
        """Create a client.

        Args:
            base_url: API base URL, e.g. ``http://127.0.0.1:8095``.
            token: Bearer token for the ``Authorization`` header.
            timeout_s: Overall per-request timeout in seconds.
            limit: Default maximum number of results per search.
            http: An existing ``httpx.AsyncClient`` to use (mainly for tests). If omitted, the
                client creates and owns one.
        """
        self.base_url = base_url.rstrip("/")
        self.limit = limit
        self._owns_http = http is None
        self._http = http or httpx.AsyncClient(
            timeout=httpx.Timeout(timeout_s),
            limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        )
        self._headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        self._timeout = timeout_s

    @classmethod
    def from_config(cls, config: SemanticConfig) -> SemanticClient:
        """Create a client from the ``semantic`` config section.

        Args:
            config: The semantic API settings.

        Returns:
            A new client that owns its connection pool.
        """
        return cls(config.url, config.token, timeout_s=config.timeout_s, limit=config.limit)

    async def search(
        self, user: str, query: str, *, limit: int | None = None
    ) -> list[SemanticResult]:
        """Run a semantic search in ``user``'s mailbox.

        The API answers ``{"mailbox": ..., "indexed": bool, "total": int, "results": [...]}``,
        each result carrying ``folder``, ``uid``, ``uidvalidity`` and ``score``.

        Args:
            user: The mailbox owner, as authenticated with IMAP.
            query: The natural-language query, without the ``~`` prefix.
            limit: Maximum number of results; defaults to :attr:`limit`.

        Returns:
            Results in the API's ranking order (best first). Malformed entries are skipped.

        Raises:
            SemanticSearchError: On timeout, transport error, non-2xx status, a malformed
                body, or a mailbox the API has not indexed (no results would be wrong then:
                keyword search can still find messages).
        """
        payload = {"mailbox": user, "query": query, "limit": limit or self.limit}
        data = await self._request("POST", "/search", json=payload)
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise SemanticSearchError("search response has no results list")
        if data.get("indexed") is False:
            raise SemanticSearchError("mailbox is not indexed")
        results = []
        for item in data["results"]:
            result = _parse_result(item)
            if result is None:
                logger.warning("skipping malformed semantic result: %r", item)
            else:
                results.append(result)
        return results

    async def health(self) -> bool:
        """Check ``GET /health``.

        Returns:
            ``True`` if the API reports ``{"status": "ok"}``, else ``False``. Never raises.
        """
        try:
            data = await self._request("GET", "/health")
        except SemanticSearchError as exc:
            logger.warning("semantic API health check failed: %s", exc)
            return False
        return isinstance(data, dict) and data.get("status") == "ok"

    async def aclose(self) -> None:
        """Close the underlying connection pool, if this client owns it."""
        if self._owns_http:
            await self._http.aclose()

    async def __aenter__(self) -> SemanticClient:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        # httpx timeouts apply per operation (connect, each read), so a slow or trickling
        # server could exceed timeout_s overall. asyncio.timeout bounds the whole request.
        try:
            async with asyncio.timeout(self._timeout):
                response = await self._http.request(
                    method,
                    self.base_url + path,
                    headers=self._headers,
                    timeout=self._timeout,
                    **kwargs,
                )
        except (TimeoutError, httpx.TimeoutException) as exc:
            raise SemanticTimeoutError(f"{method} {path} timed out") from exc
        except httpx.HTTPError as exc:
            raise SemanticSearchError(f"{method} {path} failed: {exc!r}") from exc
        if response.status_code // 100 != 2:
            raise SemanticSearchError(f"{method} {path} returned HTTP {response.status_code}")
        try:
            return response.json()
        except ValueError as exc:
            raise SemanticSearchError(f"{method} {path} returned invalid JSON") from exc


def _parse_result(item: Any) -> SemanticResult | None:
    if not isinstance(item, dict):
        return None
    folder = item.get("folder")
    uid = item.get("uid")
    score = item.get("score", 0.0)
    uidvalidity = item.get("uidvalidity")
    if not isinstance(folder, str) or not folder:
        return None
    if isinstance(uid, bool) or not isinstance(uid, int) or not 0 < uid < 2**32:
        return None
    if isinstance(score, bool) or not isinstance(score, int | float):
        return None
    try:
        score = float(score)  # a huge int overflows here instead of in isfinite
    except OverflowError:
        return None
    if not math.isfinite(score):
        return None
    if uidvalidity is not None and (
        isinstance(uidvalidity, bool)
        or not isinstance(uidvalidity, int)
        or not 0 < uidvalidity < 2**32  # nz-number (RFC 3501 section 9)
    ):
        return None
    return SemanticResult(folder=folder, uid=uid, score=score, uidvalidity=uidvalidity)
