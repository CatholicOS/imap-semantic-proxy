"""In-process metrics, rendered in the Prometheus text exposition format.

Counters only ever grow; rates (searches per minute, API error rate) and quantiles (p99
latency, from the histogram) are computed by Prometheus from successive scrapes.
"""

from __future__ import annotations

import bisect
import time
from collections import Counter
from collections.abc import Callable

__all__ = ["API_OUTCOMES", "LATENCY_BUCKETS", "Metrics"]

API_OUTCOMES = ("ok", "error", "timeout")

# Upper bounds, in seconds, of the semantic API latency histogram buckets.
LATENCY_BUCKETS = (0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)

_PREFIX = "imap_semantic_proxy_"


class Metrics:
    """Counters and gauges for one proxy process.

    Attributes:
        start_time: Unix time the process started collecting metrics.
        active_connections: Returns the number of client sessions being served now.
    """

    start_time: float
    active_connections: Callable[[], int]

    def __init__(self) -> None:
        self.start_time = time.time()
        self.active_connections = lambda: 0
        self._connections = 0
        self._rejected = 0
        self._searches: Counter[tuple[str, str]] = Counter()
        # Every outcome is exported from the start, so ratios over them are 0, not empty.
        self._api_requests: Counter[str] = Counter(dict.fromkeys(API_OUTCOMES, 0))
        self._latency_counts = [0] * (len(LATENCY_BUCKETS) + 1)  # the last is +Inf
        self._latency_sum = 0.0
        self._bytes_in = 0
        self._bytes_out = 0

    def connection_opened(self) -> None:
        """Count an accepted client session."""
        self._connections += 1

    def connection_rejected(self) -> None:
        """Count a client connection refused at the connection limit."""
        self._rejected += 1

    def search(self, path: str, reason: str = "") -> None:
        """Count a ``SEARCH`` command handled by the interception path.

        Args:
            path: ``semantic`` (answered by the API), ``fallback`` (a ``~`` search sent to
                Dovecot as keywords) or ``passthrough`` (no ``~``, forwarded unchanged).
            reason: Why a ``fallback`` happened, such as ``api_error``; empty otherwise.
        """
        self._searches[(path, reason)] += 1

    def api_request(self, outcome: str, seconds: float) -> None:
        """Record one semantic API search request.

        Args:
            outcome: ``ok``, ``error`` or ``timeout``.
            seconds: How long the request took.
        """
        self._api_requests[outcome] += 1
        self._latency_counts[bisect.bisect_left(LATENCY_BUCKETS, seconds)] += 1
        self._latency_sum += seconds

    def add_bytes(self, *, inbound: int = 0, outbound: int = 0) -> None:
        """Count relayed bytes: ``inbound`` from clients, ``outbound`` to clients."""
        self._bytes_in += inbound
        self._bytes_out += outbound

    def render(self) -> str:
        """Render every metric in the Prometheus text exposition format (version 0.0.4).

        Returns:
            The exposition text, ending in a newline.
        """
        lines: list[str] = []

        def metric(name: str, kind: str, doc: str, samples: list[tuple[str, float]]) -> None:
            lines.append(f"# HELP {_PREFIX}{name} {doc}")
            lines.append(f"# TYPE {_PREFIX}{name} {kind}")
            lines.extend(f"{_PREFIX}{name}{labels} {_number(v)}" for labels, v in samples)

        metric(
            "start_time_seconds", "gauge", "Unix time the proxy started.", [("", self.start_time)]
        )
        metric(
            "connections_active",
            "gauge",
            "Client sessions being served.",
            [("", self.active_connections())],
        )
        metric(
            "connections_total", "counter", "Client sessions accepted.", [("", self._connections)]
        )
        metric(
            "connections_rejected_total",
            "counter",
            "Client connections refused at the connection limit.",
            [("", self._rejected)],
        )
        metric(
            "searches_total",
            "counter",
            "SEARCH commands by how they were answered.",
            [
                (_labels(path=path, reason=reason), n)
                for (path, reason), n in sorted(self._searches.items())
            ],
        )
        metric(
            "semantic_api_requests_total",
            "counter",
            "Semantic API search requests by outcome.",
            [(_labels(outcome=o), n) for o, n in sorted(self._api_requests.items())],
        )
        buckets: list[tuple[str, float]] = []
        cumulative = 0
        for bound, count in zip((*LATENCY_BUCKETS, None), self._latency_counts, strict=True):
            cumulative += count
            le = "+Inf" if bound is None else _number(bound)
            buckets.append((_labels(le=le), cumulative))
        name = "semantic_api_latency_seconds"
        lines.append(f"# HELP {_PREFIX}{name} Semantic API search request latency.")
        lines.append(f"# TYPE {_PREFIX}{name} histogram")
        lines.extend(f"{_PREFIX}{name}_bucket{labels} {v}" for labels, v in buckets)
        lines.append(f"{_PREFIX}{name}_sum {_number(self._latency_sum)}")
        lines.append(f"{_PREFIX}{name}_count {cumulative}")
        metric(
            "bytes_received_total",
            "counter",
            "Bytes received from clients.",
            [("", self._bytes_in)],
        )
        metric("bytes_sent_total", "counter", "Bytes sent to clients.", [("", self._bytes_out)])
        return "\n".join(lines) + "\n"


def _labels(**labels: str) -> str:
    pairs = ",".join(f'{k}="{_escape(v)}"' for k, v in labels.items() if v)
    return "{" + pairs + "}" if pairs else ""


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _number(value: float) -> str:
    if isinstance(value, int) or float(value).is_integer():
        return str(int(value))
    return repr(float(value))
