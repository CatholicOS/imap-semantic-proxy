"""Load and validate the proxy's YAML configuration file.

The configuration is parsed into a tree of frozen dataclasses so the rest of the code base
can rely on typed, already-validated values. Unknown keys are rejected to catch typos early.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

__all__ = [
    "Config",
    "ConfigError",
    "ListenConfig",
    "ProxyConfig",
    "SemanticConfig",
    "TLSConfig",
    "UpstreamConfig",
    "load_config",
    "parse_config",
]


class ConfigError(ValueError):
    """Raised when the configuration file is missing, malformed or invalid."""


@dataclass(frozen=True)
class TLSConfig:
    """Client-facing TLS settings.

    Attributes:
        cert: Path to the PEM certificate chain, or ``None`` to listen in plain text.
        key: Path to the PEM private key, or ``None`` to listen in plain text.
        starttls: Listen in plain text and let clients upgrade with ``STARTTLS`` (typically on
            port 143) instead of implicit TLS from the first byte (port 993).
    """

    cert: Path | None = None
    key: Path | None = None
    starttls: bool = False

    @property
    def enabled(self) -> bool:
        """Whether a certificate and key are configured."""
        return self.cert is not None and self.key is not None


@dataclass(frozen=True)
class ListenConfig:
    """Where the proxy accepts client connections.

    Attributes:
        host: Interface address to bind.
        port: TCP port to bind.
        tls: Client-facing TLS settings.
    """

    host: str = "0.0.0.0"
    port: int = 993
    tls: TLSConfig = field(default_factory=TLSConfig)


@dataclass(frozen=True)
class UpstreamConfig:
    """The Dovecot server that receives forwarded traffic.

    Attributes:
        host: Upstream host name or address.
        port: Upstream TCP port.
        tls: Connect to upstream with implicit TLS (default: plain TCP, for loopback).
        tls_verify: Verify the upstream certificate and host name when ``tls`` is on.
        ca_file: CA bundle used to verify upstream, instead of the system store.
        server_hostname: Name to verify and send as SNI; defaults to ``host``.
    """

    host: str = "127.0.0.1"
    port: int = 10143
    tls: bool = False
    tls_verify: bool = True
    ca_file: Path | None = None
    server_hostname: str | None = None


@dataclass(frozen=True)
class SemanticConfig:
    """The semantic search API.

    Attributes:
        url: Base URL of the API, e.g. ``http://127.0.0.1:8095``.
        token: Bearer token sent in the ``Authorization`` header.
        timeout_s: Per-request timeout in seconds.
        limit: Maximum number of results requested per search.
        enabled: Whether ``~`` searches are intercepted at all.
    """

    url: str = "http://127.0.0.1:8095"
    token: str = ""
    timeout_s: float = 5.0
    limit: int = 50
    enabled: bool = True


@dataclass(frozen=True)
class ProxyConfig:
    """Connection management limits.

    Attributes:
        connection_timeout_s: Timeout for connecting to upstream and for TLS handshakes.
        idle_timeout_s: Close a session after this many seconds without traffic.
        max_connections: Maximum concurrent client connections.
    """

    connection_timeout_s: float = 30.0
    idle_timeout_s: float = 1800.0
    max_connections: int = 500


@dataclass(frozen=True)
class Config:
    """Complete proxy configuration.

    Attributes:
        listen: Client-facing listener settings.
        upstream: Upstream Dovecot settings.
        semantic: Semantic search API settings.
        proxy: Connection management limits.
        log_level: Logging level name for the root logger.
    """

    listen: ListenConfig = field(default_factory=ListenConfig)
    upstream: UpstreamConfig = field(default_factory=UpstreamConfig)
    semantic: SemanticConfig = field(default_factory=SemanticConfig)
    proxy: ProxyConfig = field(default_factory=ProxyConfig)
    log_level: str = "INFO"


_LOG_LEVELS = {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"}


class _NoDuplicateLoader(yaml.SafeLoader):
    """YAML loader that raises on duplicate mapping keys.

    ``yaml.safe_load`` silently keeps the last value for a repeated key.  A second
    ``listen.tls`` block with no ``cert`` or ``key`` would therefore clear TLS silently.
    This loader rejects such documents with a descriptive error.
    """

    def construct_mapping(  # type: ignore[override]
        self, node: yaml.MappingNode, deep: bool = False
    ) -> dict:
        # Scan for duplicate keys BEFORE flattening so that YAML merge-key (<<) overrides
        # do not trigger a false duplicate.  Skip merge-key nodes themselves during the scan;
        # the keys they inject are only visible after flatten_mapping expands them.
        seen: set[object] = set()
        for key_node, value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                # Also scan merge operands for duplicate keys before flatten_mapping
                # expands them.  A merge operand can be a single mapping or a sequence
                # of mappings; check each one independently.
                operands = (
                    value_node.value if isinstance(value_node, yaml.SequenceNode) else [value_node]
                )
                for operand in operands:
                    if isinstance(operand, yaml.MappingNode):
                        op_seen: set[object] = set()
                        for op_key_node, _ in operand.value:
                            op_key = self.construct_object(op_key_node, deep=deep)
                            if op_key in op_seen:
                                raise yaml.constructor.ConstructorError(
                                    "while constructing a mapping",
                                    operand.start_mark,
                                    f"found duplicate key {op_key!r} in merge operand",
                                    op_key_node.start_mark,
                                )
                            op_seen.add(op_key)
                continue
            key = self.construct_object(key_node, deep=deep)
            if key in seen:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"found duplicate key {key!r}",
                    key_node.start_mark,
                )
            seen.add(key)
        self.flatten_mapping(node)
        return super().construct_mapping(node, deep=deep)


def load_config(path: str | Path) -> Config:
    """Read and validate a YAML configuration file.

    Args:
        path: Path to the YAML file.

    Returns:
        The validated configuration.

    Raises:
        ConfigError: If the file cannot be read, is not valid YAML, or fails validation.
    """
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"config file {p} is not valid UTF-8: {exc}") from exc
    except OSError as exc:
        raise ConfigError(f"cannot read config file {p}: {exc}") from exc
    try:
        data = yaml.load(text, Loader=_NoDuplicateLoader)
    except yaml.YAMLError as exc:
        # Report only the problem description and its position; never include source
        # snippets or token values, which may contain secrets.
        problem = getattr(exc, "problem", None) or "YAML parse error"
        mark = getattr(exc, "problem_mark", None)
        location = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        raise ConfigError(f"invalid YAML in {p}: {problem}{location}") from exc
    return parse_config(data if data is not None else {})


def parse_config(data: Any) -> Config:
    """Validate an already-parsed configuration mapping.

    Args:
        data: The mapping produced by parsing the YAML document.

    Returns:
        The validated configuration.

    Raises:
        ConfigError: If a value has the wrong type or range, or an unknown key is present.
    """
    root = _mapping(data, "config")
    _reject_unknown(root, {"listen", "upstream", "semantic", "proxy", "log_level"}, "config")

    listen_raw = _mapping(root.get("listen", {}), "listen")
    _reject_unknown(listen_raw, {"host", "port", "tls"}, "listen")
    tls_raw = _mapping(listen_raw.get("tls", {}), "listen.tls")
    _reject_unknown(tls_raw, {"cert", "key", "starttls"}, "listen.tls")
    cert = _opt_path(tls_raw.get("cert"), "listen.tls.cert")
    key = _opt_path(tls_raw.get("key"), "listen.tls.key")
    if (cert is None) != (key is None):
        raise ConfigError("listen.tls.cert and listen.tls.key must be set together")
    starttls = _bool(tls_raw.get("starttls", TLSConfig.starttls), "listen.tls.starttls")
    if starttls and cert is None:
        raise ConfigError("listen.tls.starttls requires listen.tls.cert and listen.tls.key")
    listen = ListenConfig(
        host=_str(listen_raw.get("host", ListenConfig.host), "listen.host"),
        port=_port(listen_raw.get("port", ListenConfig.port), "listen.port"),
        tls=TLSConfig(cert=cert, key=key, starttls=starttls),
    )

    up_raw = _mapping(root.get("upstream", {}), "upstream")
    _reject_unknown(
        up_raw, {"host", "port", "tls", "tls_verify", "ca_file", "server_hostname"}, "upstream"
    )
    server_hostname = up_raw.get("server_hostname")
    upstream = UpstreamConfig(
        host=_str(up_raw.get("host", UpstreamConfig.host), "upstream.host"),
        port=_port(up_raw.get("port", UpstreamConfig.port), "upstream.port"),
        tls=_bool(up_raw.get("tls", UpstreamConfig.tls), "upstream.tls"),
        tls_verify=_bool(
            up_raw.get("tls_verify", UpstreamConfig.tls_verify), "upstream.tls_verify"
        ),
        ca_file=_opt_path(up_raw.get("ca_file"), "upstream.ca_file"),
        server_hostname=(
            None if server_hostname is None else _str(server_hostname, "upstream.server_hostname")
        ),
    )

    sem_raw = _mapping(root.get("semantic", {}), "semantic")
    _reject_unknown(sem_raw, {"url", "token", "timeout_s", "limit", "enabled"}, "semantic")
    url = _str(sem_raw.get("url", SemanticConfig.url), "semantic.url")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise ConfigError("semantic.url must not contain control characters")
    try:
        _parsed = urlparse(url)
        _ = _parsed.port  # accessing .port raises ValueError for an out-of-range port
    except ValueError as exc:
        raise ConfigError(f"semantic.url has an invalid port: {exc}") from exc
    if _parsed.scheme not in ("http", "https"):
        raise ConfigError("semantic.url must start with http:// or https://")
    if not _parsed.hostname:
        raise ConfigError("semantic.url must have a valid hostname")
    semantic = SemanticConfig(
        url=url.rstrip("/"),
        token=_str(sem_raw.get("token", SemanticConfig.token), "semantic.token", allow_empty=True),
        timeout_s=_positive(
            sem_raw.get("timeout_s", SemanticConfig.timeout_s), "semantic.timeout_s"
        ),
        limit=_positive_int(sem_raw.get("limit", SemanticConfig.limit), "semantic.limit"),
        enabled=_bool(sem_raw.get("enabled", SemanticConfig.enabled), "semantic.enabled"),
    )

    px_raw = _mapping(root.get("proxy", {}), "proxy")
    _reject_unknown(px_raw, {"connection_timeout_s", "idle_timeout_s", "max_connections"}, "proxy")
    proxy = ProxyConfig(
        connection_timeout_s=_positive(
            px_raw.get("connection_timeout_s", ProxyConfig.connection_timeout_s),
            "proxy.connection_timeout_s",
        ),
        idle_timeout_s=_positive(
            px_raw.get("idle_timeout_s", ProxyConfig.idle_timeout_s), "proxy.idle_timeout_s"
        ),
        max_connections=_positive_int(
            px_raw.get("max_connections", ProxyConfig.max_connections), "proxy.max_connections"
        ),
    )

    log_level = _str(root.get("log_level", Config.log_level), "log_level").upper()
    if log_level not in _LOG_LEVELS:
        raise ConfigError(f"log_level must be one of {sorted(_LOG_LEVELS)}")

    return Config(
        listen=listen, upstream=upstream, semantic=semantic, proxy=proxy, log_level=log_level
    )


def _mapping(value: Any, name: str) -> Mapping[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ConfigError(f"{name} must be a mapping")
    return value


def _reject_unknown(section: Mapping[str, Any], allowed: set[str], name: str) -> None:
    unknown = set(section) - allowed
    if unknown:
        raise ConfigError(f"unknown key(s) in {name}: {', '.join(sorted(map(str, unknown)))}")


def _str(value: Any, name: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not allow_empty and not value):
        raise ConfigError(f"{name} must be a non-empty string")
    return value


def _opt_path(value: Any, name: str) -> Path | None:
    if value is None or value == "":
        return None
    return Path(_str(value, name))


def _bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{name} must be true or false")
    return value


def _port(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 65535:
        raise ConfigError(f"{name} must be an integer between 0 and 65535")
    return value


def _positive(value: Any, name: str) -> float:
    """Return *value* as a positive finite float, or raise ``ConfigError``."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ConfigError(f"{name} must be a positive number")
    if isinstance(value, float) and not math.isfinite(value):
        raise ConfigError(f"{name} must be a positive number")
    if value <= 0:
        raise ConfigError(f"{name} must be a positive number")
    try:
        return float(value)
    except OverflowError:
        raise ConfigError(f"{name} value is too large to represent as a timeout") from None


def _positive_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ConfigError(f"{name} must be a positive integer")
    return value
