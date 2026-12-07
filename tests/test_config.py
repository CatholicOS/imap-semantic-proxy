from __future__ import annotations

from pathlib import Path

import pytest

from imap_semantic_proxy.__main__ import main
from imap_semantic_proxy.config import Config, ConfigError, load_config, parse_config

EXAMPLE = Path(__file__).resolve().parent.parent / "config" / "config.example.yaml"


def test_example_config_loads() -> None:
    config = load_config(EXAMPLE)
    assert config.listen.port == 993
    assert config.listen.tls.enabled
    assert config.upstream.host == "127.0.0.1"
    assert config.upstream.port == 10143
    assert config.semantic.url == "http://127.0.0.1:8095"
    assert config.semantic.token == "changeme"
    assert config.semantic.timeout_s == 5.0
    assert config.proxy.max_connections == 500
    assert config.monitoring.enabled
    assert (config.monitoring.host, config.monitoring.port) == ("127.0.0.1", 8097)
    assert config.log_format == "text"


def test_empty_config_uses_defaults() -> None:
    assert parse_config({}) == Config()


def test_url_trailing_slash_stripped() -> None:
    config = parse_config({"semantic": {"url": "http://localhost:8095/"}})
    assert config.semantic.url == "http://localhost:8095"


@pytest.mark.parametrize(
    "data",
    [
        [],
        {"bogus": 1},
        {"listen": {"port": 70000}},
        {"listen": {"port": True}},
        {"listen": {"tls": {"cert": "/a.pem"}}},
        {"upstream": {"host": ""}},
        {"semantic": {"url": "ftp://x"}},
        {"semantic": {"url": "http://"}},
        {"semantic": {"timeout_s": 0}},
        {"semantic": {"limit": -1}},
        {"semantic": {"enabled": "yes"}},
        {"proxy": {"max_connections": 1.5}},
        {"log_level": "LOUD"},
        {"log_format": "xml"},
        {"monitoring": {"port": 70000}},
        {"monitoring": {"enabled": 1}},
        {"monitoring": {"path": "/x"}},
    ],
)
def test_invalid_config_rejected(data: object) -> None:
    with pytest.raises(ConfigError):
        parse_config(data)


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot read"):
        load_config(tmp_path / "nope.yaml")


def test_invalid_utf8(tmp_path: Path) -> None:
    p = tmp_path / "bad_utf8.yaml"
    p.write_bytes(b"listen:\n  host: \xff\n")
    with pytest.raises(ConfigError, match="not valid UTF-8"):
        load_config(p)


def test_invalid_yaml(tmp_path: Path) -> None:
    p = tmp_path / "c.yaml"
    p.write_text("listen: [unclosed\n")
    with pytest.raises(ConfigError, match="invalid YAML"):
        load_config(p)


def test_yaml_error_does_not_leak_token(tmp_path: Path) -> None:
    """YAML parse errors must not expose source content (e.g. token values)."""
    secret = "super_secret_token_value_xyz"
    p = tmp_path / "leaky.yaml"
    p.write_text(f"semantic:\n  token: {secret}: bad_yaml\n")
    with pytest.raises(ConfigError, match="invalid YAML") as exc_info:
        load_config(p)
    assert secret not in str(exc_info.value)


def test_url_no_hostname_rejected() -> None:
    with pytest.raises(ConfigError, match="hostname"):
        parse_config({"semantic": {"url": "http://"}})


def test_url_valid_authority_accepted() -> None:
    config = parse_config({"semantic": {"url": "http://localhost:8095/"}})
    assert config.semantic.url == "http://localhost:8095"


def test_timeout_nan_rejected() -> None:
    import math

    with pytest.raises(ConfigError, match="positive number"):
        parse_config({"semantic": {"timeout_s": math.nan}})


def test_timeout_inf_rejected() -> None:
    import math

    with pytest.raises(ConfigError, match="positive number"):
        parse_config({"semantic": {"timeout_s": math.inf}})


def test_timeout_overflow_rejected() -> None:
    # 10**400 is a valid Python int that overflows to float infinity.
    with pytest.raises(ConfigError):
        parse_config({"semantic": {"timeout_s": 10**400}})


def test_url_control_char_rejected() -> None:
    """semantic.url with a control character must be rejected before urlparse normalises it."""
    # urlparse strips \n, \r, \t before splitting — a URL like "http:\n//host" would
    # otherwise pass scheme and hostname checks while storing the original newline.
    with pytest.raises(ConfigError, match="control characters"):
        parse_config({"semantic": {"url": "http:\n//localhost:8095"}})


@pytest.mark.parametrize(
    "url",
    [
        "http://\x00host:8095",  # NUL (< 0x20)
        "http://host:8095\x7f",  # DEL (== 0x7F)
        "http:\r\n//host:8095",  # CR+LF
        "http:\t//host:8095",  # TAB (0x09, < 0x20)
    ],
)
def test_url_various_control_chars_rejected(url: str) -> None:
    with pytest.raises(ConfigError, match="control characters"):
        parse_config({"semantic": {"url": url}})


def test_duplicate_yaml_key_rejected(tmp_path: Path) -> None:
    """Duplicate YAML keys must be rejected (last-wins would silently disable TLS)."""
    p = tmp_path / "dup.yaml"
    p.write_text(
        "listen:\n"
        "  tls:\n"
        "    cert: /a.pem\n"
        "    key: /a.pem\n"
        "    cert: null\n"  # duplicate key — would clear TLS if accepted
    )
    with pytest.raises(ConfigError, match="invalid YAML"):
        load_config(p)


def test_duplicate_key_in_merge_operand_rejected(tmp_path: Path) -> None:
    """Duplicate keys inside a YAML inline merge operand must also be rejected.

    The ``<<`` merge-key is skipped during the duplicate scan, but the mapping it
    points to can itself contain repeated keys.  With a naive scan those inner
    duplicates are invisible until ``flatten_mapping`` expands them, which silently
    keeps only the last value.  A YAML like::

        listen:
          <<:
            tls: {cert: /a.pem, key: /a.pem}
            tls: {}

    would clear TLS settings without raising an error.
    """
    p = tmp_path / "merge_dup.yaml"
    p.write_text(
        "listen:\n"
        "  <<:\n"
        "    tls: {cert: /a.pem, key: /a.pem}\n"
        "    tls: {}\n"  # duplicate key inside the merge operand
    )
    with pytest.raises(ConfigError, match="invalid YAML"):
        load_config(p)


def test_duplicate_key_in_nested_merge_operand_rejected(tmp_path: Path) -> None:
    """A duplicate inside a merge operand nested in another operand is still found."""
    p = tmp_path / "nested_merge_dup.yaml"
    p.write_text("listen:\n  <<:\n    <<: {host: a, host: b}\n")
    with pytest.raises(ConfigError, match="duplicate key 'host'"):
        load_config(p)


def test_repeated_merge_key_rejected(tmp_path: Path) -> None:
    """Two ``<<`` entries in one mapping are a duplicate key, like any other.

    Otherwise a second merge could silently replace a merged ``tls`` block (with a
    certificate and key) by an empty one, which the schema accepts as a plain listener.
    """
    p = tmp_path / "repeated_merge.yaml"
    p.write_text(
        "listen:\n"
        "  <<: {tls: {cert: /a.pem, key: /a.pem}}\n"
        "  <<: {tls: {}}\n"  # second merge key in the same mapping
    )
    with pytest.raises(ConfigError, match="duplicate merge key"):
        load_config(p)


@pytest.mark.parametrize(
    "text",
    [
        # Overriding a merged key is the point of merge keys, not a duplicate.
        "x-base: &b {host: a}\nlisten:\n  <<: *b\n  host: b\n",
        # A merge key inside an inline operand must not be constructed as a key.
        "x-base: &b {port: 1}\nlisten:\n  <<: {<<: *b, host: b}\n",
        # Merging an anchored mapping that itself overrides a merged key: PyYAML flattens
        # that node in place, so it must not be re-scanned afterwards as a duplicate.
        "x-a: &a {host: a}\nx-b: &b {<<: *a, host: b}\nlisten:\n  <<: *b\n",
        # A sequence of merge operands.
        "x-a: &a {host: a}\nx-b: &b {port: 1}\nlisten: {<<: [*a, *b], host: c}\n",
    ],
)
def test_merge_keys_without_duplicates_accepted(tmp_path: Path, text: str) -> None:
    """Negative control: valid merge-key documents must load without a duplicate error."""
    import yaml

    from imap_semantic_proxy.config.loader import _NoDuplicateLoader

    assert yaml.load(text, Loader=_NoDuplicateLoader)["listen"]


def test_non_finite_timeout_rejected() -> None:
    """Non-finite timeout values (inf, nan) must be rejected."""
    import math

    with pytest.raises(ConfigError):
        parse_config({"semantic": {"timeout_s": float("inf")}})
    with pytest.raises(ConfigError):
        parse_config({"proxy": {"idle_timeout_s": float("nan")}})
    # Finite positive values must still be accepted.
    cfg = parse_config({"semantic": {"timeout_s": 1e10}})
    assert math.isfinite(cfg.semantic.timeout_s)


def test_main_check_config() -> None:
    assert main(["--config", str(EXAMPLE), "--check-config"]) == 0


def test_main_bad_config(tmp_path: Path) -> None:
    assert main(["--config", str(tmp_path / "missing.yaml")]) == 2


def test_monitoring_and_log_format() -> None:
    config = parse_config(
        {"monitoring": {"enabled": False, "host": "::1", "port": 9100}, "log_format": "JSON"}
    )
    assert not config.monitoring.enabled
    assert (config.monitoring.host, config.monitoring.port) == ("::1", 9100)
    assert config.log_format == "json"


def test_forward_client_ip_and_listen_all() -> None:
    config = parse_config({"listen": {"host": "*"}, "upstream": {"forward_client_ip": True}})
    assert config.listen.host == "*"
    assert config.upstream.forward_client_ip
    assert not parse_config({}).upstream.forward_client_ip
    with pytest.raises(ConfigError):
        parse_config({"upstream": {"forward_client_ip": "yes"}})


def test_production_template_renders_valid_config(tmp_path: Path) -> None:
    template = EXAMPLE.parent.parent / "deploy" / "config" / "config.yaml.in"
    rendered = tmp_path / "config.yaml"
    rendered.write_text(template.read_text().replace("@API_TOKEN@", "s3cret"))
    config = load_config(rendered)
    assert (config.listen.host, config.listen.port) == ("*", 993)
    assert config.listen.tls.enabled and not config.listen.tls.starttls
    assert config.listen.tls.sni_dir == Path("/etc/imap-semantic-proxy/tls/sni")
    assert (config.upstream.host, config.upstream.port) == ("127.0.0.1", 10143)
    assert config.upstream.forward_client_ip
    assert config.semantic.token == "s3cret"
    assert (config.monitoring.host, config.monitoring.port) == ("127.0.0.1", 8097)
    assert config.log_format == "json"
