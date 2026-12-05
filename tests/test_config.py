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
        {"semantic": {"timeout_s": 0}},
        {"semantic": {"limit": -1}},
        {"semantic": {"enabled": "yes"}},
        {"proxy": {"max_connections": 1.5}},
        {"log_level": "LOUD"},
    ],
)
def test_invalid_config_rejected(data: object) -> None:
    with pytest.raises(ConfigError):
        parse_config(data)


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot read"):
        load_config(tmp_path / "nope.yaml")


def test_invalid_yaml(tmp_path: Path) -> None:
    p = tmp_path / "c.yaml"
    p.write_text("listen: [unclosed\n")
    with pytest.raises(ConfigError, match="invalid YAML"):
        load_config(p)


def test_main_check_config() -> None:
    assert main(["--config", str(EXAMPLE), "--check-config"]) == 0


def test_main_bad_config(tmp_path: Path) -> None:
    assert main(["--config", str(tmp_path / "missing.yaml")]) == 2
