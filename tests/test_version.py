from __future__ import annotations

from importlib.metadata import version

from imap_semantic_proxy import __version__


def test_package_metadata_uses_the_module_version() -> None:
    """pyproject.toml reads its version from __init__.py, so /health and the wheel agree."""
    assert version("imap-semantic-proxy") == __version__
