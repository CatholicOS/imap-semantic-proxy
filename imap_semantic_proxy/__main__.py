"""Command-line entry point: ``python -m imap_semantic_proxy``."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from collections.abc import Sequence

from imap_semantic_proxy.config import Config, ConfigError, load_config
from imap_semantic_proxy.monitoring.logs import JsonFormatter
from imap_semantic_proxy.proxy.server import run

logger = logging.getLogger("imap_semantic_proxy")

DEFAULT_CONFIG_PATH = "config/config.yaml"


def build_arg_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser.

    Returns:
        The configured parser.
    """
    parser = argparse.ArgumentParser(
        prog="imap-semantic-proxy",
        description="Transparent IMAP proxy with semantic SEARCH interception.",
    )
    parser.add_argument(
        "-c",
        "--config",
        default=DEFAULT_CONFIG_PATH,
        help=f"path to the YAML config file (default: {DEFAULT_CONFIG_PATH})",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="validate the configuration and exit",
    )
    return parser


def configure_logging(config: Config) -> None:
    """Configure stdlib logging to stderr at the configured level and format.

    Args:
        config: The loaded configuration.
    """
    handler = logging.StreamHandler(sys.stderr)
    if config.log_format == "json":
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logging.basicConfig(level=config.log_level, handlers=[handler])
    if config.log_level != "DEBUG":
        # httpx logs every request at INFO; one line per search is noise in production.
        logging.getLogger("httpx").setLevel(logging.WARNING)


def main(argv: Sequence[str] | None = None) -> int:
    """Load the configuration and run the proxy.

    Args:
        argv: Command-line arguments (defaults to ``sys.argv[1:]``).

    Returns:
        The process exit status.
    """
    args = build_arg_parser().parse_args(argv)
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        sys.stderr.write(f"imap-semantic-proxy: {exc}\n")
        return 2
    configure_logging(config)
    if args.check_config:
        logger.info("configuration OK: %s", args.config)
        return 0
    try:
        asyncio.run(run(config))
    except OSError as exc:
        logger.error("cannot start proxy: %s", exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
