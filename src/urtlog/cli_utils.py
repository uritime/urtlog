"""Small shared argparse helpers for URTLog command modules."""

from __future__ import annotations

from typing import Any, Callable


def add_configured_subparser(
    subparsers: Any,
    name: str,
    help_text: str,
    configure: Callable[[Any], Any],
) -> Any:
    """Register one subcommand and return its configured parser."""
    parser = subparsers.add_parser(name, help=help_text)
    return configure(parser)
