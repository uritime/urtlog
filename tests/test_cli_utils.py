from __future__ import annotations

import argparse

from urtlog.cli_utils import add_configured_subparser


def test_add_configured_subparser_returns_configured_parser():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command")
    seen = {}

    def configure(child):
        child.add_argument("--flag", action="store_true")
        seen["parser"] = child
        return child

    result = add_configured_subparser(sub, "demo", "demo command", configure)
    assert result is seen["parser"]
    assert parser.parse_args(["demo", "--flag"]).command == "demo"
