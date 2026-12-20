"""Translate bounded read-only requests into inert URTLog CLI previews."""

from __future__ import annotations

import argparse
from importlib import import_module
import json
import re
import sys
from typing import Any

_INVALID_PREVIEW = "Invalid ApiFit query preview"
_SAFE_PATH = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./-]{0,127}")
_SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_SAFE_REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")


def _endpoint(
    op_id: str,
    title: str,
    template: str,
    pl: list[str],
    en: list[str],
    parameters: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "id": op_id,
        "service": "urtlog",
        "title": title,
        "protocol": "cli",
        "readOnly": True,
        "effects": ["read"],
        "requiresConfirmation": False,
        "cli": {
            "binary": "urtlog",
            "commandTemplate": template,
        },
        "parameters": parameters or [],
        "nlIntents": [
            {"lang": "pl", "phrases": pl},
            {"lang": "en", "phrases": en},
        ],
    }


def registry() -> dict[str, Any]:
    """Expose only read-only CLI endpoints conforming to `wellmanifest.api-registry/v1`."""
    return {
        "schema": "wellmanifest.api-registry/v1",
        "version": "1.0.0",
        "services": [{"id": "urtlog", "name": "URTLog", "protocol": "cli"}],
        "endpoints": [
            _endpoint(
                "urtlog.version",
                "version",
                "urtlog --version",
                ["pokaż wersję urtlog", "wersja urtlog"],
                ["show urtlog version", "urtlog version"],
            ),
            _endpoint(
                "urtlog.verify_chain",
                "verify-chain",
                "urtlog --state {state} verify-chain",
                ["zweryfikuj łańcuch urtlog w {state}"],
                ["verify urtlog chain in {state}"],
                parameters=[
                    {
                        "name": "state",
                        "location": "flag",
                        "type": "string",
                        "required": True,
                    },
                ],
            ),
            _endpoint(
                "urtlog.brief",
                "brief",
                "urtlog --state {state} brief --repo {repo}",
                ["pokaż skrót urtlog w {state} dla {repo}"],
                ["show urtlog brief in {state} for {repo}"],
                parameters=[
                    {
                        "name": "state",
                        "location": "flag",
                        "type": "string",
                        "required": True,
                    },
                    {
                        "name": "repo",
                        "location": "flag",
                        "type": "string",
                        "required": True,
                    },
                ],
            ),
            _endpoint(
                "urtlog.query",
                "query",
                "urtlog --state {state} query --source {source} --limit {limit}",
                ["odpytaj urtlog w {state} źródło {source} limit {limit}"],
                ["query urtlog in {state} source {source} limit {limit}"],
                parameters=[
                    {
                        "name": "state",
                        "location": "flag",
                        "type": "string",
                        "required": True,
                    },
                    {
                        "name": "source",
                        "location": "flag",
                        "type": "string",
                        "required": True,
                    },
                    {
                        "name": "limit",
                        "location": "flag",
                        "type": "integer",
                        "required": True,
                    },
                ],
            ),
        ],
    }


def _load_apifit_ask() -> Any:
    """Import optional `apifit.ask`, failing closed when the package is absent."""
    try:
        return import_module("apifit.ask")
    except ModuleNotFoundError as exc:
        if exc.name not in ("apifit", "apifit.ask"):
            raise
        raise ValueError(
            "ask requires the optional ApiFit wheel (tests/apifit/requirements.txt)"
        ) from exc


def _is_safe_path(value: Any) -> bool:
    return (
        isinstance(value, str)
        and bool(_SAFE_PATH.fullmatch(value))
        and ".." not in value.split("/")
        and not value.startswith(("/", "-"))
    )


def _is_safe_name(value: Any) -> bool:
    return isinstance(value, str) and bool(_SAFE_NAME.fullmatch(value))


def _is_safe_repo(value: Any) -> bool:
    return isinstance(value, str) and bool(_SAFE_REPO.fullmatch(value))


def _validate_verify_chain(argv: list[Any]) -> list[str]:
    if (
        len(argv) != 4
        or argv[:2] != ["urtlog", "--state"]
        or not _is_safe_path(argv[2])
        or argv[3] != "verify-chain"
    ):
        raise ValueError(_INVALID_PREVIEW)
    return [str(part) for part in argv]


def _validate_brief(argv: list[Any]) -> list[str]:
    if (
        len(argv) != 6
        or argv[:2] != ["urtlog", "--state"]
        or not _is_safe_path(argv[2])
        or argv[3:5] != ["brief", "--repo"]
        or not _is_safe_repo(argv[5])
    ):
        raise ValueError(_INVALID_PREVIEW)
    return [str(part) for part in argv]


def _validate_query(argv: list[Any]) -> list[str]:
    if (
        len(argv) != 8
        or argv[:2] != ["urtlog", "--state"]
        or not _is_safe_path(argv[2])
        or argv[3:5] != ["query", "--source"]
        or not _is_safe_name(argv[5])
        or argv[6] != "--limit"
        or not isinstance(argv[7], str)
        or not argv[7].isdigit()
        or not 1 <= int(argv[7]) <= 1000
    ):
        raise ValueError(_INVALID_PREVIEW)
    return [str(part) for part in argv]


def _validate_argv(operation: str, argv: Any) -> list[str]:
    if not isinstance(argv, list):
        raise ValueError(_INVALID_PREVIEW)
    if operation == "urtlog.version":
        if argv != ["urtlog", "--version"]:
            raise ValueError(_INVALID_PREVIEW)
        return list(argv)
    validators = {
        "urtlog.verify_chain": _validate_verify_chain,
        "urtlog.brief": _validate_brief,
        "urtlog.query": _validate_query,
    }
    validator = validators.get(operation)
    if validator is None:
        raise ValueError(_INVALID_PREVIEW)
    return validator(argv)


def preview(prompt: str) -> dict[str, Any]:
    """Compile a Polish or English read-only request into an inert preview without executing it."""
    api = _load_apifit_ask()
    result = api.ask(prompt, registry())
    if (
        not isinstance(result, dict)
        or result.get("schema") != "apifit/ask/v1"
        or result.get("executed") is not False
    ):
        raise ValueError(_INVALID_PREVIEW)
    operation = result.get("operation")
    if not isinstance(operation, str):
        raise ValueError(_INVALID_PREVIEW)
    argv = _validate_argv(operation, result.get("argv"))
    return {
        "schema": "urtlog.ask/v1",
        "operation": operation,
        "argv": argv,
        "executed": False,
    }


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint printing a single inert `urtlog.ask/v1` JSON preview."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prompt", help="e.g. 'show urtlog version' or 'pokaż wersję urtlog'")
    try:
        result = preview(parser.parse_args(argv).prompt)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
