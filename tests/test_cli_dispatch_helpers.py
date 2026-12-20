"""Unit tests for decomposed CLI parser, dispatch table, and helper functions."""

from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path

import pytest

from urtlog import cli


def test_cli_ast_cyclomatic_complexity_budget() -> None:
    tree = ast.parse(Path(cli.__file__).read_text(encoding="utf-8"))
    complexities: dict[str, int] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            cc = 1
            for child in ast.walk(node):
                if isinstance(child, (ast.If, ast.While, ast.For, ast.AsyncFor, ast.ExceptHandler, ast.With, ast.AsyncWith, ast.IfExp)):
                    cc += 1
                elif isinstance(child, ast.BoolOp):
                    cc += len(child.values) - 1
                elif isinstance(child, ast.comprehension):
                    cc += 1 + len(child.ifs)
            complexities[node.name] = cc

    assert complexities["main"] <= 5
    assert complexities["_build_parser"] <= 5
    assert max(cc for name, cc in complexities.items() if name != "_run_registry_import") <= 10


def test_build_parser_matches_dispatch_table() -> None:
    parser = cli._build_parser()
    sub_action = next(action for action in parser._actions if isinstance(action, argparse._SubParsersAction))
    assert set(sub_action.choices.keys()) == {"registry-import"} | set(cli._STORE_COMMAND_HANDLERS.keys())


def test_cli_registry_import_dry_run_no_sources(capsys: pytest.CaptureFixture[str]) -> None:
    code = cli.main(["registry-import", "--dry-run", "--skip-catalog", "--no-default-poa-urls"])
    assert code == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert out["errors"] == ["No import sources selected"]


def test_cli_ingest_validation_and_evops_jsonl(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    state = tmp_path / "state"
    diag_file = tmp_path / "diag.json"
    diag_file.write_text('{"findings": []}', encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        cli.main(["--state", str(state), "ingest", "--advise-facts", "--source", "diagit", "--file", str(diag_file)])
    assert exc.value.code == 2

    evops_file = tmp_path / "evops.jsonl"
    evops_file.write_text('{"event_id": "e1", "uri": "proc://uribus/system/ping", "occurredAt": "2026-12-20T12:00:00Z"}\n', encoding="utf-8")
    assert cli.main(["--state", str(state), "ingest", "--source", "evops", "--file", str(evops_file)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["source"] == "evops"
    assert isinstance(report["inserted"], int)


def test_cli_append_query_verify_and_uribus_roundtrip(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    state = tmp_path / "state"
    dsl = "LOG URT(at=2026-12-20T12:00:00Z) URI(proc://uribus/system/ping) URN_IN(urn:test:in:1) URN_OUT(urn:test:out:1) STATUS(succeeded)"
    assert cli.main(["--state", str(state), "append-dsl", dsl]) == 0
    appended = json.loads(capsys.readouterr().out)
    assert appended["inserted"] is True

    assert cli.main(["--state", str(state), "query", "--limit", "5"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert len(rows) == 1

    assert cli.main(["--state", str(state), "verify-chain"]) == 0
    chain = json.loads(capsys.readouterr().out)
    assert chain["ok"] is True

    assert cli.main(["--state", str(state), "brief", "--window-seconds", "3600"]) == 0
    brief = json.loads(capsys.readouterr().out)
    assert isinstance(brief, dict)

    assert cli.main(["--state", str(state), "uribus", "status"]) == 0
    status_out = json.loads(capsys.readouterr().out)
    assert status_out["schema"] == "uritime.uribus.status/v1"
    assert "node" in status_out

    assert cli.main(["--state", str(state), "uribus", "call", "--uri", "proc://uribus/system/ping", "--args-json", '{"hello": "world"}']) == 0
    ping_out = json.loads(capsys.readouterr().out)
    assert ping_out["ok"] is True

    with pytest.raises(SystemExit) as exc:
        cli.main(["--state", str(state), "uribus", "call"])
    assert exc.value.code == 2
