"""Unit tests for decomposed load_dockuri_registry helper functions."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from urtlog.polyglot_catalog import (
    PolyglotUriCatalog,
    _build_dockuri_capability,
    _load_dockuri_json_operations,
    _load_dockuri_operations,
    _load_dockuri_sqlite_operations,
    _parse_dockuri_admission_owner,
    _parse_dockuri_advisory_permissions,
    _parse_dockuri_proposal_binding,
    _resolve_dockuri_entrypoint_and_lang,
)


def _write_sqlite_registry(db_path: Path, table: str, uri: str) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(f"CREATE TABLE {table} (uri TEXT, runtime TEXT, target TEXT)")
        conn.execute(
            f"INSERT INTO {table} (uri, runtime, target) VALUES (?, ?, ?)",
            (uri, "node", "svc:ok"),
        )
        conn.commit()
    finally:
        conn.close()


def test_load_sqlite_and_json_operations(tmp_path: Path) -> None:
    db_ops = tmp_path / "ops.sqlite"
    _write_sqlite_registry(db_ops, "operations", "proc://dockuri/ops/a")
    assert _load_dockuri_sqlite_operations(db_ops) == [
        {"uri": "proc://dockuri/ops/a", "runtime": "node", "target": "svc:ok"}
    ]

    db_procs = tmp_path / "procs.db"
    _write_sqlite_registry(db_procs, "procedures", "proc://dockuri/procs/b")
    assert _load_dockuri_operations(db_procs)[0]["uri"] == "proc://dockuri/procs/b"

    db_empty = tmp_path / "empty.sqlite3"
    conn = sqlite3.connect(db_empty)
    conn.execute("CREATE TABLE other (id INT)")
    conn.close()
    assert _load_dockuri_sqlite_operations(db_empty) == []

    json_list = tmp_path / "list.json"
    json_list.write_text(json.dumps([{"uri": "proc://dockuri/list/1"}, "ignore"]), encoding="utf-8")
    assert _load_dockuri_json_operations(json_list) == [{"uri": "proc://dockuri/list/1"}]

    json_dict = tmp_path / "dict.json"
    json_dict.write_text(
        json.dumps({"procedures": [{"uri": "proc://dockuri/dict/2"}, 42]}),
        encoding="utf-8",
    )
    assert _load_dockuri_operations(json_dict) == [{"uri": "proc://dockuri/dict/2"}]


def test_parse_advisory_permissions_and_proposal_binding() -> None:
    assert _parse_dockuri_advisory_permissions({}) is None
    assert _parse_dockuri_advisory_permissions({"advisory_permissions": ["team:a", "team:b"]}) == (
        "team:a",
        "team:b",
    )
    for bad in ("team:a", [], [""], [" team:a "], [123]):
        with pytest.raises(ValueError, match="advisory_permissions"):
            _parse_dockuri_advisory_permissions({"advisory_permissions": bad})

    assert _parse_dockuri_admission_owner({}) is None
    assert _parse_dockuri_admission_owner({"admission_owner": None}) is None
    assert _parse_dockuri_admission_owner({"admission_owner": "owner:alice"}) == "owner:alice"
    for bad_owner in ("", "   ", " owner:alice ", 123):
        with pytest.raises(ValueError, match="admission_owner"):
            _parse_dockuri_admission_owner({"admission_owner": bad_owner})

    assert _parse_dockuri_proposal_binding({}, None) == (False, None)
    assert _parse_dockuri_proposal_binding(
        {"proposal_only": True, "admission_owner": "owner:a"},
        ("m1",),
    ) == (True, "owner:a")

    with pytest.raises(ValueError, match="proposal_only must be a boolean"):
        _parse_dockuri_proposal_binding({"proposal_only": "yes"}, None)
    with pytest.raises(ValueError, match="require admission_owner"):
        _parse_dockuri_proposal_binding({"proposal_only": True}, None)
    with pytest.raises(ValueError, match="only valid for proposal_only"):
        _parse_dockuri_proposal_binding({"admission_owner": "owner:a"}, ("m1",))


def test_resolve_capability_and_load_dockuri_registry(tmp_path: Path) -> None:
    entry, lang = _resolve_dockuri_entrypoint_and_lang(
        {"script": "bin/run.sh", "language": "SHELL"},
        tmp_path,
    )
    assert entry == (tmp_path / "bin/run.sh").resolve()
    assert lang == "shell"

    entry_none, lang_fallback = _resolve_dockuri_entrypoint_and_lang({"runtime": "erlang"}, tmp_path)
    assert entry_none is None
    assert lang_fallback == "python"

    assert _build_dockuri_capability({"uri": "  "}, tmp_path) is None

    reg_path = tmp_path / "registry.json"
    reg_path.write_text(
        json.dumps(
            {
                "operations": [
                    {"uri": ""},
                    {
                        "uri": "proc://dockuri/test/op",
                        "entrypoint": "scripts/op.py",
                        "effects": ["read", "network"],
                        "version": "1.2.0",
                        "advisory_permissions": ["group:ops"],
                        "proposal_only": True,
                        "admission_owner": "owner:ops",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    catalog = PolyglotUriCatalog()
    assert catalog.load_dockuri_registry(reg_path) == 1
    cap = catalog.advisory_binding("proc://dockuri/test/op")
    assert cap is not None
    assert cap.proposal_only is True
    assert cap.admission_owner == "owner:ops"
    assert cap.advisory_permissions == ("group:ops",)
    assert cap.effects == ("read", "network")
    assert cap.version == "1.2.0"
