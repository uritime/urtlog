"""Contract tests for the SQLite connection audit (ticket-184)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from urtlog.sqlite_audit import (
    SCHEMA,
    SqliteAuditError,
    audit_source,
    audit_tree,
    main,
    statement_kind,
)

FIXTURE = '''
import sqlite3


class Store:
    def __init__(self, path):
        self.conn = sqlite3.connect(path)

    def shared_read(self, key):
        return self.conn.execute("SELECT record_json FROM events WHERE event_id = ?", (key,)).fetchone()

    def shared_write(self, key):
        self.conn.execute("INSERT INTO events (event_id) VALUES (?)", (key,))
        self.conn.execute("COMMIT")

    def shared_pragma(self):
        self.conn.execute("PRAGMA busy_timeout=10000")

    def independent_read(self, path, key):
        reader = sqlite3.connect(path)
        return reader.execute("SELECT 1").fetchone()

    def dynamic(self, sql):
        return self.conn.execute(sql)
'''


@pytest.fixture()
def tree(tmp_path: Path) -> Path:
    root = tmp_path / "src"
    root.mkdir()
    (root / "store.py").write_text(FIXTURE, encoding="utf-8")
    return root


def test_statement_kind_classifies_sql_head() -> None:
    assert statement_kind("SELECT 1") == "read"
    assert statement_kind("  with x as (select 1) select * from x") == "read"
    assert statement_kind("INSERT INTO t VALUES (1)") == "write"
    assert statement_kind("PRAGMA busy_timeout=10000") == "pragma"
    assert statement_kind(None) == "unknown"
    assert statement_kind("   ") == "unknown"
    assert statement_kind("EXPLAIN SELECT 1") == "read"


def test_audit_separates_shared_from_independent_connections(tree: Path) -> None:
    sites = audit_source(tree / "store.py", tree)
    shared = [site for site in sites if site["category"] == "shared"]
    independent = [site for site in sites if site["category"] == "independent"]

    assert len(shared) == 5
    assert len(independent) == 3
    assert {site["statement"] for site in shared} == {"read", "write", "pragma", "unknown"}
    assert all(site["connection"] == "self.conn" for site in shared)
    assert [site["function"] for site in sites][:1] == ["__init__"]


def test_audit_tree_counts_shared_reads(tree: Path) -> None:
    document = audit_tree(tree)

    assert document["schema"] == SCHEMA
    assert document["files"] == 1
    assert document["summary"]["sharedReads"] == 1
    assert document["summary"]["sharedWrites"] == 2
    assert document["summary"]["sharedPragmas"] == 1
    assert document["summary"]["unknownStatements"] == 1
    assert document["sharedReads"][0]["function"] == "shared_read"


def test_audit_is_deterministic(tree: Path) -> None:
    first = json.dumps(audit_tree(tree), sort_keys=True)
    second = json.dumps(audit_tree(tree), sort_keys=True)

    assert first == second


def test_fail_on_shared_reads_exits_one(tree: Path, capsys) -> None:
    assert main(["--root", str(tree), "--fail-on-shared-reads"]) == 1
    assert json.loads(capsys.readouterr().out)["summary"]["sharedReads"] == 1


def test_missing_root_and_unreadable_source_fail_closed(tmp_path: Path, capsys) -> None:
    assert main(["--root", str(tmp_path / "absent")]) == 2
    assert "audit_root_missing" in capsys.readouterr().err

    broken = tmp_path / "broken"
    broken.mkdir()
    (broken / "bad.py").write_text("def x(:\n", encoding="utf-8")
    with pytest.raises(SqliteAuditError) as captured:
        audit_source(broken / "bad.py", broken)
    assert captured.value.code == "audit_source_unreadable"
