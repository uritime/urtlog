from __future__ import annotations

import sqlite3

import pytest

from urtlog import sqlite_lifecycle


def test_checkpoint_wal_runs_on_a_wal_database(tmp_path):
    path = tmp_path / "shared.sqlite3"
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, value TEXT)")
    conn.execute("INSERT INTO events(value) VALUES ('a')")
    conn.commit()
    busy, log, checkpointed = sqlite_lifecycle.checkpoint_wal(conn)
    assert (busy, log, checkpointed) >= (0, 0, 0)
    with pytest.raises(ValueError):
        sqlite_lifecycle.checkpoint_wal(conn, "invalid")
    conn.close()


def test_close_connection_closes_without_reader_release(tmp_path):
    conn = sqlite3.connect(tmp_path / "shared.sqlite3")
    sqlite_lifecycle.close_connection(conn, db_path=tmp_path / "shared.sqlite3", reader_owner=False)
    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")


def test_valid_checkpoint_modes_are_stable():
    assert sqlite_lifecycle.VALID_WAL_CHECKPOINT_MODES == frozenset({"PASSIVE", "FULL", "RESTART", "TRUNCATE"})
