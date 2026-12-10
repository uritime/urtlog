"""Persistent query-only readers are reused per thread (EVD-089)."""

from __future__ import annotations

import sqlite3
import threading
from contextlib import closing
from pathlib import Path

import pytest

from urtlog import UnifiedRegistry, UrtLogStore
from urtlog import sqlite_lifecycle
from urtlog.dsl import OperationUri, UrtEventRecord, UrtTime
from urtlog.sqlite_lifecycle import (
    SqliteLifecycleError,
    close_persistent_readers,
    persistent_reader,
)

STATUS_URI = OperationUri.parse("proc://twinpilot/agent/run")


def _database(tmp_path: Path, name: str = "evidence.sqlite3") -> Path:
    database = tmp_path / name
    with closing(sqlite3.connect(database)) as writer:
        writer.execute("CREATE TABLE events (event_id TEXT)")
        writer.commit()
    return database


def _record(event_id: str) -> UrtEventRecord:
    return UrtEventRecord(
        event_id=event_id,
        kind="log",
        source="uribus",
        uri=STATUS_URI,
        urt=UrtTime(at_us=1),
        status="succeeded",
    )


def tearDownModule() -> None:
    close_persistent_readers()


def test_persistent_reader_reuses_one_connection_per_thread(tmp_path: Path) -> None:
    database = _database(tmp_path)

    with persistent_reader(database) as first:
        pass
    with persistent_reader(database) as second:
        pass

    assert first is second
    assert first.row_factory is sqlite3.Row

    assert close_persistent_readers() == 1
    with persistent_reader(database) as third:
        pass
    assert third is not first
    close_persistent_readers()


def test_persistent_reader_is_query_only_and_leaves_no_transaction(tmp_path: Path) -> None:
    database = _database(tmp_path)

    with persistent_reader(database) as reader:
        with pytest.raises(sqlite3.OperationalError):
            reader.execute("INSERT INTO events VALUES ('nope')")

    # The lease ends with a rollback, so no read transaction can pin the WAL.
    with persistent_reader(database) as again:
        assert again.in_transaction is False
        assert again.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
    close_persistent_readers()


def test_persistent_readers_are_thread_local(tmp_path: Path) -> None:
    database = _database(tmp_path)
    seen: list[int] = []

    with persistent_reader(database):
        pass

    def worker() -> None:
        with persistent_reader(database) as reader:
            seen.append(id(reader))
        assert close_persistent_readers() == 1

    thread = threading.Thread(target=worker)
    thread.start()
    thread.join()

    with persistent_reader(database) as main_reader:
        assert id(main_reader) not in seen
    close_persistent_readers()


def test_persistent_reader_rejects_invalid_bounds(tmp_path: Path) -> None:
    database = _database(tmp_path)

    with pytest.raises(SqliteLifecycleError) as timeout_error:
        with persistent_reader(database, timeout=-1):
            pass
    assert timeout_error.value.code == "sqlite_lifecycle_timeout_invalid"

    with pytest.raises(SqliteLifecycleError) as busy_error:
        with persistent_reader(database, busy_timeout_ms=0):
            pass
    assert busy_error.value.code == "sqlite_lifecycle_busy_timeout_invalid"


def test_stores_lease_from_the_persistent_pool(tmp_path: Path, monkeypatch) -> None:
    calls: list[str] = []
    real = sqlite_lifecycle.persistent_reader

    def recording(db_path, **kwargs):
        calls.append(str(db_path))
        return real(db_path, **kwargs)

    monkeypatch.setattr(sqlite_lifecycle, "persistent_reader", recording)

    with closing(UrtLogStore(tmp_path / "store")) as store:
        assert store.append(_record("evt-1"))
        assert store.get_record("evt-1") is not None

    with closing(UnifiedRegistry(tmp_path / "registry")) as registry:
        with registry._reader_connection() as reader:
            assert reader.execute("SELECT COUNT(*) FROM registry_entries").fetchone()[0] == 0

    assert len(calls) == 2
    close_persistent_readers()
