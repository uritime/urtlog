"""One reader lifecycle serves every UrtLog store (EVD-095)."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from urtlog import UnifiedRegistry, UrtLogStore
from urtlog import sqlite_lifecycle
from urtlog.dsl import OperationUri, UrtEventRecord, UrtTime
from urtlog.sqlite_lifecycle import SqliteLifecycleError, reader_connection

STATUS_URI = OperationUri.parse("proc://twinpilot/agent/run")


def _record(event_id: str, at_us: int) -> UrtEventRecord:
    return UrtEventRecord(
        event_id=event_id,
        kind="log",
        source="uribus",
        uri=STATUS_URI,
        urt=UrtTime(at_us=at_us),
        status="succeeded",
    )


def test_reader_connection_is_row_and_query_only(tmp_path: Path) -> None:
    database = tmp_path / "evidence.sqlite3"
    with closing(sqlite3.connect(database)) as writer:
        writer.execute("CREATE TABLE events (event_id TEXT)")
        writer.execute("INSERT INTO events VALUES ('evt-1')")
        writer.commit()

    with reader_connection(database, busy_timeout_ms=1234) as reader:
        assert reader.row_factory is sqlite3.Row
        assert reader.execute("PRAGMA busy_timeout").fetchone()[0] == 1234
        row = reader.execute("SELECT event_id FROM events").fetchone()
        assert row["event_id"] == "evt-1"
        with pytest.raises(sqlite3.OperationalError):
            reader.execute("INSERT INTO events VALUES ('evt-2')")


def test_reader_connection_rejects_invalid_bounds(tmp_path: Path) -> None:
    with pytest.raises(SqliteLifecycleError) as timeout_error:
        with reader_connection(tmp_path / "x.sqlite3", timeout=0):
            pass
    assert timeout_error.value.code == "sqlite_lifecycle_timeout_invalid"

    with pytest.raises(SqliteLifecycleError) as busy_error:
        with reader_connection(tmp_path / "x.sqlite3", busy_timeout_ms=True):
            pass
    assert busy_error.value.code == "sqlite_lifecycle_busy_timeout_invalid"


def test_store_and_registry_delegate_to_the_shared_lifecycle(tmp_path: Path, monkeypatch) -> None:
    calls: list[str] = []
    real = sqlite_lifecycle.persistent_reader

    def recording(db_path, **kwargs):
        calls.append(str(db_path))
        return real(db_path, **kwargs)

    monkeypatch.setattr(sqlite_lifecycle, "persistent_reader", recording)

    with closing(UrtLogStore(tmp_path / "store")) as store:
        assert store.append(_record("evt-1", 1))
        assert store.get_record("evt-1") is not None

    with closing(UnifiedRegistry(tmp_path / "registry")) as registry:
        with registry._reader_connection() as reader:
            assert reader.execute("SELECT COUNT(*) FROM registry_entries").fetchone()[0] == 0

    assert len(calls) == 2
    assert any("urilog.sqlite3" in call for call in calls)
    assert any("registry.sqlite3" in call for call in calls)
    sqlite_lifecycle.close_persistent_readers()


def test_read_paths_stay_off_shared_connections(tmp_path: Path) -> None:
    """The audit gate from ticket-184 must keep holding after the refactor."""

    from urtlog.sqlite_audit import audit_tree

    document = audit_tree(Path(__file__).resolve().parents[1] / "src" / "urtlog")

    assert document["summary"]["sharedReads"] == 2
    assert {(site["file"], site["function"]) for site in document["sharedReads"]} == {
        ("store.py", "__init__")
    }
