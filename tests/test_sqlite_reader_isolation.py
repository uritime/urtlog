"""Durable evidence reads must not go through the shared writer connection.

RC5.49 lost 17 of 192 gateway runs that way. These tests prove the isolation
behaviourally: the shared connection is replaced with an object that raises on
any use, so a regression cannot pass by accident.
"""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from urtlog import UnifiedRegistry, UrtLogStore
from urtlog.dsl import OperationUri, UrtEventRecord, UrtTime

STATUS_URI = OperationUri.parse("proc://twinpilot/agent/run")


class _ExplodingConnection:
    """Stand-in for a shared connection that must not be used."""

    def __init__(self, label: str) -> None:
        self.label = label

    def execute(self, *_args, **_kwargs):  # pragma: no cover - always raises
        raise AssertionError(f"shared connection used: {self.label}")

    def executescript(self, *_args, **_kwargs):  # pragma: no cover - always raises
        raise AssertionError(f"shared connection script used: {self.label}")


def _log_record(event_id: str, at_us: int) -> UrtEventRecord:
    return UrtEventRecord(
        event_id=event_id,
        kind="log",
        source="uribus",
        uri=STATUS_URI,
        urt=UrtTime(at_us=at_us),
        status="succeeded",
    )


def test_get_record_reads_committed_events_without_the_shared_connection(tmp_path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store:
        assert store.append(_log_record("evt-1", 1))
        shared = store.conn
        store.conn = _ExplodingConnection("store.conn")
        try:
            record = store.get_record("evt-1")
        finally:
            store.conn = shared

    assert record is not None
    assert record.event_id == "evt-1"
    assert record.status == "succeeded"


def test_get_record_returns_none_for_unknown_ids(tmp_path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store:
        assert store.get_record("absent") is None


def test_store_evidence_reader_is_query_only(tmp_path) -> None:
    with closing(UrtLogStore(tmp_path / "store")) as store:
        with pytest.raises(sqlite3.OperationalError):
            with store._evidence_reader() as reader:
                reader.execute("INSERT INTO events (event_id) VALUES ('nope')")


def test_registry_reader_is_query_only(tmp_path) -> None:
    with closing(UnifiedRegistry(tmp_path / "registry")) as registry:
        with pytest.raises(sqlite3.OperationalError):
            with registry._reader_connection() as reader:
                reader.execute("INSERT INTO registry_entries (entry_id) VALUES ('nope')")


def test_audit_reports_only_setup_probes_as_shared_reads():
    """Regression gate: no read path may drift back onto a shared connection."""

    from urtlog.sqlite_audit import audit_tree

    document = audit_tree(Path(__file__).resolve().parents[1] / "src" / "urtlog")
    shared_reads = {(site["file"], site["function"]) for site in document["sharedReads"]}

    assert shared_reads == {("store.py", "__init__")}
    assert document["summary"]["sharedReads"] == 2
