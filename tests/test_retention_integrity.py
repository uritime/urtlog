"""Retention must archive every selected event before removing any of them."""
from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest

from urtlog import chain
from urtlog.dsl import DataRef, OperationUri, UrtEventRecord, UrtTime
from urtlog.retention import compact_store
from urtlog.store import UrtLogStore

T0 = 1_700_000_000_000_000


def _append(store: UrtLogStore, i: int) -> None:
    store.append(UrtEventRecord(
        event_id=f"event-{i}", kind="log", source="test", urt=UrtTime(at_us=T0 + i),
        uri=OperationUri.parse("proc://test/archive/step"), status="succeeded",
        outputs=(DataRef(urn=f"urn:test:output:{i}", role="output"),), summary=f"marker{i}",
    ))


def _snapshot(store: UrtLogStore):
    tables = ("events", "events_fts", "event_urns", "event_journal", "event_chain",
              "event_chain_checkpoints", "archived_event_ids")
    rows = {name: store.conn.execute(f"SELECT * FROM {name} ORDER BY rowid").fetchall() for name in tables}
    files = {p.name: p.read_bytes() for p in (store.state_dir / "archive").iterdir()}
    return rows, store.jsonl_path.read_bytes(), files


@pytest.mark.parametrize("missing", [(3,), (2, 3, 4, 5)])
def test_retention_rejects_interior_gaps_without_changing_history(tmp_path: Path, missing):
    with UrtLogStore(tmp_path) as store:
        for i in range(7):
            _append(store, i)
        store.compact(max_events=6, now_us=T0 + 10, vacuum=False)
        with store.conn:
            store.conn.executemany(
                "DELETE FROM event_chain WHERE event_id=?", [(f"event-{i}",) for i in missing]
            )
        # The startup probe sees both endpoints. Only retention knows the exact removal set.
        assert not chain.needs_backfill(store.conn)
        before = _snapshot(store)

    with UrtLogStore(tmp_path) as store:
        error = f"URTLOG-CHAIN-UNLINKED: retention requested=6 matched={6 - len(missing)}"
        with pytest.raises(ValueError, match=error):
            compact_store(store, max_events=0, archive_keep_days=1, now_us=T0 + 3 * 86_400_000_000)
        assert _snapshot(store) == before


def test_retention_rejects_a_link_without_a_source_record(tmp_path: Path):
    with UrtLogStore(tmp_path) as store:
        _append(store, 1)
        _append(store, 2)
        with store.conn:
            store.conn.execute("DELETE FROM events WHERE event_id='event-2'")
        with pytest.raises(ValueError, match="requested=2 matched=1"), store._event_transaction() as conn:
            chain.archive_removed(conn, tmp_path, ["event-1", "event-2"], T0 + 10)
        assert not (tmp_path / "archive").exists()
        assert store.conn.execute("SELECT count(*) FROM event_chain").fetchone()[0] == 2


def test_complete_retention_matches_file_index_and_checkpoint(tmp_path: Path):
    with UrtLogStore(tmp_path) as store:
        for i in (4, 1, 2, 5, 3, 6):
            _append(store, i)
        head = store.verify_chain()["head"]
        report = store.compact(max_events=2, vacuum=False)
        with gzip.open(report["archive_path"], "rt", encoding="utf-8") as archive:
            ids = [json.loads(line)["event_id"] for line in archive]
        assert ids == ["event-4", "event-1", "event-2", "event-3"]
        indexed = store.conn.execute("SELECT event_id FROM archived_event_ids").fetchall()
        assert sorted(ids) == sorted(row[0] for row in indexed)
        checkpoint = store.conn.execute("SELECT removed_events FROM event_chain_checkpoints").fetchone()
        assert len(ids) == checkpoint[0] == report["removed_events"]
        verification = store.verify_chain()
        assert verification["ok"] and verification["head"] == head
