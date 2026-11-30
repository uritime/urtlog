"""Tamper-evident hash chain and archive-preserving retention."""
from __future__ import annotations

import gzip
import json
import sqlite3
import tracemalloc
from pathlib import Path

from urtlog import chain
from urtlog.dsl import OperationUri, UrtEventRecord, UrtTime
from urtlog.store import UrtLogStore

T0 = 1_700_000_000_000_000
DAY = 86_400_000_000


def _rec(i: int, at_us: int | None = None) -> UrtEventRecord:
    return UrtEventRecord(
        event_id=f"ev-{i:03d}", kind="log", source="test", urt=UrtTime(at_us=at_us or T0 + i),
        uri=OperationUri.parse("proc://svc/proc/act"), status="succeeded", summary=f"event {i}",
    )


def _store(tmp_path: Path, n: int = 5, **kw) -> UrtLogStore:
    store = UrtLogStore(tmp_path)
    for i in range(n):
        store.append(_rec(i, **kw))
    return store


def test_chain_links_every_append(tmp_path):
    store = _store(tmp_path)
    report = store.verify_chain()
    assert report["ok"], report
    assert report["links"] == 5
    rows = store.conn.execute("SELECT prev_hash, chain_hash FROM event_chain ORDER BY chain_seq").fetchall()
    assert rows[0][0] == chain.GENESIS
    assert all(rows[i][0] == rows[i - 1][1] for i in range(1, len(rows)))


def test_duplicate_event_id_does_not_add_link(tmp_path):
    store = _store(tmp_path, n=2)
    assert store.append(_rec(1)) is False
    assert store.verify_chain()["links"] == 2


def test_modified_record_is_detected(tmp_path):
    store = _store(tmp_path)
    store.conn.execute(
        "UPDATE events SET record_json = replace(record_json, 'event 2', 'event X') WHERE event_id = 'ev-002'"
    )
    store.conn.commit()
    report = store.verify_chain()
    assert not report["ok"]
    assert report["problems"][0]["code"] == "URTLOG-CHAIN-RECORD-CHANGED"
    assert report["problems"][0]["event_id"] == "ev-002"


def test_deleted_record_is_detected(tmp_path):
    store = _store(tmp_path)
    store.conn.execute("DELETE FROM events WHERE event_id = 'ev-001'")
    store.conn.commit()
    report = store.verify_chain()
    assert not report["ok"]
    assert report["problems"][0]["code"] == "URTLOG-CHAIN-RECORD-MISSING"


def test_existing_store_is_backfilled_in_insertion_order(tmp_path):
    store = _store(tmp_path, n=3)
    store.conn.execute("DROP TABLE event_chain")
    store.conn.commit()
    store.close()
    reopened = UrtLogStore(tmp_path)
    report = reopened.verify_chain()
    assert report["ok"], report
    assert report["links"] == 3


def test_retention_archives_removed_events_and_chain_still_verifies(tmp_path):
    store = UrtLogStore(tmp_path)
    for i in range(6):
        store.append(_rec(i, at_us=T0 + (i * DAY)))
    head_before = store.verify_chain()["head"]

    report = store.compact(keep_days=2.5, now_us=T0 + 5 * DAY, vacuum=False)

    assert report["removed_events"] == 3
    archive = Path(report["archive_path"])
    assert archive.is_file()
    with gzip.open(archive, "rt", encoding="utf-8") as handle:
        archived = [json.loads(line) for line in handle]
    assert [a["event_id"] for a in archived] == ["ev-000", "ev-001", "ev-002"]
    verification = store.verify_chain()
    assert verification["ok"], verification
    assert verification["links"] == 6
    assert verification["head"] == head_before

    store.append(_rec(9, at_us=T0 + 6 * DAY))
    assert store.verify_chain()["ok"]


def test_retention_removing_newest_links_keeps_head(tmp_path):
    store = UrtLogStore(tmp_path)
    for i in range(4):
        store.append(_rec(i, at_us=T0 + i * DAY))
    store.append(_rec(9, at_us=T0 - 10 * DAY))  # ingested late, oldest timestamp, newest link
    head_before = store.verify_chain()["head"]

    store.compact(keep_days=5, now_us=T0 + 3 * DAY, vacuum=False)

    assert store.verify_chain()["head"] == head_before
    store.append(_rec(10, at_us=T0 + 4 * DAY))
    assert store.verify_chain()["ok"]


def test_tampered_archive_is_detected(tmp_path):
    store = UrtLogStore(tmp_path)
    for i in range(4):
        store.append(_rec(i, at_us=T0 + i * DAY))
    report = store.compact(keep_days=1.5, now_us=T0 + 3 * DAY, vacuum=False)
    archive = Path(report["archive_path"])
    archive.write_bytes(gzip.compress(b'{"chain_seq":1}\n'))
    verification = store.verify_chain()
    assert not verification["ok"]
    assert verification["problems"][0]["code"] == "URTLOG-CHAIN-ARCHIVE-DIGEST"


def test_dry_run_does_not_archive(tmp_path):
    store = UrtLogStore(tmp_path)
    for i in range(4):
        store.append(_rec(i, at_us=T0 + i * DAY))
    report = store.compact(keep_days=1.5, now_us=T0 + 3 * DAY, dry_run=True)
    assert report["archive_path"] is None
    assert not (tmp_path / "archive").exists()


def test_retry_preserves_identity_across_archive_migration_and_restart(tmp_path):
    from dataclasses import replace
    import pytest

    store = UrtLogStore(tmp_path)
    first = _rec(1, T0)
    second = _rec(2, T0)
    changed = replace(first, summary="different observation")
    assert store.append(first, strict=True)
    assert store.append(second, strict=True)
    with pytest.raises(ValueError, match="EVENT-ID-CONFLICT"):
        store.append(changed, strict=True)
    store.compact(keep_days=1, now_us=T0 + 3 * DAY, vacuum=False)
    assert not store.append(first, strict=True)
    # Simulate an archive produced by the previous release.
    store.conn.execute("DROP TABLE archived_event_ids")
    store.conn.commit()
    store.close()
    with UrtLogStore(tmp_path) as reopened:
        assert not reopened.append(first, strict=True)
        assert not reopened.append(second)
        assert not reopened.append(changed)
        with pytest.raises(ValueError, match="EVENT-ID-CONFLICT"):
            reopened.append(changed, strict=True)
        report = reopened.verify_chain()
        assert report["ok"] and report["links"] == report["archived_links"] == 2


def test_first_archived_payload_owns_a_reused_legacy_id(tmp_path):
    from dataclasses import replace
    import pytest

    first = _rec(1, T0)
    later = replace(first, summary="different observation")
    with UrtLogStore(tmp_path) as store:
        assert store.append(first)
        store.compact(max_events=0, vacuum=False)
        # Before durable ID reservations a writer could reuse an archived ID.
        store.conn.execute("DELETE FROM archived_event_ids")
        store.conn.commit()
        assert store.append(later)
    with UrtLogStore(tmp_path) as store:
        for compacted in (False, True):
            if compacted:
                store.compact(max_events=0, vacuum=False)
            assert not store.append(first, strict=True)
            assert not store.append(later)
            with pytest.raises(ValueError, match="EVENT-ID-CONFLICT"):
                store.append(later, strict=True)
        assert store.verify_chain()["links"] == 2


def test_archived_plan_outcomes_use_chain_order_across_checkpoints(tmp_path):
    from dataclasses import replace
    from urtlog.retention import compact_store
    from urtlog.security import AccessContext

    plan = replace(_rec(1), kind="intent", source="planner", status="planned", stage="commissioned")
    older = replace(_rec(2), source="older", status="failed", causation_id=plan.event_id)
    newer = replace(_rec(3, T0 - DAY), status="succeeded", causation_id=plan.event_id)
    ctx = AccessContext(principal="audit", roles=frozenset({"admin"}), max_sensitivity="secret")
    with UrtLogStore(tmp_path) as store:
        store.append_many((plan, older, newer))
        assert store.settled_plan_statuses()[plan.event_id] == "succeeded"
        compact_store(store, max_events=2, preserve_sources=["planner", "older"], vacuum=False)
        assert store.get_record(plan.event_id) and store.get_record(newer.event_id) is None
    with UrtLogStore(tmp_path) as reopened:
        assert reopened.settled_plan_statuses()[plan.event_id] == "succeeded"
        assert reopened.plan_dag(ctx)["steps"] == []
        assert [step["event_id"] for step in reopened.plan_dag(ctx, include_settled=True)["steps"]] == [plan.event_id]
        compact_store(reopened, max_events=1, preserve_sources=["planner"], vacuum=False)
        assert reopened.settled_plan_statuses()[plan.event_id] == "succeeded"
        reopened.append(replace(_rec(4, T0 - 2 * DAY), status="canceled", causation_id=plan.event_id))
        assert reopened.settled_plan_statuses()[plan.event_id] == "canceled"


def test_settlement_projection_verifies_legacy_archive_and_recovers(tmp_path):
    from dataclasses import replace
    import pytest

    with UrtLogStore(tmp_path) as store:
        store.append(replace(_rec(1), status="failed", causation_id="plan-a"))
        store.append(replace(_rec(2), status="started", causation_id="plan-b"))
        store.append(replace(_rec(3), kind="intent", status="canceled", causation_id="plan-c"))
        report = store.compact(max_events=0, vacuum=False)
        store.conn.executescript("DROP TABLE archived_settlements; DROP TABLE settlement_checkpoints;")
    with UrtLogStore(tmp_path) as store:
        archive = Path(report["archive_path"])
        content = archive.read_bytes()
        archive.write_bytes(content + b"extra")
        with pytest.raises(ValueError, match="ARCHIVE-DIGEST"):
            store.settled_plan_statuses()
        assert store.conn.execute("SELECT count(*) FROM settlement_checkpoints").fetchone()[0] == 0
        archive.write_bytes(content)
        assert store.settled_plan_statuses() == {"plan-a": "failed"}
        assert store.conn.execute("SELECT count(*) FROM settlement_checkpoints").fetchone()[0] == 1


def test_slow_settlement_backfill_allows_concurrent_appends(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from dataclasses import replace
    from threading import Event
    from urtlog import settlements

    reading, appended = Event(), Event()
    original = settlements._outcomes

    def wait_for_writer(path, digest):
        reading.set()
        assert appended.wait(5), "archive scan blocked a writer"
        yield from original(path, digest)

    with UrtLogStore(tmp_path) as store, ThreadPoolExecutor(max_workers=1) as pool:
        store.append(replace(_rec(1), status="failed", causation_id="plan-a"))
        store.compact(max_events=0, vacuum=False)
        monkeypatch.setattr(settlements, "_outcomes", wait_for_writer)
        pending = pool.submit(store.settled_plan_statuses)
        assert reading.wait(5)
        try:
            store.append(replace(_rec(2), status="canceled", causation_id="plan-a"))
        finally:
            appended.set()
        assert pending.result(timeout=5) == {"plan-a": "canceled"}


def test_verify_large_live_chain_uses_bounded_python_memory(tmp_path):
    db = sqlite3.connect(tmp_path / "large.sqlite3")
    with db:
        db.executescript(chain.SCHEMA)
        db.execute("CREATE TABLE events(event_id TEXT PRIMARY KEY, record_json TEXT)")
        payload = json.dumps({"message": "x" * (64 * 1024)})
        previous = chain.GENESIS
        for index in range(128):
            event_id = str(index)
            digest = chain.link_hash(previous, payload)
            db.execute("INSERT INTO events VALUES (?, ?)", (event_id, payload))
            db.execute(
                "INSERT INTO event_chain(event_id, prev_hash, chain_hash) VALUES (?, ?, ?)",
                (event_id, previous, digest),
            )
            previous = digest

    tracemalloc.start()
    try:
        outcome = chain.verify(db)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
        db.close()

    assert outcome["ok"] and outcome["head"] == previous and outcome["links"] == 128
    assert peak < 2 * 1024 * 1024


def test_verify_merges_interleaving_archive_checkpoints_and_live_rows(tmp_path):
    store = UrtLogStore(tmp_path)
    for index, day in enumerate((0, 5, 2, 7)):
        store.append(_rec(index, at_us=T0 + day * DAY))
    original = store.verify_chain()
    store.compact(keep_days=6, now_us=T0 + 7 * DAY, vacuum=False)
    store.compact(keep_days=3, now_us=T0 + 7 * DAY, vacuum=False)
    outcome = store.verify_chain()
    assert outcome["ok"] and outcome["head"] == original["head"]
    assert (outcome["archives"], outcome["archived_links"], outcome["links"]) == (2, 2, 4)
