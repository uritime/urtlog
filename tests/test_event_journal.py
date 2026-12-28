"""Recovery of the SQLite event transaction and its JSONL journal."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from pathlib import Path
import sqlite3

import pytest

from urtlog import event_journal
from urtlog.dsl import OperationUri, UrtEventRecord, UrtTime
from urtlog.retention import compact_state_dir
from urtlog.store import UrtLogStore


def _event(number: int) -> UrtEventRecord:
    return UrtEventRecord(
        event_id=f"evt-{number}",
        kind="log",
        source="fixture",
        urt=UrtTime(at_us=1_760_000_000_000_000 + number),
        uri=OperationUri.parse("proc://heyasa/backlog/observe/v1"),
        status="succeeded",
        summary="Obserwacja kolejki",
    )


def _journal_ids(path: Path) -> list[str]:
    return [json.loads(line)["event_id"] for line in path.read_bytes().splitlines()]


def test_append_many_reuses_and_closes_one_writer_connection(tmp_path: Path, monkeypatch) -> None:
    original = sqlite3.connect
    connections = []

    def connect(*args, **kwargs):
        conn = original(*args, **kwargs)
        connections.append(conn)
        return conn

    with UrtLogStore(tmp_path) as store:
        monkeypatch.setattr(sqlite3, "connect", connect)
        assert store.append_many(iter(())) == 0
        assert connections == []
        assert store.append_many(_event(i) for i in (1, 2, 2, 3)) == 3
        assert len(connections) == 1
        with pytest.raises(sqlite3.ProgrammingError, match="closed database"):
            connections[0].execute("SELECT 1")
        assert _journal_ids(store.jsonl_path) == ["evt-1", "evt-2", "evt-3"]


def test_append_many_commits_before_resuming_iterator_and_preserves_its_prefix(tmp_path: Path) -> None:
    with UrtLogStore(tmp_path) as store, UrtLogStore(tmp_path) as other:
        def records():
            yield _event(1)
            assert other.get_record("evt-1") == _event(1)
            assert other.append(_event(2))
            yield _event(3)
            raise OSError("source iterator interrupted")

        with pytest.raises(OSError, match="source iterator interrupted"):
            store.append_many(records())
        assert _journal_ids(store.jsonl_path) == ["evt-1", "evt-2", "evt-3"]
        assert store.append_many([_event(1), _event(3), _event(4)]) == 1


def test_append_many_recovers_a_partially_published_event(tmp_path: Path, monkeypatch) -> None:
    finish = event_journal._finish_append

    def interrupt_second(path: Path, offset: int, line: bytes) -> None:
        if json.loads(line)["event_id"] == "evt-2":
            with path.open("ab") as stream:
                stream.write(line[:20])
            raise OSError("event publishing interrupted")
        finish(path, offset, line)

    batch = [_event(1), _event(2), _event(3)]
    with UrtLogStore(tmp_path) as store, monkeypatch.context() as patch:
        patch.setattr(event_journal, "_finish_append", interrupt_second)
        with pytest.raises(OSError, match="event publishing interrupted"):
            store.append_many(iter(batch))
        assert store.get_record("evt-2") is not None
        assert store.get_record("evt-3") is None

    with UrtLogStore(tmp_path) as recovered:
        assert _journal_ids(recovered.jsonl_path) == ["evt-1", "evt-2"]
        assert recovered.append_many(iter(batch)) == 1
        assert _journal_ids(recovered.jsonl_path) == ["evt-1", "evt-2", "evt-3"]


def test_aborted_event_transaction_leaves_no_journal_entry(tmp_path: Path, monkeypatch) -> None:
    def interrupt(*args):
        raise OSError("event transaction interrupted")

    with UrtLogStore(tmp_path) as store:
        with monkeypatch.context() as patch:
            patch.setattr(event_journal, "stage_append", interrupt)
            with pytest.raises(OSError, match="interrupted"):
                store.append(_event(1))
        assert store.get_record("evt-1") is None
        assert not store.jsonl_path.exists()
    with UrtLogStore(tmp_path) as restarted:
        assert restarted.append(_event(1))
        assert _journal_ids(restarted.jsonl_path) == ["evt-1"]


@pytest.mark.parametrize("fault", ["before", "partial", "after"])
def test_append_restart_finishes_only_missing_bytes(tmp_path: Path, monkeypatch, fault: str) -> None:
    pending = _event(2)
    finish = event_journal._finish_append
    with UrtLogStore(tmp_path) as store:
        assert store.append(_event(1))
        prefix = store.jsonl_path.read_bytes()

        def interrupt(path: Path, offset: int, line: bytes) -> None:
            assert offset == len(prefix)
            if fault == "partial":
                with path.open("ab") as stream:
                    stream.write(line[: len(line) // 2])
            if fault == "after":
                finish(path, offset, line)
            raise OSError("event publishing interrupted")

        with monkeypatch.context() as patch:
            patch.setattr(event_journal, "_finish_append", interrupt)
            with pytest.raises(OSError, match="interrupted"):
                store.append(pending)

        saved = store.conn.execute(
            "SELECT record_json FROM events WHERE event_id = ?", (pending.event_id,)
        ).fetchone()
        assert saved is not None
        expected = prefix + saved[0].encode("utf-8") + b"\n"

    with UrtLogStore(tmp_path) as restarted:
        assert restarted.jsonl_path.read_bytes() == expected
        assert restarted.append(pending) is False
        assert restarted.append(replace(pending, summary="different")) is False
        recovered = restarted.get_record(pending.event_id)
        assert recovered is not None and recovered.summary == pending.summary
        assert restarted.jsonl_path.read_bytes() == expected
        assert _journal_ids(restarted.jsonl_path) == ["evt-1", "evt-2"]


def test_legacy_missing_event_is_recovered_without_changing_existing_bytes(tmp_path: Path) -> None:
    with UrtLogStore(tmp_path) as store:
        assert store.append(_event(1))
        historical = store.jsonl_path.read_bytes().replace(b"\n", b"\r\n")
        assert store.append(_event(2))
        store.conn.execute("DROP TABLE event_journal")
        store.jsonl_path.write_bytes(historical)

    with UrtLogStore(tmp_path) as reopened:
        assert reopened.jsonl_path.read_bytes().startswith(historical)
        assert _journal_ids(reopened.jsonl_path) == ["evt-1", "evt-2"]
        assert reopened.append(_event(2)) is False


def test_unmatched_legacy_journal_fails_closed(tmp_path: Path) -> None:
    with UrtLogStore(tmp_path) as store:
        assert store.append(_event(1))
        store.conn.execute("DROP TABLE event_journal")
        path = store.jsonl_path
        history = path.read_bytes().replace(b'"evt-1"', b'"evt-other"')
        path.write_bytes(history)
    with pytest.raises(ValueError, match="existing event journal"):
        UrtLogStore(tmp_path)
    assert path.read_bytes() == history


def test_conflicting_pending_tail_is_preserved(tmp_path: Path, monkeypatch) -> None:
    def interrupt(path: Path, offset: int, line: bytes) -> None:
        path.write_bytes(b"unrelated")
        raise OSError("event publishing interrupted")

    with UrtLogStore(tmp_path) as store:
        path = store.jsonl_path
        with monkeypatch.context() as patch:
            patch.setattr(event_journal, "_finish_append", interrupt)
            with pytest.raises(OSError, match="interrupted"):
                store.append(_event(1))
    with pytest.raises(ValueError, match="tail conflicts"):
        UrtLogStore(tmp_path)
    assert path.read_bytes() == b"unrelated"


@pytest.mark.parametrize("zeros", [583, 3 * 4096 + 7])
def test_zero_filled_tail_after_power_loss_is_truncated_and_pending_record_replayed(
    tmp_path: Path, monkeypatch, zeros: int
) -> None:
    def power_loss(path: Path, offset: int, line: bytes) -> None:
        with path.open("ab") as stream:
            stream.write(b"\0" * zeros)
        raise OSError("event publishing interrupted")

    with UrtLogStore(tmp_path) as store:
        assert store.append(_event(1))
        prefix = store.jsonl_path.read_bytes()
        with monkeypatch.context() as patch:
            patch.setattr(event_journal, "_finish_append", power_loss)
            with pytest.raises(OSError, match="interrupted"):
                store.append(_event(2))
        saved = store.conn.execute("SELECT record_json FROM events WHERE event_id = 'evt-2'").fetchone()[0]

    with UrtLogStore(tmp_path) as restarted:
        assert restarted.jsonl_path.read_bytes() == prefix + saved.encode("utf-8") + b"\n"
        assert _journal_ids(restarted.jsonl_path) == ["evt-1", "evt-2"]


def test_tail_with_zeros_and_other_bytes_still_fails_closed(tmp_path: Path, monkeypatch) -> None:
    def corrupt(path: Path, offset: int, line: bytes) -> None:
        with path.open("ab") as stream:
            stream.write(b"\0" * 16 + b"x")
        raise OSError("event publishing interrupted")

    with UrtLogStore(tmp_path) as store:
        assert store.append(_event(1))
        with monkeypatch.context() as patch:
            patch.setattr(event_journal, "_finish_append", corrupt)
            with pytest.raises(OSError, match="interrupted"):
                store.append(_event(2))
        before = store.jsonl_path.read_bytes()
    with pytest.raises(ValueError, match="tail conflicts"):
        UrtLogStore(tmp_path)
    assert (tmp_path / "events.jsonl").read_bytes() == before


@pytest.mark.parametrize("written", [False, True])
def test_retention_recovers_interrupted_rebuild(tmp_path: Path, monkeypatch, written: bool) -> None:
    original_replace = event_journal._replace
    with UrtLogStore(tmp_path) as store:
        assert store.append_many([_event(1), _event(2)]) == 2
        path = store.jsonl_path

        def interrupt(target: Path, rows: list[bytes]) -> None:
            if written:
                original_replace(target, rows)
            raise OSError("retention publishing interrupted")

        with monkeypatch.context() as patch:
            patch.setattr(event_journal, "_replace", interrupt)
            with pytest.raises(OSError, match="interrupted"):
                store.compact(max_events=1, vacuum=False)
        assert store.get_record("evt-1") is None
        assert store.get_record("evt-2") is not None
        observed = path.read_bytes()

    report = compact_state_dir(tmp_path, max_events=1, dry_run=True)
    assert report.events_before == 1
    assert path.read_bytes() == observed
    with UrtLogStore(tmp_path) as restarted:
        assert _journal_ids(restarted.jsonl_path) == ["evt-2"]
        assert restarted.append(_event(3))
        assert _journal_ids(restarted.jsonl_path) == ["evt-2", "evt-3"]


def test_independent_event_writers_and_retention_share_one_journal_boundary(tmp_path: Path) -> None:
    with UrtLogStore(tmp_path) as store:
        assert store.append(_event(0))

    def append(number: int) -> bool:
        with UrtLogStore(tmp_path) as writer:
            return writer.append(_event(number))

    with ThreadPoolExecutor(max_workers=4) as workers:
        futures = [workers.submit(append, number) for number in range(1, 17)]
        # Compaction can run between any two appends, so compare the final
        # journal with its SQLite source rather than imposing an order.
        retention = workers.submit(compact_state_dir, tmp_path, max_events=2, vacuum=False)
        assert all(f.result(timeout=30) for f in futures)
        assert retention.result(timeout=30).events_after == 2

    with UrtLogStore(tmp_path) as reopened:
        journal = _journal_ids(reopened.jsonl_path)
        rows = reopened.conn.execute("SELECT event_id FROM events").fetchall()
        assert sorted(journal) == sorted(row[0] for row in rows)


@pytest.mark.parametrize("state", ["absent", "partial", "present", "before-legacy"])
def test_recover_around_verified_legacy_appends(tmp_path: Path, state: str) -> None:
    with UrtLogStore(tmp_path) as store:
        assert store.append_many([_event(i) for i in (1, 2, 3)]) == 3
        path = store.jsonl_path
        prefix, pending, foreign = path.read_bytes().splitlines(keepends=True)
        tails = {"absent": foreign, "partial": foreign + pending[:20],
                 "present": foreign + pending, "before-legacy": pending + foreign}
        original = prefix + tails[state]
        path.write_bytes(original)
        store.conn.execute("UPDATE event_journal SET pending_kind='append', event_id='evt-2', byte_offset=?",
                           (len(prefix),))
        store.conn.commit()
    with UrtLogStore(tmp_path) as reopened:
        assert reopened.append(_event(2)) is False
        assert path.read_bytes().startswith(original)
        assert sorted(_journal_ids(path)) == ["evt-1", "evt-2", "evt-3"]


@pytest.mark.parametrize("fault", ["altered", "duplicate", "prefix", "truncated", "unknown"])
def test_refuse_unverified_mixed_writer_tail(tmp_path: Path, fault: str) -> None:
    with UrtLogStore(tmp_path) as store:
        assert store.append_many([_event(i) for i in (1, 2, 3)]) == 3
        path = store.jsonl_path
        prefix, pending, foreign = path.read_bytes().splitlines(keepends=True)
        tails = {"altered": foreign.replace(b"fixture", b"altered"), "duplicate": foreign + foreign,
                 "prefix": foreign + prefix, "truncated": foreign + b"broken",
                 "unknown": foreign.replace(b"evt-3", b"evt-x")}
        original = prefix + tails[fault]
        path.write_bytes(original)
        store.conn.execute("UPDATE event_journal SET pending_kind='append', event_id='evt-2', byte_offset=?",
                           (len(prefix),))
        store.conn.commit()
    with pytest.raises(ValueError, match="tail conflicts"):
        UrtLogStore(tmp_path)
    assert path.read_bytes() == original


def test_recover_mixed_writer_tail_drops_trailing_zero_fill(tmp_path: Path) -> None:
    with UrtLogStore(tmp_path) as store:
        assert store.append_many([_event(i) for i in (1, 2, 3)]) == 3
        path = store.jsonl_path
        prefix, pending, foreign = path.read_bytes().splitlines(keepends=True)
        path.write_bytes(prefix + pending + foreign + (b"\x00" * 512))
        store.conn.execute(
            "UPDATE event_journal SET pending_kind='append', event_id='evt-2', byte_offset=?",
            (len(prefix),),
        )
        store.conn.commit()
    with UrtLogStore(tmp_path) as reopened:
        assert _journal_ids(reopened.jsonl_path) == ["evt-1", "evt-2", "evt-3"]
        assert b"\x00" not in reopened.jsonl_path.read_bytes()
        assert reopened.verify_chain()["ok"] is True


def test_refuse_mixed_writer_tail_with_non_nul_after_zero(tmp_path: Path) -> None:
    with UrtLogStore(tmp_path) as store:
        assert store.append_many([_event(i) for i in (1, 2, 3)]) == 3
        path = store.jsonl_path
        prefix, pending, foreign = path.read_bytes().splitlines(keepends=True)
        original = prefix + pending + foreign + b"\x00\x00x"
        path.write_bytes(original)
        store.conn.execute(
            "UPDATE event_journal SET pending_kind='append', event_id='evt-2', byte_offset=?",
            (len(prefix),),
        )
        store.conn.commit()
    with pytest.raises(ValueError, match="tail conflicts"):
        UrtLogStore(tmp_path)
    assert path.read_bytes() == original


@pytest.mark.parametrize(
    "state",
    ["absent", "partial-first", "after-first", "partial-second", "present", "before-foreign"],
)
def test_recover_batch_around_verified_mixed_writer_appends(tmp_path: Path, state: str) -> None:
    with UrtLogStore(tmp_path) as store:
        assert store.append_many([_event(i) for i in (1, 2, 3, 4, 5)]) == 5
        path = store.jsonl_path
        prefix, p1, p2, f1, f2 = path.read_bytes().splitlines(keepends=True)
        foreign = f1 + f2
        tails = {
            "absent": foreign,
            "partial-first": foreign + p1[:20],
            "after-first": foreign + p1,
            "partial-second": foreign + p1 + p2[:20],
            "present": foreign + p1 + p2,
            "before-foreign": p1 + p2 + foreign,
        }
        original = prefix + tails[state]
        path.write_bytes(original)
        store.conn.execute(
            "UPDATE event_journal SET pending_kind='append', event_id='evt-2\nevt-3', byte_offset=?",
            (len(prefix),),
        )
        store.conn.commit()
    with UrtLogStore(tmp_path) as reopened:
        assert reopened.append_many([_event(2), _event(3)]) == 0
        assert path.read_bytes().startswith(original)
        assert sorted(_journal_ids(path)) == ["evt-1", "evt-2", "evt-3", "evt-4", "evt-5"]
        assert reopened.verify_chain()["ok"] is True


@pytest.mark.parametrize("fault", ["altered", "duplicate", "prefix", "truncated", "unknown"])
def test_refuse_unverified_mixed_writer_batch_tail(tmp_path: Path, fault: str) -> None:
    with UrtLogStore(tmp_path) as store:
        assert store.append_many([_event(i) for i in (1, 2, 3, 4)]) == 4
        path = store.jsonl_path
        prefix, *_pending, foreign = path.read_bytes().splitlines(keepends=True)
        tails = {
            "altered": foreign.replace(b"fixture", b"altered"),
            "duplicate": foreign + foreign,
            "prefix": foreign + prefix,
            "truncated": foreign + b"broken",
            "unknown": foreign.replace(b"evt-4", b"evt-x"),
        }
        original = prefix + tails[fault]
        path.write_bytes(original)
        store.conn.execute(
            "UPDATE event_journal SET pending_kind='append', event_id='evt-2\nevt-3', byte_offset=?",
            (len(prefix),),
        )
        store.conn.commit()
    with pytest.raises(ValueError, match="tail conflicts"):
        UrtLogStore(tmp_path)
    assert path.read_bytes() == original


def test_event_connection_sets_busy_timeout(tmp_path: Path) -> None:
    with UrtLogStore(tmp_path) as store:
        assert store.conn.execute("PRAGMA busy_timeout").fetchone()[0] >= 30_000
        with store._event_connection() as conn:
            assert conn.execute("PRAGMA busy_timeout").fetchone()[0] >= 30_000


def test_event_transaction_retries_transient_sqlite_lock_contention(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sqlite3
    from urtlog import store as store_mod

    monkeypatch.setattr(store_mod.time, "sleep", lambda _: None)
    with UrtLogStore(tmp_path) as store:
        attempts = {"count": 0}
        real_run = store_mod._run_with_lock_retry

        def flaky_begin(operation, **kwargs):
            def wrapped():
                attempts["count"] += 1
                if attempts["count"] < 3:
                    raise sqlite3.OperationalError("database is locked")
                return operation()

            return real_run(wrapped, **kwargs)

        monkeypatch.setattr(store_mod, "_run_with_lock_retry", flaky_begin)
        assert store.append(_event(1)) is True
        assert attempts["count"] >= 3
        assert store.get_record("evt-1") is not None
        assert _journal_ids(store.jsonl_path) == ["evt-1"]


def test_lock_retry_fails_closed_on_non_lock_or_exhaustion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sqlite3
    from urtlog import store as store_mod

    sleeps: list[float] = []
    monkeypatch.setattr(store_mod.time, "sleep", sleeps.append)

    calls = {"n": 0}

    def non_lock():
        calls["n"] += 1
        raise sqlite3.OperationalError("no such table: missing")

    with pytest.raises(sqlite3.OperationalError, match="no such table"):
        store_mod._run_with_lock_retry(non_lock, attempts=4, base_delay=0.01)
    assert calls["n"] == 1
    assert sleeps == []

    lock_calls = {"n": 0}

    def always_locked():
        lock_calls["n"] += 1
        raise sqlite3.OperationalError("database is locked")

    with pytest.raises(sqlite3.OperationalError, match="database is locked"):
        store_mod._run_with_lock_retry(always_locked, attempts=3, base_delay=0.01)
    assert lock_calls["n"] == 3
    assert sleeps == [0.01, 0.02]


def test_batch_sequence_append_many_commits_atomically_and_recovers_partial_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    finish = event_journal._finish_append
    with UrtLogStore(tmp_path) as store:
        assert store.append_many([_event(1), _event(1), _event(2), _event(3)]) == 3
        assert _journal_ids(store.jsonl_path) == ["evt-1", "evt-2", "evt-3"]
        assert store.verify_chain()["ok"] is True

        before = store.jsonl_path.read_bytes()
        assert store.append_many([_event(1), _event(2)]) == 0
        assert store.jsonl_path.read_bytes() == before

        def interrupt_batch(path: Path, offset: int, payload: bytes) -> None:
            assert offset == len(before)
            with path.open("ab") as stream:
                stream.write(payload[: len(payload) // 2])
            raise OSError("batch event publishing interrupted")

        with monkeypatch.context() as patch:
            patch.setattr(event_journal, "_finish_append", interrupt_batch)
            with pytest.raises(OSError, match="batch event publishing interrupted"):
                store.append_many([_event(4), _event(5)])
        assert store.get_record("evt-4") is not None
        assert store.get_record("evt-5") is not None

    with UrtLogStore(tmp_path) as restarted:
        assert _journal_ids(restarted.jsonl_path) == ["evt-1", "evt-2", "evt-3", "evt-4", "evt-5"]
        assert restarted.verify_chain()["ok"] is True
        assert finish is not None


def test_reopen_initialized_store_skips_ddl_write_lock_storm(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import urtlog.store as store_mod

    with UrtLogStore(tmp_path) as store:
        assert store.append(_event(1)) is True

    # If UrtLogStore.__init__ executes DDL on an already-initialized DB, this invalid SQL will fail immediately.
    monkeypatch.setattr(store_mod, "_SCHEMA_SQL", "INVALID SQL SYNTAX")
    with UrtLogStore(tmp_path) as reopened:
        assert reopened.conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert reopened.append(_event(2)) is True
        assert sorted(_journal_ids(reopened.jsonl_path)) == ["evt-1", "evt-2"]


def test_single_append_reuses_and_closes_one_writer_connection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import sqlite3

    original = sqlite3.connect
    writer_connections = []

    def tracking_connect(*args, **kwargs):
        conn = original(*args, **kwargs)
        writer_connections.append(conn)
        return conn

    with UrtLogStore(tmp_path) as store:
        monkeypatch.setattr(sqlite3, "connect", tracking_connect)
        assert store.append(_event(1)) is True
        assert len(writer_connections) == 1
        with pytest.raises(sqlite3.ProgrammingError, match="closed database"):
            writer_connections[0].execute("SELECT 1")
        assert _journal_ids(store.jsonl_path) == ["evt-1"]


def test_chain_needs_backfill_fast_endpoint_checks(tmp_path: Path) -> None:
    from urtlog import chain

    with UrtLogStore(tmp_path) as store:
        assert chain.needs_backfill(store.conn) is False
        assert store.append_many([_event(1), _event(2)]) == 2
        assert chain.needs_backfill(store.conn) is False

        store.conn.execute("DELETE FROM event_chain WHERE event_id='evt-2'")
        store.conn.commit()
        assert chain.needs_backfill(store.conn) is True

        store.conn.execute("DELETE FROM event_chain")
        store.conn.commit()
        assert chain.needs_backfill(store.conn) is True


def test_store_creates_and_uses_at_us_and_reflex_opened_indexes(tmp_path: Path) -> None:
    with UrtLogStore(tmp_path) as store:
        assert store.append(_event(1)) is True
        win_plan = " ".join(
            row[3]
            for row in store.conn.execute(
                "EXPLAIN QUERY PLAN SELECT status, count(*) FROM events WHERE at_us >= 0 GROUP BY status"
            ).fetchall()
        )
        reflex_plan = " ".join(
            row[3]
            for row in store.conn.execute(
                "EXPLAIN QUERY PLAN SELECT event_id FROM events "
                "WHERE source='reflex-check' AND owner_principal='monag' AND summary='opened' ORDER BY seq"
            ).fetchall()
        )
        assert "idx_events_at_us_status" in win_plan
        assert "idx_events_reflex_opened" in reflex_plan

        store.conn.execute("DROP INDEX idx_events_at_us_status")
        store.conn.execute("DROP INDEX idx_events_reflex_opened")
        store.conn.commit()

    with UrtLogStore(tmp_path) as migrated:
        recreated = {
            row[0]
            for row in migrated.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='events'"
            )
        }
        assert {"idx_events_at_us_status", "idx_events_reflex_opened"}.issubset(recreated)
