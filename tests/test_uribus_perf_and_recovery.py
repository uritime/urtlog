"""Regression tests for UriBus SQLite WAL writes, settled replay fast-path, query index, and recovery."""
from __future__ import annotations

import sqlite3

import pytest

from urtlog import UrtLogStore
from urtlog.dsl import OperationUri, UrtEventRecord, UrtTime
from urtlog.retention import compact_store
from urtlog.security import AccessContext
from urtlog.uribus import UriBus
from urtlog.uribus_idempotency import UriBusIdempotency

STATUS_URI = OperationUri.parse("proc://example/service/status")


def _plan(name: str, *, idem_id: str = "fast-key", digest: str = "same-input") -> UrtEventRecord:
    return UrtEventRecord(
        event_id=f"plan-{name}",
        kind="intent",
        source="uribus",
        uri=STATUS_URI,
        urt=UrtTime(at_us=100),
        status="planned",
        stage="commissioned",
        metadata={"idem_id": idem_id, "input_digest": digest},
    )


def _log(plan: UrtEventRecord, *, status: str = "succeeded") -> UrtEventRecord:
    return UrtEventRecord(
        event_id=f"log-{plan.event_id}",
        kind="log",
        source="uribus",
        uri=STATUS_URI,
        urt=UrtTime(at_us=200),
        status=status,
        causation_id=plan.event_id,
        metadata={**plan.metadata, "receipt": {"status": status, "result": {"ok": True}}},
    )


def test_event_connection_defaults_to_wal_normal_and_supports_full_override(tmp_path, monkeypatch):
    with UrtLogStore(tmp_path) as store:
        monkeypatch.delenv("URTLOG_SQLITE_SYNCHRONOUS", raising=False)
        with store._event_connection() as conn:
            assert conn.execute("PRAGMA synchronous").fetchone()[0] == 1

        monkeypatch.setenv("URTLOG_SQLITE_SYNCHRONOUS", "invalid-mode")
        with store._event_connection() as conn:
            assert conn.execute("PRAGMA synchronous").fetchone()[0] == 1

        monkeypatch.setenv("URTLOG_SQLITE_SYNCHRONOUS", "FULL")
        with store._event_connection() as conn:
            assert conn.execute("PRAGMA synchronous").fetchone()[0] == 2


def test_source_kind_time_index_created_and_migrated(tmp_path):
    fresh_dir = tmp_path / "fresh"
    with UrtLogStore(fresh_dir) as store:
        names = {
            row[0]
            for row in store.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='events'"
            )
        }
        assert "idx_events_source_kind_time" in names
        plan_rows = store.conn.execute(
            "EXPLAIN QUERY PLAN SELECT event_id, record_json FROM events "
            "WHERE source = 'uribus' AND kind = 'intent' AND at_us >= ? "
            "ORDER BY at_us ASC, seq ASC LIMIT 100",
            (0,),
        ).fetchall()
        details = " | ".join(str(row["detail"]) for row in plan_rows)
        assert "idx_events_source_kind_time" in details
        assert "TEMP B-TREE FOR ORDER BY" not in details

    legacy_dir = tmp_path / "legacy"
    with UrtLogStore(legacy_dir) as store:
        store.conn.execute("DROP INDEX idx_events_source_kind_time")
        store.conn.commit()
    with UrtLogStore(legacy_dir) as migrated:
        names = {
            row[0]
            for row in migrated.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='events'"
            )
        }
        assert "idx_events_source_kind_time" in names


def test_settled_idempotency_replay_skips_event_transaction_when_journal_clean(tmp_path, monkeypatch):
    with UrtLogStore(tmp_path) as store:
        keys = UriBusIdempotency(store)
        initial = _plan("initial", idem_id="fast-replay-key")
        assert keys.claim(initial).status == "acquired"
        receipt_log = _log(initial)
        keys.finish(receipt_log)

        def fail_writer():
            raise AssertionError("settled replay should not open writer transaction")

        with monkeypatch.context() as patch:
            patch.setattr(store, "_event_connection", fail_writer)
            replayed = keys.claim(_plan("retry-hit", idem_id="fast-replay-key"))
            assert replayed.status == "replayed"
            assert replayed.plan_event_id == initial.event_id
            assert replayed.receipt == receipt_log.metadata["receipt"]

            with pytest.raises(AssertionError, match="should not open writer"):
                keys.claim(_plan("retry-conflict", idem_id="fast-replay-key", digest="other-input"))

        # Running key also falls back to normal writer transaction.
        running_claim = keys.claim(_plan("running-setup", idem_id="running-key"))
        assert running_claim.status == "acquired"
        with monkeypatch.context() as patch:
            patch.setattr(store, "_event_connection", fail_writer)
            with pytest.raises(AssertionError, match="should not open writer"):
                keys.claim(_plan("running-retry", idem_id="running-key"))

        store.append(UrtEventRecord(
            event_id="retained-anchor",
            kind="log",
            source="other",
            uri=STATUS_URI,
            urt=UrtTime(at_us=500),
            status="succeeded",
        ))
        compact_store(store, max_events=1, preserve_sources=(), vacuum=False)
        with monkeypatch.context() as patch:
            patch.setattr(store, "_event_connection", fail_writer)
            with pytest.raises(AssertionError, match="should not open writer"):
                keys.claim(_plan("expired-retry", idem_id="fast-replay-key"))

        # Pending journal recovery also bypasses the fast-path so recovery runs.
        with sqlite3.connect(store.db_path) as raw_conn:
            raw_conn.execute(
                "UPDATE event_journal SET pending_kind = 'rebuild' WHERE singleton = 1"
            )
            raw_conn.commit()
        with monkeypatch.context() as patch:
            patch.setattr(store, "_event_connection", fail_writer)
            with pytest.raises(AssertionError, match="should not open writer"):
                keys.claim(_plan("journal-dirty", idem_id="fast-replay-key"))
        store._recover_event_journal()


def test_recover_unsettled_plans_passes_targeted_plan_ids(tmp_path, monkeypatch):
    ctx = AccessContext(principal="ops", roles=frozenset({"system"}), groups=frozenset({"ops"}))
    with UrtLogStore(tmp_path) as store:
        bus = UriBus(store, register_builtins=False)
        captured: list[list[str] | None] = []
        orig_settled = store.settled_plan_statuses

        def tracked_settled(plan_ids=None):
            materialized = None if plan_ids is None else list(plan_ids)
            captured.append(materialized)
            return orig_settled(materialized)

        monkeypatch.setattr(store, "settled_plan_statuses", tracked_settled)

        empty_res = bus.recover_unsettled_plans(ctx)
        assert empty_res["inspected"] == 0
        assert captured == []

        p1 = _plan("settled", idem_id="k1")
        p2 = _plan("unsettled", idem_id="k2")
        assert store.append_many([p1, _log(p1), p2]) == 3

        res = bus.recover_unsettled_plans(ctx)
        assert res["inspected"] == 2
        assert res["unsettled_count"] == 1
        assert res["unsettled"][0]["event_id"] == p2.event_id
        assert len(captured) == 1
        assert captured[0] is not None
        assert set(captured[0]) == {p1.event_id, p2.event_id}


def test_recover_unsettled_plans_selects_newest_plans_when_bounded(tmp_path):
    ctx = AccessContext(principal="ops", roles=frozenset({"system", "ops"}), groups=frozenset({"ops"}))
    with UrtLogStore(tmp_path) as store:
        bus = UriBus(store, register_builtins=False)
        bus.register_handler("tellmesh://device/*/ping", lambda args, _env: {"idx": args["idx"]})
        for idx in range(5):
            settled_plan = _plan(f"s-{idx}", idem_id=f"k-s-{idx}")
            assert store.append_many([settled_plan, _log(settled_plan)]) == 2
        newest_unsettled = bus.call(
            "tellmesh://device/cam1/ping", {"idx": 99}, actor="ops", roles=("ops",), plan_only=True
        )

        res = bus.recover_unsettled_plans(ctx, reexecute=True, limit=3)
        assert res["inspected"] == 3
        assert res["unsettled_count"] == 1
        assert res["recovered_count"] == 1
        assert res["recovered"][0]["plan_event_id"] == newest_unsettled["plan_event_id"]


def test_at_us_seq_index_created_migrated_and_avoids_reuse_summary_temp_btree(tmp_path):
    db_root = tmp_path / "idx-at-us-seq"
    with UrtLogStore(db_root) as store:
        names = {
            row[0]
            for row in store.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='events'"
            ).fetchall()
        }
        assert "idx_events_at_us_seq" in names
        store.conn.execute("DROP INDEX idx_events_at_us_seq")
        store.conn.commit()

    with UrtLogStore(db_root) as reopened:
        names_after = {
            row[0]
            for row in reopened.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='events'"
            ).fetchall()
        }
        assert "idx_events_at_us_seq" in names_after

        reuse_plan = [
            str(row["detail"])
            for row in reopened.conn.execute(
                "EXPLAIN QUERY PLAN "
                "SELECT event_id FROM events "
                "WHERE range_end_us >= ? "
                "ORDER BY at_us DESC, seq DESC LIMIT 500",
                (0,),
            ).fetchall()
        ]
        assert any("idx_events_at_us_seq" in detail for detail in reuse_plan)
        assert not any("USE TEMP B-TREE FOR" in detail for detail in reuse_plan)

        pilot_plan = [
            str(row["detail"])
            for row in reopened.conn.execute(
                "EXPLAIN QUERY PLAN "
                "SELECT event_id FROM events "
                "WHERE kind = ? AND source = ? AND at_us >= ? "
                "ORDER BY at_us DESC, seq DESC LIMIT 200",
                ("intent", "uribus", 0),
            ).fetchall()
        ]
        assert any("idx_events_source_kind_time" in detail for detail in pilot_plan)
        assert not any("USE TEMP B-TREE FOR" in detail for detail in pilot_plan)


def test_repo_time_index_created_migrated_and_used_for_repo_queries(tmp_path):
    db_root = tmp_path / "idx-repo-time"
    with UrtLogStore(db_root) as store:
        names = {
            row[0]
            for row in store.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='events'"
            ).fetchall()
        }
        assert "idx_events_repo_time" in names
        store.conn.execute("DROP INDEX idx_events_repo_time")
        store.conn.commit()

    with UrtLogStore(db_root) as reopened:
        names_after = {
            row[0]
            for row in reopened.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='events'"
            ).fetchall()
        }
        assert "idx_events_repo_time" in names_after

        repo_plan = [
            str(row["detail"])
            for row in reopened.conn.execute(
                "EXPLAIN QUERY PLAN "
                "SELECT record_json, at_us, seq FROM events e "
                "WHERE e.repository = ? AND e.stage = ? "
                "AND e.range_end_us >= ? AND e.range_start_us <= ? "
                "ORDER BY e.at_us DESC, e.seq DESC LIMIT 64",
                ("uritime/urireactor", "completed", 0, 10**18),
            ).fetchall()
        ]
        assert any("idx_events_repo_time" in detail for detail in repo_plan)
        assert not any("USE TEMP B-TREE FOR" in detail for detail in repo_plan)

        repo_only_plan = [
            str(row["detail"])
            for row in reopened.conn.execute(
                "EXPLAIN QUERY PLAN "
                "SELECT record_json, at_us, seq FROM events e "
                "WHERE e.repository = ? "
                "ORDER BY e.at_us DESC, e.seq DESC LIMIT 64",
                ("uritime/urireactor",),
            ).fetchall()
        ]
        assert any("idx_events_repo_time" in detail for detail in repo_only_plan)
        assert not any("USE TEMP B-TREE FOR" in detail for detail in repo_only_plan)
