"""Dual-mode PostgreSQL integration tests for PostgresEsSink (LOG-011)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import time
import uuid

import pytest

from urtlog.cqrs_sink import (
    AuditProjectionRow,
    CqrsReplicator,
    EventProjectionRow,
    PostgresEsSink,
    ReplicationWatermark,
    audit_lane_for,
)
from urtlog.dsl import OperationUri, UrtEventRecord, UrtTime
from urtlog.security import AccessAuditEntry
from urtlog.store import UrtLogStore


class _SqlitePgCursor:
    """DB-API cursor translating PostgresEsSink DDL/DML to transactional SQLite."""

    def __init__(self, conn: "_SqlitePgConnection") -> None:
        self._conn = conn
        self._cur = conn._db.cursor()
        self.rowcount = -1

    def execute(self, sql: str, params=None) -> None:
        if sql.startswith("SET LOCAL synchronous_commit = "):
            self._conn._ensure_tx()
            setting = sql.split("=", 1)[1].strip().strip("'")
            self._conn.sync_commits.append(setting)
            self.rowcount = 0
            return
        translated = sql.replace("JSONB", "TEXT").replace("%s", "?")
        self._cur.execute(translated, () if params is None else params)
        self.rowcount = self._cur.rowcount

    def executemany(self, sql: str, seq_of_params) -> None:
        self._conn._ensure_tx()
        translated = sql.replace("%s", "?")
        total = 0
        for row in seq_of_params:
            json.loads(row[-1])
            self._cur.execute(translated, row)
            if self._cur.rowcount > 0:
                total += self._cur.rowcount
        self.rowcount = total

    def fetchone(self):
        return self._cur.fetchone()

    def fetchall(self):
        return self._cur.fetchall()

    def close(self) -> None:
        self._cur.close()

    def __enter__(self) -> "_SqlitePgCursor":
        return self

    def __exit__(self, *args) -> None:
        self.close()


class _SqlitePgConnection:
    """Transactional in-memory SQLite connection enforcing PostgresEsSink SQL and JSONB rules."""

    def __init__(self) -> None:
        self._db = sqlite3.connect(":memory:", isolation_level=None)
        self.sync_commits: list[str] = []

    def _ensure_tx(self) -> None:
        if not self._db.in_transaction:
            self._db.execute("BEGIN")

    def cursor(self) -> _SqlitePgCursor:
        return _SqlitePgCursor(self)

    def commit(self) -> None:
        if self._db.in_transaction:
            self._db.commit()

    def rollback(self) -> None:
        if self._db.in_transaction:
            self._db.rollback()

    def close(self) -> None:
        self._db.close()


@pytest.fixture()
def pg_env():
    """Yield `(conn, is_live_pg)` using real PostgreSQL when configured, else transactional SQLite."""
    dsn = os.environ.get("URTLOG_TEST_POSTGRES_DSN", "").strip()
    if not dsn:
        conn = _SqlitePgConnection()
        try:
            yield conn, False
        finally:
            conn.close()
        return

    import psycopg

    schema = f"urtlog_live_{uuid.uuid4().hex[:12]}"
    conn = psycopg.connect(dsn, connect_timeout=5)
    try:
        with conn.cursor() as cur:
            cur.execute(f'CREATE SCHEMA "{schema}"')
            cur.execute(f'SET search_path TO "{schema}", public')
        conn.commit()
        yield conn, True
    finally:
        try:
            conn.rollback()
        except Exception:
            pass
        try:
            with conn.cursor() as cur:
                cur.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
            conn.commit()
        except Exception:
            pass
        conn.close()


def _sample_event_row(index: int, *, record_json: str | None = None) -> EventProjectionRow:
    return EventProjectionRow(
        seq=index + 1,
        event_id=f"ev-live-{index:04d}",
        kind="log",
        source="pg-live-test",
        at_us=1_700_000_000_000_000 + index,
        time_path="t/2023/11/14/22/13/20.000000",
        uri_raw="proc://svc/pg/sync",
        op_path="op/proc/svc/pg/sync",
        status="succeeded",
        stage="completed",
        log_type="lifecycle",
        repository=None,
        actor="tester",
        sensitivity="internal",
        run_id="run-live-1",
        parent_run_id=None,
        call_path=f"/ev-live-{index:04d}",
        commissioned_by="tester",
        executed_by="tester",
        causation_id=None,
        summary=f"live event {index}",
        prev_hash=None,
        chain_hash=None,
        record_json=record_json if record_json is not None else f'{{"event_id":"ev-live-{index:04d}"}}',
    )


def _sample_audit_row(index: int) -> AuditProjectionRow:
    return AuditProjectionRow(
        seq=index + 1,
        audit_id=f"au-live-{index:04d}",
        at_us=1_700_000_000_000_000 + index,
        time_path="t/2023/11/14/22/13/20.000000",
        accessor="agent:tester",
        target_kind="uri",
        target_ref="proc://svc/pg/sync",
        target_path="svc/pg/sync",
        action="read",
        decision="ALLOW",
        matched_rule="allow",
        reason="live-test",
        commissioned_by="tester",
        run_id="run-live-1",
        entry_json=f'{{"audit_id":"au-live-{index:04d}"}}',
    )


def test_live_postgres_ensure_schema_idempotent_and_indexes_exist(pg_env) -> None:
    conn, is_live_pg = pg_env
    sink = PostgresEsSink(conn, audit_lanes=16)
    sink.ensure_schema()
    sink.ensure_schema()

    with conn.cursor() as cur:
        if is_live_pg:
            cur.execute("SELECT tablename FROM pg_tables WHERE schemaname = current_schema()")
            tables = {row[0] for row in cur.fetchall()}
            cur.execute("SELECT indexname FROM pg_indexes WHERE schemaname = current_schema()")
            indexes = {row[0] for row in cur.fetchall()}
        else:
            cur.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
            tables = {row[0] for row in cur.fetchall()}
            cur.execute("SELECT name FROM sqlite_master WHERE type = 'index'")
            indexes = {row[0] for row in cur.fetchall()}

    assert {"urtlog_events", "urtlog_audit_lanes", "urtlog_replication_watermark"} <= tables
    assert {
        "idx_pg_urtlog_events_at_status",
        "idx_pg_urtlog_events_run_id",
        "idx_pg_urtlog_audit_target",
    } <= indexes


def test_live_postgres_replicator_sync_idempotency_and_jsonb_roundtrip(pg_env, tmp_path: Path) -> None:
    conn, is_live_pg = pg_env
    store = UrtLogStore(tmp_path / "store")
    db_path = store.db_path
    try:
        base_us = 1_700_000_000_000_000
        for idx in range(3):
            store.append(
                UrtEventRecord(
                    event_id=f"ev-pg-{idx:03d}",
                    kind="log",
                    source="pg-live",
                    urt=UrtTime(at_us=base_us + idx),
                    uri=OperationUri.parse("proc://svc/pg/step"),
                    status="succeeded",
                    summary=f"pg sync {idx}",
                )
            )
            store.record_audit(
                AccessAuditEntry(
                    audit_id=f"au-pg-{idx:03d}",
                    at_us=base_us + idx,
                    time_path="2023/11",
                    accessor="agent:pg",
                    accessor_groups=("operators",),
                    accessor_roles=("reader",),
                    target_kind="uri",
                    target_ref="proc://svc/pg/step",
                    target_path="svc/pg/step",
                    action="read",
                    decision="ALLOW",
                    matched_rule="allow-operators",
                    reason="pg-live-test",
                    commissioned_by="system",
                    run_id=f"run-{idx}",
                )
            )
    finally:
        store.close()

    sink = PostgresEsSink(conn, audit_lanes=16)
    sink.ensure_schema()
    replicator = CqrsReplicator(db_path)
    wm_path = tmp_path / "watermark.json"

    first = replicator.sync_once([sink], watermark_path=wm_path, verify_chain=True)
    assert first.chain_verified is True
    assert first.events_read == 3
    assert first.events_written == 3
    assert first.audits_read == 3
    assert first.audits_written == 3
    assert replicator.replication_lag(first.watermark) == {
        "source_max_event_seq": 3,
        "source_max_audit_seq": 3,
        "events_lag": 0,
        "audits_lag": 0,
    }

    with conn.cursor() as cur:
        cur.execute("SELECT event_id, record_json FROM urtlog_events ORDER BY seq ASC")
        event_rows = cur.fetchall()
        cur.execute("SELECT lane, audit_id FROM urtlog_audit_lanes ORDER BY seq ASC")
        audit_rows = cur.fetchall()
        if is_live_pg:
            cur.execute("SELECT event_id, record_json->>'event_id' FROM urtlog_events ORDER BY seq ASC")
            assert cur.fetchall() == [(f"ev-pg-{i:03d}", f"ev-pg-{i:03d}") for i in range(3)]

    decoded = [
        (ev_id, json.loads(raw) if isinstance(raw, str) else raw)
        for ev_id, raw in event_rows
    ]
    assert [(ev_id, payload["event_id"]) for ev_id, payload in decoded] == [
        (f"ev-pg-{i:03d}", f"ev-pg-{i:03d}") for i in range(3)
    ]
    assert audit_rows == [(audit_lane_for(f"au-pg-{i:03d}", 16), f"au-pg-{i:03d}") for i in range(3)]

    second = replicator.sync_once([sink], watermark=ReplicationWatermark(), verify_chain=True)
    assert second.events_read == 3
    assert second.events_written == 0
    assert second.audits_read == 3
    assert second.audits_written == 0
    with conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM urtlog_events")
        assert cur.fetchone()[0] == 3
        cur.execute("SELECT COUNT(*) FROM urtlog_audit_lanes")
        assert cur.fetchone()[0] == 3


def test_live_postgres_transaction_rollback_on_invalid_jsonb(pg_env) -> None:
    conn, _ = pg_env
    sink = PostgresEsSink(conn, audit_lanes=16)
    sink.ensure_schema()

    rows = [
        _sample_event_row(0),
        _sample_event_row(1, record_json="{invalid-json"),
    ]
    with pytest.raises(Exception):
        sink.write_events(rows)

    with conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM urtlog_events")
        assert cur.fetchone()[0] == 0


def test_live_postgres_adapter_batch_benchmark_and_sync_modes(pg_env) -> None:
    conn, is_live_pg = pg_env
    sink = PostgresEsSink(
        conn,
        audit_lanes=16,
        event_sync_commit="local",
        audit_sync_commit="off",
    )
    sink.ensure_schema()

    events = [_sample_event_row(i) for i in range(200)]
    audits = [_sample_audit_row(i) for i in range(50)]

    started = time.perf_counter()
    ev_written = sink.write_events(events)
    au_written = sink.write_audits(audits)
    elapsed = time.perf_counter() - started

    assert elapsed > 0
    assert ev_written == 200
    assert au_written == 50
    if not is_live_pg:
        assert "local" in conn.sync_commits
        assert "off" in conn.sync_commits

    with conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM urtlog_events")
        assert cur.fetchone()[0] == 200
        cur.execute("SELECT COUNT(*) FROM urtlog_audit_lanes")
        assert cur.fetchone()[0] == 50
