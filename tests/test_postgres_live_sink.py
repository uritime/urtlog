"""Live PostgreSQL integration tests for PostgresEsSink (LOG-011)."""
from __future__ import annotations

import os
from pathlib import Path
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


@pytest.fixture()
def pg_conn():
    """Connect to a test PostgreSQL instance inside a disposable isolated schema."""
    dsn = os.environ.get("URTLOG_TEST_POSTGRES_DSN", "").strip()
    if not dsn:
        pytest.skip("set URTLOG_TEST_POSTGRES_DSN to run live PostgreSQL sink tests")
    psycopg = pytest.importorskip("psycopg")
    schema = f"urtlog_live_{uuid.uuid4().hex[:12]}"
    conn = psycopg.connect(dsn, connect_timeout=5)
    try:
        with conn.cursor() as cur:
            cur.execute(f'CREATE SCHEMA "{schema}"')
            cur.execute(f'SET search_path TO "{schema}", public')
        conn.commit()
        yield conn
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


def test_live_postgres_ensure_schema_idempotent_and_indexes_exist(pg_conn) -> None:
    sink = PostgresEsSink(pg_conn, audit_lanes=16)
    sink.ensure_schema()
    sink.ensure_schema()

    with pg_conn.cursor() as cur:
        cur.execute(
            "SELECT tablename FROM pg_tables WHERE schemaname = current_schema()"
        )
        tables = {row[0] for row in cur.fetchall()}
        cur.execute(
            "SELECT indexname FROM pg_indexes WHERE schemaname = current_schema()"
        )
        indexes = {row[0] for row in cur.fetchall()}

    assert {"urtlog_events", "urtlog_audit_lanes", "urtlog_replication_watermark"} <= tables
    assert {
        "idx_pg_urtlog_events_at_status",
        "idx_pg_urtlog_events_run_id",
        "idx_pg_urtlog_audit_target",
    } <= indexes


def test_live_postgres_replicator_sync_idempotency_and_jsonb_roundtrip(pg_conn, tmp_path: Path) -> None:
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

    sink = PostgresEsSink(pg_conn, audit_lanes=16)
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

    with pg_conn.cursor() as cur:
        cur.execute("SELECT event_id, record_json->>'event_id' FROM urtlog_events ORDER BY seq ASC")
        event_rows = cur.fetchall()
        cur.execute("SELECT lane, audit_id FROM urtlog_audit_lanes ORDER BY seq ASC")
        audit_rows = cur.fetchall()

    assert event_rows == [(f"ev-pg-{i:03d}", f"ev-pg-{i:03d}") for i in range(3)]
    assert audit_rows == [(audit_lane_for(f"au-pg-{i:03d}", 16), f"au-pg-{i:03d}") for i in range(3)]

    second = replicator.sync_once([sink], watermark=ReplicationWatermark(), verify_chain=True)
    assert second.events_read == 3
    assert second.events_written == 0
    assert second.audits_read == 3
    assert second.audits_written == 0
    with pg_conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM urtlog_events")
        assert cur.fetchone()[0] == 3
        cur.execute("SELECT COUNT(*) FROM urtlog_audit_lanes")
        assert cur.fetchone()[0] == 3


def test_live_postgres_transaction_rollback_on_invalid_jsonb(pg_conn) -> None:
    sink = PostgresEsSink(pg_conn, audit_lanes=16)
    sink.ensure_schema()

    rows = [
        _sample_event_row(0),
        _sample_event_row(1, record_json="{invalid-json"),
    ]
    with pytest.raises(Exception):
        sink.write_events(rows)

    with pg_conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM urtlog_events")
        assert cur.fetchone()[0] == 0


def test_live_postgres_adapter_batch_benchmark_and_sync_modes(pg_conn) -> None:
    sink = PostgresEsSink(
        pg_conn,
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

    with pg_conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM urtlog_events")
        assert cur.fetchone()[0] == 200
        cur.execute("SELECT COUNT(*) FROM urtlog_audit_lanes")
        assert cur.fetchone()[0] == 50
