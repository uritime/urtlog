"""Tests for read-only CQRS SQLite offload to Postgres, ClickHouse, and NDJSON partitions."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

import pytest

from urtlog import chain
from urtlog.cqrs_sink import (
    ClickHouseHttpSink,
    CqrsReplicator,
    NdjsonPartitionSink,
    PostgresEsSink,
    ReplicationWatermark,
    audit_lane_for,
    load_watermark,
    save_watermark,
)
from urtlog.dsl import OperationUri, UrtEventRecord, UrtTime
from urtlog.security import AccessAuditEntry
from urtlog.store import UrtLogStore

DAY1_US = 1_700_000_000_000_000  # 2023-11-14T22:13:20Z
DAY2_US = DAY1_US + 86_400_000_000  # 2023-11-15T22:13:20Z


def _make_record(i: int, at_us: int) -> UrtEventRecord:
    return UrtEventRecord(
        event_id=f"ev-cqrs-{i:03d}",
        kind="log",
        source="cqrs-test",
        urt=UrtTime(at_us=at_us),
        uri=OperationUri.parse("proc://svc/pipeline/step"),
        status="succeeded",
        summary=f"event {i}",
    )


def _make_audit(i: int, at_us: int) -> AccessAuditEntry:
    return AccessAuditEntry(
        audit_id=f"au-cqrs-{i:03d}",
        at_us=at_us,
        time_path="2023/11",
        accessor="agent:test",
        accessor_groups=("operators",),
        accessor_roles=("reader",),
        target_kind="uri",
        target_ref="proc://svc/pipeline/step",
        target_path="svc/pipeline/step",
        action="read",
        decision="ALLOW",
        matched_rule="allow-operators",
        reason="matched test policy",
        commissioned_by="system",
        run_id=f"run-{i}",
    )


def _populated_store(tmp_path: Path) -> tuple[UrtLogStore, Path]:
    state_dir = tmp_path / "state"
    store = UrtLogStore(state_dir)
    timestamps = [DAY1_US + 1, DAY1_US + 2, DAY2_US + 1]
    for i, ts in enumerate(timestamps):
        store.append(_make_record(i, ts))
        store.record_audit(_make_audit(i, ts))
    return store, store.db_path


class _FakeCursor:
    def __init__(self, conn: "_FakeConnection") -> None:
        self._conn = conn
        self.rowcount = 0

    def execute(self, sql: str, params: tuple | None = None) -> None:
        self._conn.executed.append((sql, params))
        if self._conn.fail_on and self._conn.fail_on in sql:
            raise RuntimeError("simulated db error")

    def executemany(self, sql: str, seq_of_params: list[tuple]) -> None:
        if self._conn.fail_on and self._conn.fail_on in sql:
            raise RuntimeError("simulated batch write error")
        self._conn.executed.append((sql, list(seq_of_params)))
        self.rowcount = len(seq_of_params)

    def close(self) -> None:
        return None


class _FakeConnection:
    def __init__(self, *, fail_on: str | None = None) -> None:
        self.fail_on = fail_on
        self.executed: list[tuple[str, object]] = []
        self.commits = 0
        self.rollbacks = 0

    def cursor(self) -> _FakeCursor:
        return _FakeCursor(self)

    def commit(self) -> None:
        self.commits += 1

    def rollback(self) -> None:
        self.rollbacks += 1


def test_replicator_ndjson_batches_watermark_resume_and_lag(tmp_path: Path) -> None:
    store, db_path = _populated_store(tmp_path)
    store.close()
    ndjson_dir = tmp_path / "ndjson"
    wm_path = tmp_path / "wm" / "watermark.json"
    sink = NdjsonPartitionSink(ndjson_dir)
    replicator = CqrsReplicator(db_path)

    lag0 = replicator.replication_lag(load_watermark(wm_path))
    assert lag0 == {"source_max_event_seq": 3, "source_max_audit_seq": 3, "events_lag": 3, "audits_lag": 3}

    b1 = replicator.sync_once([sink], watermark_path=wm_path, batch_size=2)
    assert (b1.events_read, b1.events_written, b1.audits_read, b1.audits_written) == (2, 2, 2, 2)
    assert b1.watermark.last_event_seq == 2
    assert b1.watermark.last_audit_seq == 2
    assert b1.chain_verified is True
    assert replicator.replication_lag(b1.watermark) == {
        "source_max_event_seq": 3, "source_max_audit_seq": 3, "events_lag": 1, "audits_lag": 1,
    }

    b2 = replicator.sync_once([sink], watermark_path=wm_path, batch_size=2)
    assert (b2.events_read, b2.events_written, b2.audits_read, b2.audits_written) == (1, 1, 1, 1)
    assert b2.watermark.last_event_seq == 3
    assert b2.watermark.last_audit_seq == 3
    assert replicator.replication_lag(load_watermark(wm_path))["events_lag"] == 0

    b3 = replicator.sync_once([sink], watermark_path=wm_path, batch_size=2)
    assert (b3.events_read, b3.audits_read) == (0, 0)

    day1_events = [json.loads(line) for line in (ndjson_dir / "2023-11-14" / "events.ndjson").read_text().splitlines()]
    day2_events = [json.loads(line) for line in (ndjson_dir / "2023-11-15" / "events.ndjson").read_text().splitlines()]
    day1_audits = [json.loads(line) for line in (ndjson_dir / "2023-11-14" / "access_audit.ndjson").read_text().splitlines()]
    assert [row["event_id"] for row in day1_events] == ["ev-cqrs-000", "ev-cqrs-001"]
    assert [row["event_id"] for row in day2_events] == ["ev-cqrs-002"]
    assert len(day1_audits) == 2


def test_replicator_detects_tampered_chain_before_sink_write(tmp_path: Path) -> None:
    store, db_path = _populated_store(tmp_path)
    store.conn.execute("UPDATE event_chain SET chain_hash = 'deadbeef' WHERE event_id = 'ev-cqrs-001'")
    store.conn.commit()
    store.close()

    ndjson_dir = tmp_path / "ndjson"
    wm_path = tmp_path / "watermark.json"
    replicator = CqrsReplicator(db_path)

    with pytest.raises(ValueError, match="URTLOG-CQRS-CHAIN-MISMATCH"):
        replicator.sync_once([NdjsonPartitionSink(ndjson_dir)], watermark_path=wm_path, verify_chain=True)

    assert not wm_path.exists()
    assert not ndjson_dir.exists()


def test_postgres_es_sink_lanes_sync_commit_and_rollback(tmp_path: Path) -> None:
    store, db_path = _populated_store(tmp_path)
    store.close()
    conn = _FakeConnection()
    sink = PostgresEsSink(conn, audit_lanes=16, event_sync_commit="on", audit_sync_commit="off")
    sink.ensure_schema()

    res = CqrsReplicator(db_path).sync_once([sink], batch_size=10)
    assert res.events_written == 3
    assert res.audits_written == 3
    sql_texts = [sql for sql, _ in conn.executed]
    assert any("CREATE TABLE IF NOT EXISTS urtlog_audit_lanes" in sql for sql in sql_texts)
    assert "SET LOCAL synchronous_commit = 'on'" in sql_texts
    assert "SET LOCAL synchronous_commit = 'off'" in sql_texts
    event_inserts = [p for sql, p in conn.executed if "INSERT INTO urtlog_events" in sql]
    audit_inserts = [p for sql, p in conn.executed if "INSERT INTO urtlog_audit_lanes" in sql]
    assert "ON CONFLICT (event_id) DO NOTHING" in next(sql for sql, _ in conn.executed if "INSERT INTO urtlog_events" in sql)
    assert len(event_inserts[0]) == 3
    lanes = [row[0] for row in audit_inserts[0]]
    assert lanes == [audit_lane_for(f"au-cqrs-{i:03d}", 16) for i in range(3)]
    assert all(0 <= lane < 16 for lane in lanes)

    failing_conn = _FakeConnection(fail_on="INSERT INTO urtlog_audit_lanes")
    failing_sink = PostgresEsSink(failing_conn)
    with pytest.raises(RuntimeError, match="simulated batch write error"):
        CqrsReplicator(db_path).sync_once([failing_sink], batch_size=10)
    assert failing_conn.rollbacks == 1
    assert failing_conn.commits == 1

    with pytest.raises(ValueError):
        audit_lane_for("x", 3)
    with pytest.raises(ValueError):
        PostgresEsSink(conn, event_sync_commit="invalid")


def test_clickhouse_http_sink_and_error_handling(tmp_path: Path) -> None:
    store, db_path = _populated_store(tmp_path)
    store.close()
    received: list[dict[str, object]] = []
    fail_mode = {"fail": False}

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length).decode("utf-8")
            qs = parse_qs(urlsplit(self.path).query)
            received.append({
                "query": qs.get("query", [""])[0],
                "db": self.headers.get("X-ClickHouse-Database"),
                "user": self.headers.get("X-ClickHouse-User"),
                "body": body,
            })
            status = 500 if fail_mode["fail"] else 200
            self.send_response(status)
            self.end_headers()
            self.wfile.write(b"error" if status == 500 else b"")

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return None

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        endpoint = f"http://127.0.0.1:{server.server_address[1]}"
        sink = ClickHouseHttpSink(endpoint, database="urtlog_analytics", user="writer")
        sink.ensure_schema()
        res = CqrsReplicator(db_path).sync_once([sink], batch_size=10)
        assert (res.events_written, res.audits_written) == (3, 3)
        assert len(received) == 4
        assert received[2]["query"] == "INSERT INTO urtlog_events FORMAT JSONEachRow"
        assert received[2]["db"] == "urtlog_analytics"
        assert received[2]["user"] == "writer"
        ev_lines = [json.loads(line) for line in str(received[2]["body"]).splitlines()]
        assert [row["event_id"] for row in ev_lines] == ["ev-cqrs-000", "ev-cqrs-001", "ev-cqrs-002"]

        fail_mode["fail"] = True
        with pytest.raises(HTTPError) as exc_info:
            CqrsReplicator(db_path).sync_once([sink], batch_size=10)
        assert exc_info.value.code == 500
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    for bad_url in ("file:///tmp/ch", "http://user:pass@127.0.0.1:8123", "ftp://127.0.0.1:8123"):
        with pytest.raises(ValueError):
            ClickHouseHttpSink(bad_url)


def test_watermark_atomic_persistence_and_symlink_rejection(tmp_path: Path) -> None:
    wm_path = tmp_path / "wm.json"
    wm = ReplicationWatermark(last_event_seq=12, last_audit_seq=7, last_chain_hash=chain.GENESIS, updated_at_us=DAY1_US)
    save_watermark(wm_path, wm)
    assert load_watermark(wm_path) == wm

    sym_wm = tmp_path / "sym-wm.json"
    sym_wm.symlink_to(wm_path)
    with pytest.raises(ValueError, match="symlink"):
        load_watermark(sym_wm)
    with pytest.raises(ValueError, match="symlink"):
        save_watermark(sym_wm, wm)

    ndjson_sym = tmp_path / "sym-ndjson"
    ndjson_sym.symlink_to(tmp_path)
    with pytest.raises(ValueError, match="symlink"):
        NdjsonPartitionSink(ndjson_sym).ensure_schema()


def test_clickhouse_http_sink_blocks_redirects_bypasses_loopback_proxy_and_caps_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import urtlog.cqrs_sink as cqrs_sink_mod

    leaked_headers: list[dict[str, str]] = []
    mode = {"action": "ok"}

    class _SinkHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length > 0:
                self.rfile.read(length)
            leaked_headers.append(dict(self.headers))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_a: object) -> None:
            return None

    class _MainHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length > 0:
                self.rfile.read(length)
            if mode["action"] == "redirect":
                self.send_response(302)
                self.send_header("Location", sink_url)
                self.end_headers()
            elif mode["action"] == "big":
                payload = b"x" * 128
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

        def log_message(self, *_a: object) -> None:
            return None

    sink_srv = ThreadingHTTPServer(("127.0.0.1", 0), _SinkHandler)
    main_srv = ThreadingHTTPServer(("127.0.0.1", 0), _MainHandler)
    threading.Thread(target=sink_srv.serve_forever, daemon=True).start()
    threading.Thread(target=main_srv.serve_forever, daemon=True).start()
    sink_url = f"http://127.0.0.1:{sink_srv.server_port}"
    main_url = f"http://127.0.0.1:{main_srv.server_port}"
    try:
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
        monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
        ch = ClickHouseHttpSink(main_url, user="writer", password="test-ch-placeholder")
        ch._post("SELECT 1")

        mode["action"] = "redirect"
        with pytest.raises(HTTPError) as exc_info:
            ch._post("SELECT 1")
        assert exc_info.value.code == 302
        assert leaked_headers == []

        mode["action"] = "big"
        monkeypatch.setattr(cqrs_sink_mod, "_MAX_CLICKHOUSE_RESPONSE_BYTES", 32)
        with pytest.raises(ValueError, match="exceeded size limit"):
            ch._post("SELECT 1")
    finally:
        main_srv.shutdown()
        main_srv.server_close()
        sink_srv.shutdown()
        sink_srv.server_close()
