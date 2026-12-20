"""LOG-011 shared CQRS sink contract tests across Postgres, ClickHouse and NDJSON."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
from urllib.parse import parse_qs, urlsplit

from urtlog.cqrs_sink import (
    AuditProjectionRow,
    ClickHouseHttpSink,
    EventProjectionRow,
    NdjsonPartitionSink,
    PostgresEsSink,
)


def _events():
    return [
        EventProjectionRow(
            seq=1, event_id="ev-1", kind="log", source="contract", at_us=1_700_000_000_000_000,
            time_path="t/2023/11/14/22/13/20.000000", uri_raw="proc://svc/job/run",
            op_path="op/proc/svc/job/run", status="succeeded", stage="completed",
            log_type="lifecycle", repository=None, actor="contract",
            sensitivity="internal", run_id="run-1", parent_run_id=None, call_path="/ev-1",
            commissioned_by="contract", executed_by="contract", causation_id=None,
            summary="event 1", prev_hash=None, chain_hash=None, record_json='{"event_id":"ev-1"}',
        ),
        EventProjectionRow(
            seq=2, event_id="ev-2", kind="log", source="contract", at_us=1_700_000_001_000_000,
            time_path="t/2023/11/14/22/13/21.000000", uri_raw="proc://svc/job/run",
            op_path="op/proc/svc/job/run", status="succeeded", stage="completed",
            log_type="lifecycle", repository=None, actor="contract",
            sensitivity="internal", run_id="run-1", parent_run_id=None, call_path="/ev-2",
            commissioned_by="contract", executed_by="contract", causation_id="ev-1",
            summary="event 2", prev_hash=None, chain_hash=None, record_json='{"event_id":"ev-2"}',
        ),
    ]


def _audits():
    return [
        AuditProjectionRow(
            seq=1, audit_id="au-1", at_us=1_700_000_000_000_000,
            time_path="t/2023/11/14/22/13/20.000000", accessor="agent:contract",
            target_kind="uri", target_ref="proc://svc/job/run", target_path="svc/job/run",
            action="read", decision="ALLOW", matched_rule="allow", reason="contract",
            commissioned_by="contract", run_id="run-1", entry_json='{"audit_id":"au-1"}',
        ),
        AuditProjectionRow(
            seq=2, audit_id="au-2", at_us=1_700_000_001_000_000,
            time_path="t/2023/11/14/22/13/21.000000", accessor="agent:contract",
            target_kind="uri", target_ref="proc://svc/job/run", target_path="svc/job/run",
            action="read", decision="ALLOW", matched_rule="allow", reason="contract",
            commissioned_by="contract", run_id="run-1", entry_json='{"audit_id":"au-2"}',
        ),
    ]


def _assert_common_contract(sink, verify) -> None:
    for method in ("ensure_schema", "write_events", "write_audits", "flush"):
        assert callable(getattr(sink, method, None))
    sink.ensure_schema()
    sink.ensure_schema()
    assert sink.write_events([]) == 0
    assert sink.write_audits([]) == 0
    assert sink.write_events(_events()) == 2
    assert sink.write_audits(_audits()) == 2
    assert sink.flush() is None
    verify()


class _FakeCursor:
    def __init__(self, conn: "_FakeConnection") -> None:
        self._conn = conn
        self.rowcount = 0

    def execute(self, sql, params=None):
        self._conn.executed.append((sql, params))
        if self._conn.fail_on and self._conn.fail_on in sql:
            raise RuntimeError("simulated db error")

    def executemany(self, sql, seq_of_params):
        if self._conn.fail_on and self._conn.fail_on in sql:
            raise RuntimeError("simulated batch write error")
        self._conn.executed.append((sql, list(seq_of_params)))
        self.rowcount = len(seq_of_params)

    def close(self):
        return None


class _FakeConnection:
    def __init__(self, *, fail_on: str | None = None) -> None:
        self.fail_on = fail_on
        self.executed: list[tuple[str, object]] = []
        self.commits = 0
        self.rollbacks = 0

    def cursor(self):
        return _FakeCursor(self)

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1


def test_ndjson_sink_satisfies_shared_contract(tmp_path: Path):
    sink = NdjsonPartitionSink(tmp_path / "ndjson")

    def verify():
        assert_ndjson(tmp_path / "ndjson" / "2023-11-14" / "events.ndjson", "event_id", ["ev-1", "ev-2"])
        assert_ndjson(tmp_path / "ndjson" / "2023-11-14" / "access_audit.ndjson", "audit_id", ["au-1", "au-2"])

    _assert_common_contract(sink, verify)


def assert_ndjson(path: Path, key: str, expected: list[str]) -> None:
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert [row[key] for row in rows] == expected


def test_postgres_sink_satisfies_shared_contract_and_rolls_back():
    conn = _FakeConnection()
    sink = PostgresEsSink(conn, audit_lanes=16)

    def verify():
        sqls = [sql for sql, _ in conn.executed]
        assert any("CREATE TABLE IF NOT EXISTS urtlog_events" in sql for sql in sqls)
        assert any("INSERT INTO urtlog_events" in sql for sql in sqls)
        assert any("INSERT INTO urtlog_audit_lanes" in sql for sql in sqls)
        assert conn.commits > 0 and conn.rollbacks == 0

    _assert_common_contract(sink, verify)
    failing = _FakeConnection(fail_on="INSERT INTO urtlog_audit_lanes")
    failing_sink = PostgresEsSink(failing)
    failing_sink.ensure_schema()
    try:
        failing_sink.write_audits(_audits())
    except RuntimeError:
        pass
    else:
        raise AssertionError("failed Postgres audit batch did not raise")
    assert failing.rollbacks == 1


def test_clickhouse_sink_satisfies_shared_contract():
    received: list[dict[str, object]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length).decode("utf-8")
            qs = parse_qs(urlsplit(self.path).query)
            received.append({"query": qs.get("query", [""])[0], "body": body})
            self.send_response(200)
            self.end_headers()

        def log_message(self, format, *args):  # noqa: A002
            return None

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        sink = ClickHouseHttpSink(f"http://127.0.0.1:{server.server_address[1]}")

        def verify():
            assert any(item["query"].startswith("CREATE TABLE IF NOT EXISTS urtlog_events") for item in received)
            assert any(item["query"] == "INSERT INTO urtlog_events FORMAT JSONEachRow" for item in received)
            assert any(item["query"] == "INSERT INTO urtlog_access_audit FORMAT JSONEachRow" for item in received)

        _assert_common_contract(sink, verify)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
