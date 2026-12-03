"""Incremental read-only CQRS offload from SQLite to Postgres, ClickHouse, and NDJSON."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import sqlite3
from tempfile import mkstemp
import time
from typing import Any, Iterator, Protocol, Sequence
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .chain import GENESIS, link_hash

_MAX_CLICKHOUSE_RESPONSE_BYTES = 1024 * 1024


class _NoRedirect(HTTPRedirectHandler):
    """Reject HTTP redirects so ClickHouse credentials cannot leak across hops."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _is_loopback_host(host: str | None) -> bool:
    """Return True when host resolves cleanly to a loopback address."""
    text = (host or "").strip().lower()
    if text in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return bool(ipaddress.ip_address(text).is_loopback)
    except ValueError:
        return False

_VALID_SYNC_COMMIT = frozenset({"on", "local", "off", "remote_write"})
_EVENT_FIELDS = (
    "seq", "event_id", "kind", "source", "at_us", "time_path", "uri_raw", "op_path",
    "status", "stage", "log_type", "repository", "actor", "sensitivity", "run_id",
    "parent_run_id", "call_path", "commissioned_by", "executed_by", "causation_id",
    "summary", "prev_hash", "chain_hash", "record_json",
)
_AUDIT_FIELDS = (
    "seq", "audit_id", "at_us", "time_path", "accessor", "target_kind", "target_ref",
    "target_path", "action", "decision", "matched_rule", "reason", "commissioned_by",
    "run_id", "entry_json",
)
_EVENT_COLUMNS = ",".join(_EVENT_FIELDS)
_AUDIT_COLUMNS = ",".join(_AUDIT_FIELDS)

POSTGRES_SCHEMA_SQL = (
    "CREATE TABLE IF NOT EXISTS urtlog_events ("
    "seq BIGINT NOT NULL, event_id TEXT PRIMARY KEY, kind TEXT NOT NULL, source TEXT NOT NULL, "
    "at_us BIGINT NOT NULL, time_path TEXT NOT NULL, uri_raw TEXT NOT NULL, op_path TEXT NOT NULL, "
    "status TEXT NOT NULL, stage TEXT NOT NULL, log_type TEXT NOT NULL, repository TEXT, "
    "actor TEXT NOT NULL, sensitivity TEXT NOT NULL, run_id TEXT, parent_run_id TEXT, "
    "call_path TEXT NOT NULL, commissioned_by TEXT NOT NULL, executed_by TEXT NOT NULL, "
    "causation_id TEXT, summary TEXT NOT NULL, prev_hash TEXT, chain_hash TEXT, record_json JSONB NOT NULL);\n"
    "CREATE INDEX IF NOT EXISTS idx_pg_urtlog_events_at_status ON urtlog_events (at_us DESC, status);\n"
    "CREATE INDEX IF NOT EXISTS idx_pg_urtlog_events_run_id ON urtlog_events (run_id, at_us);\n"
    "CREATE TABLE IF NOT EXISTS urtlog_audit_lanes ("
    "lane SMALLINT NOT NULL, audit_id TEXT NOT NULL, seq BIGINT NOT NULL, at_us BIGINT NOT NULL, "
    "time_path TEXT NOT NULL, accessor TEXT NOT NULL, target_kind TEXT NOT NULL, target_ref TEXT NOT NULL, "
    "target_path TEXT NOT NULL, action TEXT NOT NULL, decision TEXT NOT NULL, matched_rule TEXT NOT NULL, "
    "reason TEXT NOT NULL, commissioned_by TEXT, run_id TEXT, entry_json JSONB NOT NULL, PRIMARY KEY (lane, audit_id));\n"
    "CREATE INDEX IF NOT EXISTS idx_pg_urtlog_audit_target ON urtlog_audit_lanes (target_path, at_us DESC);\n"
    "CREATE TABLE IF NOT EXISTS urtlog_replication_watermark ("
    "stream_name TEXT PRIMARY KEY, last_event_seq BIGINT NOT NULL, last_audit_seq BIGINT NOT NULL, "
    "last_chain_hash TEXT NOT NULL, updated_at_us BIGINT NOT NULL);"
)

CLICKHOUSE_SCHEMA_SQL = (
    "CREATE TABLE IF NOT EXISTS urtlog_events ("
    "seq UInt64, event_id String, kind LowCardinality(String), source String, at_us Int64, "
    "time_path String, uri_raw String, op_path String, status LowCardinality(String), "
    "stage LowCardinality(String), log_type LowCardinality(String), repository Nullable(String), "
    "actor String, sensitivity LowCardinality(String), run_id Nullable(String), parent_run_id Nullable(String), "
    "call_path String, commissioned_by String, executed_by String, causation_id Nullable(String), "
    "summary String, prev_hash Nullable(String), chain_hash Nullable(String), record_json String"
    ") ENGINE = ReplacingMergeTree(seq) PARTITION BY toYYYYMM(fromUnixTimestamp64Micro(at_us)) ORDER BY (event_id)",
    "CREATE TABLE IF NOT EXISTS urtlog_access_audit ("
    "seq UInt64, audit_id String, at_us Int64, time_path String, accessor String, "
    "target_kind LowCardinality(String), target_ref String, target_path String, "
    "action LowCardinality(String), decision LowCardinality(String), matched_rule String, "
    "reason String, commissioned_by Nullable(String), run_id Nullable(String), entry_json String"
    ") ENGINE = ReplacingMergeTree(seq) PARTITION BY toYYYYMM(fromUnixTimestamp64Micro(at_us)) ORDER BY (audit_id)",
)


@dataclass(frozen=True, slots=True)
class _DictRow:
    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class EventProjectionRow(_DictRow):
    """Flattened event projection row ready for Postgres, ClickHouse, or NDJSON sinks."""
    seq: int; event_id: str; kind: str; source: str; at_us: int; time_path: str
    uri_raw: str; op_path: str; status: str; stage: str; log_type: str; repository: str | None
    actor: str; sensitivity: str; run_id: str | None; parent_run_id: str | None; call_path: str
    commissioned_by: str; executed_by: str; causation_id: str | None; summary: str
    prev_hash: str | None; chain_hash: str | None; record_json: str


@dataclass(frozen=True, slots=True)
class AuditProjectionRow(_DictRow):
    """Flattened access-audit projection row."""
    seq: int; audit_id: str; at_us: int; time_path: str; accessor: str; target_kind: str
    target_ref: str; target_path: str; action: str; decision: str; matched_rule: str
    reason: str; commissioned_by: str | None; run_id: str | None; entry_json: str


@dataclass(frozen=True, slots=True)
class ReplicationWatermark(_DictRow):
    """Durable replication checkpoint across SQLite events, audits, and hash chain."""
    last_event_seq: int = 0; last_audit_seq: int = 0
    last_chain_hash: str = GENESIS; updated_at_us: int = 0


@dataclass(frozen=True, slots=True)
class ReplicationBatchResult:
    """Summary returned by one `CqrsReplicator.sync_once()` cycle."""
    events_read: int; events_written: int; audits_read: int; audits_written: int
    watermark: ReplicationWatermark; chain_verified: bool


class CqrsSink(Protocol):
    """Target sink interface for replicated URTLog event and audit streams."""

    def ensure_schema(self) -> None: ...
    def write_events(self, rows: Sequence[EventProjectionRow]) -> int: ...
    def write_audits(self, rows: Sequence[AuditProjectionRow]) -> int: ...
    def flush(self) -> None: ...


def _reject_symlink(path: Path) -> None:
    if path.is_symlink():
        raise ValueError(f"Refusing symlinked path: {path}")


def _fsync_dir(path: Path) -> None:
    if os.name != "posix":
        return
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def load_watermark(path: Path) -> ReplicationWatermark:
    """Load replication watermark JSON from disk, refusing symlinks."""
    _reject_symlink(path)
    _reject_symlink(path.parent)
    if not path.exists():
        return ReplicationWatermark()
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"Invalid watermark payload in {path}")
    return ReplicationWatermark(
        last_event_seq=int(payload.get("last_event_seq", 0)),
        last_audit_seq=int(payload.get("last_audit_seq", 0)),
        last_chain_hash=str(payload.get("last_chain_hash") or GENESIS),
        updated_at_us=int(payload.get("updated_at_us", 0)),
    )


def save_watermark(path: Path, watermark: ReplicationWatermark) -> None:
    """Atomically write replication watermark JSON using mkstemp + fsync + replace."""
    _reject_symlink(path)
    _reject_symlink(path.parent)
    path.parent.mkdir(parents=True, exist_ok=True)
    _reject_symlink(path.parent)
    body = json.dumps(watermark.to_dict(), sort_keys=True, separators=(",", ":")) + "\n"
    fd, tmp_name = mkstemp(dir=path.parent, prefix=f".{path.name}.")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        _fsync_dir(path.parent)
    finally:
        tmp_path.unlink(missing_ok=True)


def audit_lane_for(audit_id: str, lanes: int = 16) -> int:
    """Return a deterministic shard lane in `[0, lanes)` for a power-of-2 lane count."""
    if isinstance(lanes, bool) or not isinstance(lanes, int) or lanes < 1 or lanes > 256 or (lanes & (lanes - 1)) != 0:
        raise ValueError("audit_lanes must be a power of 2 between 1 and 256")
    digest = hashlib.blake2b(audit_id.encode("utf-8"), digest_size=2).digest()
    return int.from_bytes(digest, "big") & (lanes - 1)


def _utc_day(at_us: int) -> str:
    sec, _ = divmod(int(at_us), 1_000_000)
    return datetime.fromtimestamp(sec, tz=timezone.utc).strftime("%Y-%m-%d")


class PostgresEsSink:
    """`wellmanifest/data-plane` postgres-es-v2 aligned sink over duck-typed DB-API 2.0."""

    _EVENT_SQL = f"INSERT INTO urtlog_events ({_EVENT_COLUMNS}) VALUES ({','.join(['%s'] * 24)}) ON CONFLICT (event_id) DO NOTHING"
    _AUDIT_SQL = f"INSERT INTO urtlog_audit_lanes (lane,{_AUDIT_COLUMNS}) VALUES ({','.join(['%s'] * 16)}) ON CONFLICT (lane, audit_id) DO NOTHING"

    def __init__(self, connection: Any, *, audit_lanes: int = 16, event_sync_commit: str = "on", audit_sync_commit: str = "off") -> None:
        audit_lane_for("probe", audit_lanes)
        if event_sync_commit not in _VALID_SYNC_COMMIT or audit_sync_commit not in _VALID_SYNC_COMMIT:
            raise ValueError(f"sync_commit must be one of {sorted(_VALID_SYNC_COMMIT)}")
        self._conn = connection
        self.audit_lanes = audit_lanes
        self.event_sync_commit = event_sync_commit
        self.audit_sync_commit = audit_sync_commit

    @contextmanager
    def _transaction(self, sync_commit: str) -> Iterator[Any]:
        cursor = self._conn.cursor()
        try:
            cursor.execute(f"SET LOCAL synchronous_commit = '{sync_commit}'")
            yield cursor
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise
        finally:
            close = getattr(cursor, "close", None)
            if callable(close):
                close()

    def ensure_schema(self) -> None:
        with self._transaction(self.event_sync_commit) as cur:
            for stmt in (s.strip() for s in POSTGRES_SCHEMA_SQL.split(";") if s.strip()):
                cur.execute(stmt)

    def _exec_batch(self, sql: str, params: list[tuple[Any, ...]], sync_commit: str) -> int:
        if not params:
            return 0
        with self._transaction(sync_commit) as cur:
            cur.executemany(sql, params)
            rc = getattr(cur, "rowcount", -1)
            return rc if isinstance(rc, int) and rc >= 0 else len(params)

    def write_events(self, rows: Sequence[EventProjectionRow]) -> int:
        return self._exec_batch(self._EVENT_SQL, [tuple(getattr(r, f) for f in _EVENT_FIELDS) for r in rows], self.event_sync_commit)

    def write_audits(self, rows: Sequence[AuditProjectionRow]) -> int:
        params = [(audit_lane_for(r.audit_id, self.audit_lanes), *(getattr(r, f) for f in _AUDIT_FIELDS)) for r in rows]
        return self._exec_batch(self._AUDIT_SQL, params, self.audit_sync_commit)

    def flush(self) -> None:
        return None


class ClickHouseHttpSink:
    """Analytical CQRS sink speaking ClickHouse HTTP JSONEachRow using stdlib urllib."""

    def __init__(self, endpoint_url: str, *, database: str = "default", user: str | None = None, password: str | None = None, timeout_seconds: float = 10.0) -> None:
        parsed = urlsplit(endpoint_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("ClickHouse endpoint_url must use http or https with a hostname")
        if parsed.username is not None or parsed.password is not None or parsed.fragment:
            raise ValueError("ClickHouse endpoint_url must not contain credentials or fragments")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.endpoint_url = endpoint_url.rstrip("/") or endpoint_url
        self.database, self.user, self.password, self.timeout_seconds = database, user, password, timeout_seconds

    def _post(self, query: str, body: bytes = b"") -> None:
        sep = "&" if "?" in self.endpoint_url else "?"
        url = f"{self.endpoint_url}{sep}{urlencode({'query': query})}"
        headers = {"X-ClickHouse-Database": self.database, "Content-Type": "application/x-ndjson; charset=utf-8"}
        if self.user is not None:
            headers["X-ClickHouse-User"] = self.user
        if self.password is not None:
            headers["X-ClickHouse-Key"] = self.password
        host = urlsplit(self.endpoint_url).hostname
        opener = build_opener(ProxyHandler({}), _NoRedirect()) if _is_loopback_host(host) else build_opener(_NoRedirect())
        with opener.open(Request(url, data=body, headers=headers, method="POST"), timeout=self.timeout_seconds) as resp:
            if len(resp.read(_MAX_CLICKHOUSE_RESPONSE_BYTES + 1)) > _MAX_CLICKHOUSE_RESPONSE_BYTES:
                raise ValueError("ClickHouse response exceeded size limit")

    def ensure_schema(self) -> None:
        for ddl in CLICKHOUSE_SCHEMA_SQL:
            self._post(ddl)

    def _write_ndjson(self, table: str, rows: Sequence[Any]) -> int:
        if not rows:
            return 0
        payload = "".join(json.dumps(r.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n" for r in rows).encode("utf-8")
        self._post(f"INSERT INTO {table} FORMAT JSONEachRow", payload)
        return len(rows)

    def write_events(self, rows: Sequence[EventProjectionRow]) -> int:
        return self._write_ndjson("urtlog_events", rows)

    def write_audits(self, rows: Sequence[AuditProjectionRow]) -> int:
        return self._write_ndjson("urtlog_access_audit", rows)

    def flush(self) -> None:
        return None


class NdjsonPartitionSink:
    """UTC date-partitioned cold/DuckDB NDJSON offload sink with symlink guards."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)

    def ensure_schema(self) -> None:
        _reject_symlink(self.root)
        self.root.mkdir(parents=True, exist_ok=True)
        _reject_symlink(self.root)

    def _write_grouped(self, filename: str, rows: Sequence[Any]) -> int:
        if not rows:
            return 0
        self.ensure_schema()
        by_day: dict[str, list[bytes]] = {}
        for row in rows:
            line = (json.dumps(row.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
            by_day.setdefault(_utc_day(row.at_us), []).append(line)
        for day, lines in by_day.items():
            day_dir = self.root / day
            _reject_symlink(day_dir)
            day_dir.mkdir(parents=True, exist_ok=True)
            _reject_symlink(day_dir)
            target = day_dir / filename
            _reject_symlink(target)
            with target.open("ab") as handle:
                handle.writelines(lines)
                handle.flush()
                os.fsync(handle.fileno())
        return len(rows)

    def write_events(self, rows: Sequence[EventProjectionRow]) -> int:
        return self._write_grouped("events.ndjson", rows)

    def write_audits(self, rows: Sequence[AuditProjectionRow]) -> int:
        return self._write_grouped("access_audit.ndjson", rows)

    def flush(self) -> None:
        return None


class CqrsReplicator:
    """Read-only SQLite -> CQRS sink replicator with hash-chain verification."""

    def __init__(self, sqlite_path: Path) -> None:
        self.sqlite_path = Path(sqlite_path)

    @contextmanager
    def _open_readonly(self) -> Iterator[sqlite3.Connection]:
        _reject_symlink(self.sqlite_path)
        if not self.sqlite_path.exists():
            raise FileNotFoundError(f"SQLite store not found: {self.sqlite_path}")
        conn = sqlite3.connect(f"file:{quote(str(self.sqlite_path.resolve()))}?mode=ro", uri=True, timeout=30.0)
        try:
            conn.execute("PRAGMA query_only=ON")
            conn.execute("PRAGMA busy_timeout=30000")
            yield conn
        finally:
            conn.close()

    def replication_lag(self, watermark: ReplicationWatermark) -> dict[str, int]:
        with self._open_readonly() as conn:
            max_ev = int(conn.execute("SELECT COALESCE(MAX(seq), 0) FROM events").fetchone()[0])
            max_au = int(conn.execute("SELECT COALESCE(MAX(seq), 0) FROM access_audit").fetchone()[0])
        return {"source_max_event_seq": max_ev, "source_max_audit_seq": max_au, "events_lag": max(0, max_ev - watermark.last_event_seq), "audits_lag": max(0, max_au - watermark.last_audit_seq)}

    def sync_once(self, sinks: Sequence[CqrsSink], *, watermark: ReplicationWatermark | None = None, watermark_path: Path | None = None, batch_size: int = 500, verify_chain: bool = True) -> ReplicationBatchResult:
        if batch_size < 1:
            raise ValueError("batch_size must be at least 1")
        current = watermark if watermark is not None else (load_watermark(watermark_path) if watermark_path else ReplicationWatermark())
        ev_cols = ",".join(f"c.{c}" if c in {"prev_hash", "chain_hash"} else f"e.{c}" for c in _EVENT_FIELDS)
        with self._open_readonly() as conn:
            events = [EventProjectionRow(*r) for r in conn.execute(f"SELECT {ev_cols} FROM events e LEFT JOIN event_chain c ON c.event_id = e.event_id WHERE e.seq > ? ORDER BY e.seq ASC LIMIT ?", (current.last_event_seq, batch_size)).fetchall()]
            audits = [AuditProjectionRow(*r) for r in conn.execute(f"SELECT {_AUDIT_COLUMNS} FROM access_audit WHERE seq > ? ORDER BY seq ASC LIMIT ?", (current.last_audit_seq, batch_size)).fetchall()]
        next_hash = current.last_chain_hash
        if verify_chain:
            expected_prev: str | None = current.last_chain_hash if current.last_event_seq > 0 else (GENESIS if events and events[0].seq == 1 else None)
            for row in events:
                if row.chain_hash is None:
                    expected_prev = None
                    continue
                if row.prev_hash is None:
                    raise ValueError(f"URTLOG-CQRS-CHAIN-MISSING-PREV: seq={row.seq} event_id={row.event_id}")
                if expected_prev is not None and row.prev_hash != expected_prev:
                    raise ValueError(f"URTLOG-CQRS-CHAIN-GAP: seq={row.seq} event_id={row.event_id}")
                if link_hash(row.prev_hash, row.record_json) != row.chain_hash:
                    raise ValueError(f"URTLOG-CQRS-CHAIN-MISMATCH: seq={row.seq} event_id={row.event_id}")
                next_hash = expected_prev = row.chain_hash
        elif events and events[-1].chain_hash:
            next_hash = events[-1].chain_hash

        ev_written = au_written = 0
        for sink in sinks:
            ev_written += sink.write_events(events)
            au_written += sink.write_audits(audits)
            sink.flush()

        updated = ReplicationWatermark(
            last_event_seq=events[-1].seq if events else current.last_event_seq,
            last_audit_seq=audits[-1].seq if audits else current.last_audit_seq,
            last_chain_hash=next_hash,
            updated_at_us=int(time.time() * 1_000_000) if (events or audits) else current.updated_at_us,
        )
        if watermark_path is not None and (events or audits):
            save_watermark(watermark_path, updated)
        return ReplicationBatchResult(events_read=len(events), events_written=ev_written, audits_read=len(audits), audits_written=au_written, watermark=updated, chain_verified=verify_chain)
