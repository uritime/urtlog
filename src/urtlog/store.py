"""Temporal event store with a recoverable JSONL journal, SQLite indexes and access audit."""
from __future__ import annotations

from collections import defaultdict, deque
from contextlib import closing, contextmanager, nullcontext
import json
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import threading
import time
from typing import Any, Iterable

from . import (
    chain,
    contracts,
    event_journal,
    settlements,
    sqlite_lifecycle,
    uribus_idempotency,
    uribus_scope_standards,
    uribus_ticket_preprocess,
)
from .dsl import (
    Custody,
    DataRef,
    OperationUri,
    UrtEventRecord,
    UrtTime,
    format_utc_us,
    parse_utc_us,
    prefix_upper_bound,
    res_prefix_path,
)
from .security import AccessAuditEntry, AccessContext, SecurityPolicy
from .page_cursor import CursorError, decode_cursor, encode_cursor

_SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    source TEXT NOT NULL,
    urt_kind TEXT NOT NULL,
    at_us INTEGER NOT NULL,
    range_start_us INTEGER NOT NULL,
    range_end_us INTEGER NOT NULL,
    step_seconds INTEGER NOT NULL DEFAULT 0,
    anchor TEXT,
    tzid TEXT NOT NULL DEFAULT 'UTC',
    time_path TEXT NOT NULL DEFAULT '',
    uri_raw TEXT NOT NULL,
    op_path TEXT NOT NULL DEFAULT '',
    uri_scheme TEXT NOT NULL,
    uri_service TEXT NOT NULL,
    uri_process TEXT NOT NULL,
    uri_action TEXT NOT NULL,
    status TEXT NOT NULL,
    stage TEXT NOT NULL DEFAULT 'completed',
    log_type TEXT NOT NULL DEFAULT 'lifecycle',
    log_urn TEXT,
    run_id TEXT,
    parent_run_id TEXT,
    call_path TEXT NOT NULL DEFAULT '',
    commissioned_by TEXT NOT NULL DEFAULT 'system',
    executed_by TEXT NOT NULL DEFAULT 'system',
    repository TEXT,
    actor TEXT NOT NULL,
    sensitivity TEXT NOT NULL,
    owner_principal TEXT,
    causation_id TEXT,
    summary TEXT NOT NULL DEFAULT '',
    record_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_time ON events(range_start_us, range_end_us, at_us);
CREATE INDEX IF NOT EXISTS idx_events_time_path ON events(time_path, at_us);
CREATE INDEX IF NOT EXISTS idx_events_logic_tree ON events(call_path, at_us, seq);
CREATE INDEX IF NOT EXISTS idx_events_op_family_time ON events(op_path, at_us, stage);
CREATE INDEX IF NOT EXISTS idx_events_custody_time ON events(commissioned_by, at_us);
CREATE INDEX IF NOT EXISTS idx_events_kind_status ON events(kind, status, at_us);
CREATE INDEX IF NOT EXISTS idx_events_source_repo ON events(source, repository, at_us);
CREATE INDEX IF NOT EXISTS idx_events_repo_time ON events(repository, at_us, seq)
    WHERE repository IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_events_source_kind_time ON events(source, kind, at_us, seq);
CREATE INDEX IF NOT EXISTS idx_events_service_kind_time ON events(uri_service, kind, at_us, seq);
CREATE INDEX IF NOT EXISTS idx_events_kind_time ON events(kind, at_us, seq);
CREATE INDEX IF NOT EXISTS idx_events_uri_parts ON events(uri_scheme, uri_service, uri_process, uri_action);
CREATE INDEX IF NOT EXISTS idx_events_causation ON events(causation_id);
CREATE INDEX IF NOT EXISTS idx_events_causation_terminal ON events(causation_id, status, event_id)
    WHERE kind = 'log' AND causation_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_events_run_id ON events(run_id, at_us);
CREATE INDEX IF NOT EXISTS idx_events_at_us_status ON events(at_us, status, source);
CREATE INDEX IF NOT EXISTS idx_events_at_us_seq ON events(at_us, seq);
CREATE INDEX IF NOT EXISTS idx_events_reflex_opened ON events(owner_principal, seq)
    WHERE source = 'reflex-check' AND summary = 'opened';

CREATE TABLE IF NOT EXISTS event_urns (
    event_id TEXT NOT NULL REFERENCES events(event_id) ON DELETE CASCADE,
    direction TEXT NOT NULL CHECK(direction IN ('in', 'out')),
    urn TEXT NOT NULL,
    res_path TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL,
    digest TEXT,
    sensitivity TEXT NOT NULL,
    planned INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (event_id, direction, urn, role)
);

CREATE INDEX IF NOT EXISTS idx_event_urns_lookup ON event_urns(urn, direction, event_id);
CREATE INDEX IF NOT EXISTS idx_event_urns_res_family ON event_urns(res_path, direction, event_id);

CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
    event_id UNINDEXED,
    uri_raw,
    summary,
    repository,
    source,
    urns
);

CREATE TABLE IF NOT EXISTS access_audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id TEXT NOT NULL UNIQUE,
    at_us INTEGER NOT NULL,
    time_path TEXT NOT NULL,
    accessor TEXT NOT NULL,
    accessor_groups TEXT NOT NULL,
    accessor_roles TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    target_path TEXT NOT NULL,
    action TEXT NOT NULL,
    decision TEXT NOT NULL,
    matched_rule TEXT NOT NULL,
    reason TEXT NOT NULL,
    commissioned_by TEXT,
    run_id TEXT,
    entry_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_decision_target ON access_audit(decision, target_path, at_us);
CREATE INDEX IF NOT EXISTS idx_audit_accessor_time ON access_audit(accessor, at_us);
CREATE INDEX IF NOT EXISTS idx_audit_target_time ON access_audit(target_path, at_us);
"""


def fts_query_expression(conn: sqlite3.Connection, text_query: str) -> str:
    """Return a safe FTS5 MATCH expression for caller-supplied text.

    Keep the historical hyphen quoting, preserve valid FTS expressions such as
    ``discovery NOT reopened``, and fall back to a quoted literal phrase when
    the caller passes URI-shaped text (``proc://uribus/fleet``) or any other
    string that FTS5 would reject as query syntax.
    """
    term = text_query.strip()
    if not term:
        return '""'
    candidates: list[str] = []
    if re.fullmatch(r"\w+(?:-\w+)+", term, re.UNICODE):
        candidates.append(f'"{term}"')
    if term not in candidates:
        candidates.append(term)
    literal = '"' + term.replace('"', '""') + '"'
    if literal not in candidates:
        candidates.append(literal)
    for candidate in candidates:
        try:
            conn.execute(
                "SELECT 1 FROM events_fts WHERE events_fts MATCH ? LIMIT 1",
                (candidate,),
            ).fetchall()
            return candidate
        except sqlite3.OperationalError:
            continue
    return literal


def _record_from_json(raw: str) -> UrtEventRecord:
    d = json.loads(raw)
    u = d["urt"]
    urt = UrtTime(
        at_us=int(u["at_us"]),
        start_us=parse_utc_us(u["start"]) if u.get("start") else None,
        end_us=parse_utc_us(u["end"]) if u.get("end") else None,
        step_seconds=int(u.get("step_seconds") or 0),
        anchor=u.get("anchor"),
        tzid=u.get("tzid") or "UTC",
    )
    op = OperationUri.parse(d["uri"]["raw"])
    inputs = tuple(
        DataRef(
            urn=item["urn"],
            role=item.get("role", "primary"),
            digest=item.get("digest"),
            sensitivity=item.get("sensitivity", "internal"),
            planned=bool(item.get("planned", False)),
        )
        for item in d.get("inputs") or ()
    )
    outputs = tuple(
        DataRef(
            urn=item["urn"],
            role=item.get("role", "primary"),
            digest=item.get("digest"),
            sensitivity=item.get("sensitivity", "internal"),
            planned=bool(item.get("planned", False)),
        )
        for item in d.get("outputs") or ()
    )
    c_raw = d.get("custody")
    custody = (
        Custody(
            commissioned_by=str(c_raw.get("commissioned_by") or d.get("owner_principal") or d.get("actor") or "system"),
            delegation_chain=tuple(str(x) for x in (c_raw.get("delegation_chain") or ())),
            executed_by=str(c_raw.get("executed_by") or d.get("actor") or "system"),
            recipients=tuple(str(x) for x in (c_raw.get("recipients") or ())),
        )
        if isinstance(c_raw, dict)
        else None
    )
    return UrtEventRecord(
        event_id=d["event_id"],
        kind=d["kind"],
        source=d["source"],
        urt=urt,
        uri=op,
        inputs=inputs,
        outputs=outputs,
        status=d["status"],
        repository=d.get("repository"),
        actor=d.get("actor", "system"),
        sensitivity=d.get("sensitivity", "internal"),
        owner_principal=d.get("owner_principal"),
        causation_id=d.get("causation_id"),
        summary=d.get("summary", ""),
        metadata=dict(d.get("metadata") or {}),
        run_id=d.get("run_id"),
        parent_run_id=d.get("parent_run_id"),
        call_path=d.get("call_path"),
        stage=d.get("stage"),
        log_type=d.get("log_type", "lifecycle"),
        log_urn=d.get("log_urn"),
        custody=custody,
    )


_SQLITE_TIMEOUT_SECONDS = 30.0
_SQLITE_BUSY_TIMEOUT_MS = 30_000
_LOCK_RETRY_ATTEMPTS = 6
_LOCK_RETRY_BASE_SECONDS = 0.05
_REQUIRED_TABLES = frozenset(
    {
        "events",
        "event_urns",
        "events_fts",
        "access_audit",
        "event_journal",
        "event_chain",
        "event_chain_checkpoints",
        "archived_event_ids",
        "archived_settlements",
        "settlement_checkpoints",
        "uribus_idempotency",
        "contracts_state",
        "contract_usage",
        "scope_standards_profiles",
        "scope_standard_proposals",
        "conformal_calibration_samples",
        "ticket_briefs",
        "schema_quarantine",
    }
)
_REQUIRED_EVENT_INDEXES: dict[str, str] = {
    "idx_events_at_us_status": (
        "CREATE INDEX IF NOT EXISTS idx_events_at_us_status ON events(at_us, status, source)"
    ),
    "idx_events_reflex_opened": (
        "CREATE INDEX IF NOT EXISTS idx_events_reflex_opened ON events(owner_principal, seq) "
        "WHERE source = 'reflex-check' AND summary = 'opened'"
    ),
    "idx_events_causation_terminal": (
        "CREATE INDEX IF NOT EXISTS idx_events_causation_terminal "
        "ON events(causation_id, status, event_id) "
        "WHERE kind = 'log' AND causation_id IS NOT NULL"
    ),
    "idx_events_source_kind_time": (
        "CREATE INDEX IF NOT EXISTS idx_events_source_kind_time "
        "ON events(source, kind, at_us, seq)"
    ),
    "idx_events_service_kind_time": (
        "CREATE INDEX IF NOT EXISTS idx_events_service_kind_time "
        "ON events(uri_service, kind, at_us, seq)"
    ),
    "idx_events_kind_time": (
        "CREATE INDEX IF NOT EXISTS idx_events_kind_time "
        "ON events(kind, at_us, seq)"
    ),
    "idx_events_at_us_seq": (
        "CREATE INDEX IF NOT EXISTS idx_events_at_us_seq "
        "ON events(at_us, seq)"
    ),
    "idx_events_repo_time": (
        "CREATE INDEX IF NOT EXISTS idx_events_repo_time "
        "ON events(repository, at_us, seq) "
        "WHERE repository IS NOT NULL"
    ),
}


_DEFAULT_JOURNAL_SIZE_LIMIT_BYTES = 32 * 1024 * 1024
_DEFAULT_WAL_CHECKPOINT_INTERVAL_SECONDS = 300.0
_VALID_WAL_CHECKPOINT_MODES = sqlite_lifecycle.VALID_WAL_CHECKPOINT_MODES


def _event_connection_synchronous() -> str:
    """Return SQLite synchronous pragma for WAL event writer connections."""
    mode = os.environ.get("URTLOG_SQLITE_SYNCHRONOUS", "NORMAL").strip().upper()
    return "FULL" if mode == "FULL" else "NORMAL"


def _sqlite_journal_size_limit(env_var: str, default_bytes: int) -> int:
    """Parse bounded SQLite PRAGMA journal_size_limit from environment."""
    raw = os.environ.get(env_var)
    if raw is None or not raw.strip():
        return default_bytes
    try:
        return max(0, int(raw.strip()))
    except ValueError:
        return default_bytes


def _wal_checkpoint_interval_seconds() -> float:
    """Parse periodic PASSIVE WAL checkpoint interval seconds (<= 0 disables)."""
    raw = os.environ.get("URTLOG_WAL_CHECKPOINT_INTERVAL_S")
    if raw is None or not raw.strip():
        return _DEFAULT_WAL_CHECKPOINT_INTERVAL_SECONDS
    try:
        return float(raw.strip())
    except ValueError:
        return _DEFAULT_WAL_CHECKPOINT_INTERVAL_SECONDS


def _is_sqlite_lock_error(exc: sqlite3.OperationalError) -> bool:
    message = str(exc).lower()
    return "locked" in message or "busy" in message


def _run_with_lock_retry(
    operation: Any,
    *,
    attempts: int = _LOCK_RETRY_ATTEMPTS,
    base_delay: float = _LOCK_RETRY_BASE_SECONDS,
) -> Any:
    for attempt in range(attempts):
        try:
            return operation()
        except sqlite3.OperationalError as exc:
            if not _is_sqlite_lock_error(exc) or attempt + 1 >= attempts:
                raise
            time.sleep(base_delay * (2**attempt))


class UrtLogStore:
    """Commit events and pending journal work in SQLite, then durably export JSONL."""

    def __init__(
        self, state_dir: Path | str, policy: SecurityPolicy | None = None, *,
        wire_audit_sink: bool = True, recover_journal: bool = True,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.jsonl_path = self.state_dir / "events.jsonl"
        self.audit_jsonl_path = self.state_dir / "audit.jsonl"
        self.db_path = self.state_dir / "urilog.sqlite3"
        sqlite_lifecycle.acquire_owner(self.db_path)
        self._reader_owner = True
        self.policy = policy or SecurityPolicy()
        self.conn = sqlite3.connect(self.db_path, timeout=_SQLITE_TIMEOUT_SECONDS, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        try:
            self.conn.execute(f"PRAGMA busy_timeout={_SQLITE_BUSY_TIMEOUT_MS}")
            existing_tables = {
                row[0] for row in self.conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            if _REQUIRED_TABLES.issubset(existing_tables):
                self.conn.execute("PRAGMA foreign_keys=ON")
                self.conn.execute("PRAGMA synchronous=NORMAL")
                existing_indexes = {
                    row[0]
                    for row in self.conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='events'"
                    )
                }
                missing_indexes = [
                    ddl for name, ddl in _REQUIRED_EVENT_INDEXES.items() if name not in existing_indexes
                ]
                if missing_indexes:
                    def _create_missing_indexes() -> None:
                        with self.conn:
                            for ddl in missing_indexes:
                                self.conn.execute(ddl)

                    _run_with_lock_retry(_create_missing_indexes)
            else:
                schema = (
                    _SCHEMA_SQL
                    + event_journal.SCHEMA
                    + chain.SCHEMA
                    + settlements.SCHEMA
                    + uribus_idempotency.SCHEMA
                    + contracts.SCHEMA
                    + uribus_scope_standards.SCHEMA
                    + uribus_ticket_preprocess.SCHEMA
                )
                _run_with_lock_retry(lambda: self.conn.executescript(schema))
            contracts.backfill_contracts(self.conn)
            self.conn.commit()
            self.conn.execute("PRAGMA temp_store=MEMORY")
            self.conn.execute("PRAGMA cache_size=-4096")
            self.conn.execute(
                f"PRAGMA journal_size_limit={_sqlite_journal_size_limit('URTLOG_SQLITE_JOURNAL_SIZE_LIMIT', _DEFAULT_JOURNAL_SIZE_LIMIT_BYTES)}"
            )
            self._wal_checkpoint_lock = threading.Lock()
            self._last_wal_checkpoint_monotonic = time.monotonic()
            self.inline_wal_checkpoint: bool = True
            if recover_journal and event_journal.needs_recovery(self.conn):
                self._recover_event_journal()
            if chain.needs_backfill(self.conn):
                # Stores created before the hash chain get links in original insertion order.
                with self._event_transaction() as conn:
                    chain.backfill(conn)
            if chain.missing_archive_indexes(self.conn).fetchone():
                with self._event_transaction() as conn:
                    chain.migrate_archive_indexes(conn)
        except BaseException:
            self.conn.close()
            raise
        if wire_audit_sink and self.policy.audit_sink is None:
            self.policy.audit_sink = self.record_audit

    def close(self) -> None:
        # Persistent evidence readers outlive the writer connection otherwise
        # (one per thread that read, pinned to this path). They are shared by
        # every store on the path, so only the last close releases them.
        sqlite_lifecycle.close_store(self)

    def __enter__(self) -> "UrtLogStore":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    @contextmanager
    def _event_connection(self):
        with closing(sqlite3.connect(self.db_path, timeout=_SQLITE_TIMEOUT_SECONDS)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute(f"PRAGMA busy_timeout={_SQLITE_BUSY_TIMEOUT_MS}")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute(f"PRAGMA synchronous={_event_connection_synchronous()}")
            conn.execute("PRAGMA temp_store=MEMORY")
            conn.execute("PRAGMA cache_size=-4096")
            conn.execute(
                f"PRAGMA journal_size_limit={_sqlite_journal_size_limit('URTLOG_SQLITE_JOURNAL_SIZE_LIMIT', _DEFAULT_JOURNAL_SIZE_LIMIT_BYTES)}"
            )
            yield conn

    @contextmanager
    def _evidence_reader(self):
        """Open an isolated, query-only connection for durable evidence reads.

        The writer keeps its own connection on another thread; reading through it
        raced with commits (RC5.49 lost 17 of 192 gateway runs). Readers therefore
        open their own connection and cannot write.
        """

        with sqlite_lifecycle.persistent_reader(
            self.db_path,
            timeout=_SQLITE_TIMEOUT_SECONDS,
            busy_timeout_ms=_SQLITE_BUSY_TIMEOUT_MS,
        ) as reader:
            yield reader

    def checkpoint_wal(self, mode: str = "PASSIVE") -> tuple[int, int, int]:
        """Run PRAGMA wal_checkpoint on the main store connection and return (busy, log, checkpointed)."""
        return sqlite_lifecycle.checkpoint_wal(self.conn, mode)

    def _maybe_passive_wal_checkpoint(self, conn: sqlite3.Connection) -> None:
        if not getattr(self, "inline_wal_checkpoint", True):
            return
        interval = _wal_checkpoint_interval_seconds()
        if interval <= 0:
            return
        now = time.monotonic()
        with self._wal_checkpoint_lock:
            if (now - self._last_wal_checkpoint_monotonic) < interval:
                return
            self._last_wal_checkpoint_monotonic = now
        try:
            conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
        except sqlite3.OperationalError:
            pass

    @contextmanager
    def _event_transaction(self, connection: sqlite3.Connection | None = None):
        # Event writes are isolated from audit/query work. A caller can reuse
        # its connection without holding a transaction between records.
        writer = self._event_connection() if connection is None else nullcontext(connection)
        with writer as conn, conn:
            _run_with_lock_retry(lambda: conn.execute("BEGIN IMMEDIATE"))
            event_journal.recover(conn, self.jsonl_path)
            yield conn

    def _recover_event_journal(self, connection: sqlite3.Connection | None = None) -> None:
        with self._event_transaction(connection):
            pass

    def append(self, record: UrtEventRecord, *, strict: bool = False) -> bool:
        """Reserve an ID across retention. With strict=True a conflicting retry raises ValueError."""
        return self._append_record(record, None, strict=strict)

    def _insert_record_in_tx(self, conn: sqlite3.Connection, record: UrtEventRecord, *, strict: bool = False) -> bool:
        """Insert one event row, URN links, FTS index, and hash chain link inside an active transaction."""
        serialized = json.dumps(record.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        cust = record.effective_custody
        # A legacy writer could reuse an ID only after its previous live row
        # was archived. The earliest checkpoint therefore owns the ID.
        archived = conn.execute(
            "SELECT record_sha256 FROM archived_event_ids WHERE event_id=? ORDER BY checkpoint_seq LIMIT 1",
            (record.event_id,),
        ).fetchone()
        if archived is not None:
            if strict and hashlib.sha256(serialized.encode()).hexdigest() != archived[0]:
                raise ValueError(f"URTLOG-EVENT-ID-CONFLICT: {record.event_id}")
            return False
        cur = conn.execute(
            """
            INSERT INTO events(
                event_id, kind, source, urt_kind, at_us, range_start_us, range_end_us,
                step_seconds, anchor, tzid, time_path, uri_raw, op_path, uri_scheme,
                uri_service, uri_process, uri_action, status, stage, log_type, log_urn,
                run_id, parent_run_id, call_path, commissioned_by, executed_by,
                repository, actor, sensitivity, owner_principal, causation_id, summary, record_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(event_id) DO NOTHING
            """,
            (
                record.event_id,
                record.kind,
                record.source,
                record.urt.urt_kind,
                record.urt.at_us,
                record.urt.range_start_us,
                record.urt.range_end_us,
                record.urt.step_seconds,
                record.urt.anchor,
                record.urt.tzid,
                record.time_path,
                record.uri.raw,
                record.op_path,
                record.uri.scheme,
                record.uri.service,
                record.uri.process,
                record.uri.action,
                record.status,
                record.stage,
                record.log_type,
                record.log_urn,
                record.run_id,
                record.parent_run_id,
                record.effective_call_path,
                cust.commissioned_by,
                cust.executed_by,
                record.repository,
                record.actor,
                record.sensitivity,
                record.owner_principal,
                record.causation_id,
                record.summary,
                serialized,
            ),
        )
        if cur.rowcount == 0:
            if strict:
                saved, = conn.execute("SELECT record_json FROM events WHERE event_id=?", (record.event_id,)).fetchone()
                if saved != serialized:
                    raise ValueError(f"URTLOG-EVENT-ID-CONFLICT: {record.event_id}")
            return False
        urn_rows = [
            (record.event_id, "in", ref.urn, ref.res_path, ref.role, ref.digest, ref.sensitivity, int(ref.planned))
            for ref in record.inputs
        ] + [
            (record.event_id, "out", ref.urn, ref.res_path, ref.role, ref.digest, ref.sensitivity, int(ref.planned))
            for ref in record.outputs
        ]
        if urn_rows:
            conn.executemany(
                "INSERT OR IGNORE INTO event_urns(event_id, direction, urn, res_path, role, digest, sensitivity, planned) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                urn_rows,
            )
        all_urns = " ".join([*(r.urn for r in record.inputs), *(r.urn for r in record.outputs)])
        conn.execute(
            "INSERT INTO events_fts(event_id, uri_raw, summary, repository, source, urns) VALUES (?, ?, ?, ?, ?, ?)",
            (record.event_id, record.uri.raw, record.summary, record.repository or "", record.source, all_urns),
        )
        chain.link(conn, record.event_id, serialized)
        if record.kind == "contract":
            contracts.project_contract_record(conn, record)
        return True

    def _append_record(self, record: UrtEventRecord, connection: sqlite3.Connection | None, *, strict: bool = False) -> bool:
        if connection is None:
            with self._event_connection() as owned:
                return self._append_record(record, owned, strict=strict)
        with self._event_transaction(connection) as conn:
            if not self._insert_record_in_tx(conn, record, strict=strict):
                return False
            event_journal.stage_append(conn, self.jsonl_path, record.event_id)
        self._recover_event_journal(connection)
        self._maybe_passive_wal_checkpoint(connection)
        return True

    def verify_chain(self) -> dict[str, Any]:
        """Recompute the tamper-evident hash chain over archived and live events."""
        with self._event_connection() as conn:
            return chain.verify(conn)

    def append_many(self, records: Iterable[UrtEventRecord]) -> int:
        """Append records, batching materialized sequences in one journal sync while streaming lazy iterators."""
        if isinstance(records, (list, tuple)):
            if not records:
                return 0
            with self._event_connection() as connection:
                if len(records) == 1:
                    return int(self._append_record(records[0], connection))
                inserted_ids: list[str] = []
                with self._event_transaction(connection) as conn:
                    for record in records:
                        if self._insert_record_in_tx(conn, record):
                            inserted_ids.append(record.event_id)
                    if inserted_ids:
                        event_journal.stage_batch_append(conn, self.jsonl_path, inserted_ids)
                if inserted_ids:
                    self._recover_event_journal(connection)
                    self._maybe_passive_wal_checkpoint(connection)
                return len(inserted_ids)
        iterator = iter(records)
        try:
            first = next(iterator)
        except StopIteration:
            return 0
        with self._event_connection() as connection:
            inserted = int(self._append_record(first, connection))
            return inserted + sum(1 for record in iterator if self._append_record(record, connection))

    def record_audit(self, entry: AccessAuditEntry) -> bool:
        """Append a non-recursive SOA/POA/URN access audit record to `access_audit` + `audit.jsonl`."""
        serialized = json.dumps(entry.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        with self.conn:
            cur = self.conn.execute(
                """
                INSERT OR IGNORE INTO access_audit(
                    audit_id, at_us, time_path, accessor, accessor_groups, accessor_roles,
                    target_kind, target_ref, target_path, action, decision, matched_rule,
                    reason, commissioned_by, run_id, entry_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.audit_id,
                    entry.at_us,
                    entry.time_path,
                    entry.accessor,
                    json.dumps(list(entry.accessor_groups)),
                    json.dumps(list(entry.accessor_roles)),
                    entry.target_kind,
                    entry.target_ref,
                    entry.target_path,
                    entry.action,
                    entry.decision,
                    entry.matched_rule,
                    entry.reason,
                    entry.commissioned_by,
                    entry.run_id,
                    serialized,
                ),
            )
            if cur.rowcount == 0:
                return False
        with self.audit_jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(serialized + "\n")
        return True

    def query_audit(
        self,
        ctx: AccessContext,
        *,
        accessor: str | None = None,
        target_prefix: str | None = None,
        decision: str | None = None,
        since_us: int | None = None,
        until_us: int | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """Query recorded SOA/POA/URN access audit entries (non-admins only see their own or commissioned entries)."""
        is_privileged = "admin" in ctx.roles or "security" in ctx.roles or "auditor" in ctx.roles
        clauses: list[str] = []
        params: list[Any] = []
        if not is_privileged:
            clauses.append("(accessor = ? OR commissioned_by = ?)")
            params.extend([ctx.principal, ctx.principal])
        if accessor:
            clauses.append("accessor = ?")
            params.append(accessor)
        if target_prefix:
            clauses.append("target_path >= ? AND target_path < ?")
            params.extend([target_prefix, prefix_upper_bound(target_prefix)])
        if decision:
            clauses.append("decision = ?")
            params.append(decision.upper())
        if since_us is not None:
            clauses.append("at_us >= ?")
            params.append(int(since_us))
        if until_us is not None:
            clauses.append("at_us <= ?")
            params.append(int(until_us))
        sql = "SELECT entry_json FROM access_audit"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY at_us DESC, seq DESC LIMIT ?"
        params.append(max(1, min(1000, int(limit))))
        return [json.loads(row["entry_json"]) for row in self.conn.execute(sql, params).fetchall()]

    def query(
        self,
        ctx: AccessContext,
        *,
        kind: str | None = None,
        source: str | None = None,
        repository: str | None = None,
        uri_scheme: str | None = None,
        uri_service: str | None = None,
        uri_process: str | None = None,
        uri_action: str | None = None,
        op_prefix: str | None = None,
        res_prefix: str | None = None,
        time_prefix: str | None = None,
        call_prefix: str | None = None,
        stage: str | None = None,
        log_type: str | None = None,
        run_id: str | None = None,
        commissioned_by: str | None = None,
        status: str | None = None,
        outcomes_only: bool = False,
        input_urn: str | None = None,
        output_urn: str | None = None,
        since_us: int | None = None,
        until_us: int | None = None,
        text_query: str | None = None,
        limit: int = 100,
        order_asc: bool = False,
    ) -> list[dict[str, Any]]:
        """Query events using O(log N) B-tree prefix ranges and multi-dimensional filters under caller ACLs.

        ACL filtering happens before the limit (BUS-03): rows the caller cannot see never
        consume the page, so an accessible record is never hidden behind inaccessible ones.
        """
        filters = {name: value for name, value in (
            ("kind", kind),
            ("source", source),
            ("repository", repository),
            ("uri_scheme", uri_scheme),
            ("uri_service", uri_service),
            ("uri_process", uri_process),
            ("uri_action", uri_action),
            ("op_prefix", op_prefix),
            ("res_prefix", res_prefix),
            ("time_prefix", time_prefix),
            ("call_prefix", call_prefix),
            ("stage", stage),
            ("log_type", log_type),
            ("run_id", run_id),
            ("commissioned_by", commissioned_by),
            ("status", status),
            ("outcomes_only", outcomes_only),
            ("input_urn", input_urn),
            ("output_urn", output_urn),
            ("since_us", since_us),
            ("until_us", until_us),
            ("text_query", text_query),
        )}
        items, _ = self._query_scan(ctx, filters, limit=limit, order_asc=order_asc, after=None)
        return items

    QUERY_FILTERS = frozenset((
        "kind",
        "source",
        "repository",
        "uri_scheme",
        "uri_service",
        "uri_process",
        "uri_action",
        "op_prefix",
        "res_prefix",
        "time_prefix",
        "call_prefix",
        "stage",
        "log_type",
        "run_id",
        "commissioned_by",
        "status",
        "outcomes_only",
        "input_urn",
        "output_urn",
        "since_us",
        "until_us",
        "text_query",
    ))

    @staticmethod
    def _normalized_filters(filters: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in sorted(filters.items()) if v is not None and v is not False and v != ""}

    def query_page(
        self, ctx: AccessContext, *, cursor: str | None = None, limit: int = 100, order_asc: bool = False,
        **filters: Any,
    ) -> dict[str, Any]:
        """One ACL-filtered page plus an opaque `next_cursor` (None when the listing is exhausted).

        The cursor is bound to these filters, the sort order and the caller's grant; see
        `urtlog.page_cursor`. Keyset order is (at_us, seq), so pages never repeat or skip a
        record that existed when the first page was read.
        """
        unknown = set(filters) - self.QUERY_FILTERS
        if unknown:
            raise TypeError(f"unknown query filters: {sorted(unknown)}")
        bound = {"order": "asc" if order_asc else "desc", **self._normalized_filters(filters)}
        after = None
        if cursor:
            position = decode_cursor(cursor, "urtlog.events", bound, ctx, arity=2)
            if not all(isinstance(v, int) and not isinstance(v, bool) for v in position):
                raise CursorError("cursor position is malformed")
            after = (position[0], position[1])
        items, last = self._query_scan(ctx, filters, limit=limit, order_asc=order_asc, after=after)
        next_cursor = encode_cursor("urtlog.events", bound, ctx, list(last)) if last is not None else None
        return {"schema": "urtlog.events.page/v1", "count": len(items), "items": items, "next_cursor": next_cursor}

    _QUERY_EXACT_FILTERS: tuple[tuple[str, str, bool], ...] = (
        ("kind", "e.kind", False),
        ("source", "e.source", False),
        ("repository", "e.repository", False),
        ("uri_scheme", "e.uri_scheme", True),
        ("uri_service", "e.uri_service", True),
        ("uri_process", "e.uri_process", False),
        ("uri_action", "e.uri_action", False),
        ("stage", "e.stage", False),
        ("log_type", "e.log_type", False),
        ("run_id", "e.run_id", False),
        ("commissioned_by", "e.commissioned_by", False),
        ("status", "e.status", False),
    )
    _QUERY_PREFIX_FILTERS: tuple[tuple[str, str], ...] = (
        ("op_prefix", "e.op_path"),
        ("time_prefix", "e.time_path"),
        ("call_prefix", "e.call_path"),
    )

    def _append_scalar_query_filters(
        self, filters: dict[str, Any], clauses: list[str], params: list[Any],
    ) -> None:
        for key, col, lower_case in self._QUERY_EXACT_FILTERS:
            if (val := filters.get(key)):
                clauses.append(f"{col} = ?")
                params.append(val.lower() if lower_case else val)
        for key, col in self._QUERY_PREFIX_FILTERS:
            if (prefix := filters.get(key)):
                clauses.append(f"{col} >= ? AND {col} < ?")
                params.extend([prefix, prefix_upper_bound(prefix)])
        if filters.get("outcomes_only"):
            clauses.append("e.status IN ('succeeded', 'failed', 'unknown', 'canceled')")
        if (since_us := filters.get("since_us")) is not None:
            clauses.append("e.range_end_us >= ?")
            params.append(int(since_us))
        if (until_us := filters.get("until_us")) is not None:
            clauses.append("e.range_start_us <= ?")
            params.append(int(until_us))

    def _append_join_query_filters(
        self, filters: dict[str, Any], joins: list[str], clauses: list[str], params: list[Any],
    ) -> None:
        if (res_prefix := filters.get("res_prefix")):
            joins.append("JOIN event_urns u_res ON u_res.event_id = e.event_id")
            clauses.append("u_res.res_path >= ? AND u_res.res_path < ?")
            params.extend([res_prefix, prefix_upper_bound(res_prefix)])
        if (input_urn := filters.get("input_urn")):
            joins.append("JOIN event_urns u_in ON u_in.event_id = e.event_id AND u_in.direction = 'in'")
            clauses.append("u_in.urn = ?")
            params.append(input_urn)
        if (output_urn := filters.get("output_urn")):
            joins.append("JOIN event_urns u_out ON u_out.event_id = e.event_id AND u_out.direction = 'out'")
            clauses.append("u_out.urn = ?")
            params.append(output_urn)
        if (text_query := filters.get("text_query")):
            joins.append("JOIN events_fts f ON f.event_id = e.event_id")
            clauses.append("events_fts MATCH ?")
            params.append(fts_query_expression(self.conn, text_query))

    def _compile_query_sql(self, filters: dict[str, Any]) -> tuple[str, list[str], list[Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        joins: list[str] = []
        self._append_scalar_query_filters(filters, clauses, params)
        self._append_join_query_filters(filters, joins, clauses, params)
        select_prefix = "SELECT DISTINCT" if joins else "SELECT"
        base_sql = f"{select_prefix} e.record_json, e.at_us, e.seq FROM events e " + " ".join(joins)
        return base_sql, clauses, params

    def _fetch_query_batch(
        self, base_sql: str, clauses: list[str], params: list[Any], *,
        position: tuple[int, int] | None, order_asc: bool, batch: int,
    ) -> list[Any]:
        order_dir = "ASC" if order_asc else "DESC"
        cmp = ">" if order_asc else "<"
        page_clauses, page_params = list(clauses), list(params)
        if position is not None:
            page_clauses.append(f"(e.at_us, e.seq) {cmp} (?, ?)")
            page_params.extend(position)
        sql = base_sql
        if page_clauses:
            sql += " WHERE " + " AND ".join(page_clauses)
        sql += f" ORDER BY e.at_us {order_dir}, e.seq {order_dir} LIMIT ?"
        page_params.append(batch)
        return self.conn.execute(sql, page_params).fetchall()

    def _consume_query_batch(
        self, rows: list[Any], ctx: AccessContext, filters: dict[str, Any], results: list[dict[str, Any]], *,
        want: int, batch: int, position: tuple[int, int] | None, last_returned: tuple[int, int] | None,
    ) -> tuple[tuple[int, int] | None, tuple[int, int] | None, bool]:
        text_query = filters.get("text_query")
        op_prefix = filters.get("op_prefix")
        input_urn = filters.get("input_urn")
        output_urn = filters.get("output_urn")
        res_prefix = filters.get("res_prefix")
        for index, row in enumerate(rows):
            position = (int(row["at_us"]), int(row["seq"]))
            projected = self._visible_projection(
                row, ctx, text_query=text_query, op_prefix=op_prefix,
                input_urn=input_urn, output_urn=output_urn, res_prefix=res_prefix,
            )
            if projected is None:
                continue
            results.append(projected)
            last_returned = position
            if len(results) >= want:
                return position, last_returned, (index == len(rows) - 1 and len(rows) < batch)
        return position, last_returned, (len(rows) < batch)

    def _query_scan(
        self, ctx: AccessContext, filters: dict[str, Any], *, limit: int, order_asc: bool,
        after: tuple[int, int] | None,
    ) -> tuple[list[dict[str, Any]], tuple[int, int] | None]:
        """Scan in keyset batches until `limit` visible records or the end; return them and the resume key.

        The resume key is the position of the last *returned* record, and only when more rows
        may follow, so it never points at a record the caller cannot see.
        """
        base_sql, clauses, params = self._compile_query_sql(filters)
        want = max(1, min(2000, int(limit)))
        batch = max(64, min(2000, want * 4))
        position = after
        results: list[dict[str, Any]] = []
        last_returned: tuple[int, int] | None = None
        exhausted = False
        while len(results) < want:
            rows = self._fetch_query_batch(
                base_sql, clauses, params, position=position, order_asc=order_asc, batch=batch,
            )
            position, last_returned, exhausted = self._consume_query_batch(
                rows, ctx, filters, results, want=want, batch=batch,
                position=position, last_returned=last_returned,
            )
            if exhausted:
                break
        return results, (None if exhausted or len(results) < want else last_returned)

    def _visible_projection(
        self, row: Any, ctx: AccessContext, *, text_query: str | None, op_prefix: str | None,
        input_urn: str | None, output_urn: str | None, res_prefix: str | None,
    ) -> dict[str, Any] | None:
        rec = _record_from_json(row["record_json"])
        projected = self.policy.project_record(rec, ctx)
        if projected is None:
            return None
        if text_query and "uri" in (projected.get("redacted_fields") or ()):
            return None
        if op_prefix and "uri" in (projected.get("redacted_fields") or ()):
            return None
        if input_urn and not any(r.get("urn") == input_urn for r in projected["inputs"]):
            return None
        if output_urn and not any(r.get("urn") == output_urn for r in projected["outputs"]):
            return None
        if res_prefix and not any(
            (r.get("res_path") or "").startswith(res_prefix)
            for r in (*projected["inputs"], *projected["outputs"])
        ):
            return None
        return projected

    def get_record(self, event_id: str) -> UrtEventRecord | None:
        with self._evidence_reader() as reader:
            row = reader.execute("SELECT record_json FROM events WHERE event_id = ?", (event_id,)).fetchone()
        if row is None:
            return None
        return _record_from_json(row["record_json"])

    def settled_plan_statuses(self, plan_ids: Iterable[str] | None = None) -> dict[str, str]:
        with self._event_connection() as conn:
            if plan_ids is None:
                return settlements.latest_statuses(conn)
            return settlements.latest_statuses_for(conn, plan_ids)

    def trace_lineage(self, urn: str, ctx: AccessContext, *, max_depth: int = 8) -> dict[str, Any]:
        producers = self.query(ctx, output_urn=urn, limit=100)
        consumers = self.query(ctx, input_urn=urn, limit=100)
        upstream_chain: list[dict[str, Any]] = []
        visited_urns = {urn}
        frontier = deque([(p, 1) for p in producers])
        while frontier:
            evt, depth = frontier.popleft()
            upstream_chain.append({"depth": depth, "event_id": evt["event_id"], "dsl": evt["dsl"], "status": evt["status"]})
            if depth >= max_depth:
                continue
            for ref in evt["inputs"]:
                u = ref["urn"]
                if ref.get("redacted") or u in visited_urns:
                    continue
                visited_urns.add(u)
                for parent in self.query(ctx, output_urn=u, limit=50):
                    frontier.append((parent, depth + 1))
        return {
            "urn": urn,
            "res_path": res_prefix_path(urn),
            "producers": producers,
            "consumers": consumers,
            "upstream_chain": upstream_chain,
        }

    def custody_chain(self, urn: str, ctx: AccessContext) -> dict[str, Any]:
        """Full SOA/POA/URN chain of custody: who commissioned, produced, emitted in-flight logs, and read/was denied."""
        rpath = res_prefix_path(urn)
        lineage = self.trace_lineage(urn, ctx)
        run_ids = sorted({p["run_id"] for p in lineage["producers"] if p.get("run_id")})
        in_flight_logs: list[dict[str, Any]] = []
        for rid in run_ids:
            in_flight_logs.extend(self.query(ctx, run_id=rid, stage="in_flight", order_asc=True, limit=100))
        audits = self.query_audit(ctx, target_prefix=rpath, limit=200)
        commissioned_by = sorted({p["custody"]["commissioned_by"] for p in lineage["producers"] if p.get("custody")})
        recipients = sorted(
            {r for p in lineage["producers"] for r in (p.get("custody", {}).get("recipients") or ())}
        )
        return {
            "schema": "uritime.urtlog.custody-chain/v1",
            "urn": urn,
            "res_path": rpath,
            "commissioned_by": commissioned_by,
            "intended_recipients": recipients,
            "producers": lineage["producers"],
            "consumers": lineage["consumers"],
            "in_flight_logs": in_flight_logs,
            "access_audit": audits,
            "readers_allowed": sorted({a["accessor"] for a in audits if a["decision"] == "ALLOW"}),
            "readers_denied": sorted({a["accessor"] for a in audits if a["decision"] == "DENY"}),
        }

    def hil_timeline(self, run_id: str, ctx: AccessContext, *, limit: int = 500) -> dict[str, Any]:
        """Project chronological HiL per-actor execution, custody, and deployed status for a run."""
        rows = self.query(ctx, run_id=run_id, order_asc=True, limit=max(1, min(int(limit), 2000)))
        events: list[dict[str, Any]] = []
        actors_observed: list[str] = []
        seen_actors: set[str] = set()
        pending_steps: dict[str, bool] = {}

        for rec in rows:
            meta = rec.get("metadata") if isinstance(rec.get("metadata"), dict) else {}
            actor = str(rec.get("actor") or "").strip() or "unknown"
            if actor not in seen_actors:
                seen_actors.add(actor)
                actors_observed.append(actor)
            actor_kind = actor.split(":", 1)[0] if ":" in actor else "unknown"
            status = str(meta.get("hil_status") or rec.get("status") or "").strip().lower()
            stage = str(meta.get("hil_stage") or rec.get("stage") or "").strip().lower()
            step_id = meta.get("step_id")
            uri_raw = rec.get("uri", {}).get("raw") if isinstance(rec.get("uri"), dict) else rec.get("uri")
            step_key = str(step_id) if step_id is not None else str(uri_raw or "")
            if status == "awaiting_human" or stage == "awaiting_human":
                pending_steps[step_key] = True
            elif status in {"approved", "rejected", "deployed", "succeeded", "failed", "canceled"} or stage in {
                "human_decided",
                "deployed",
                "verified",
            }:
                pending_steps[step_key] = False
            urt_obj = rec.get("urt") if isinstance(rec.get("urt"), dict) else {}
            custody_raw = rec.get("custody") if isinstance(rec.get("custody"), dict) else {}
            events.append(
                {
                    "at_us": int(urt_obj.get("at_us") or 0),
                    "urt_at": urt_obj.get("at"),
                    "event_id": rec.get("event_id") or "",
                    "causation_id": rec.get("causation_id"),
                    "step_id": step_id,
                    "actor": actor,
                    "actor_kind": actor_kind,
                    "kind": rec.get("kind") or "",
                    "stage": stage,
                    "status": status,
                    "custody": {
                        "commissioned_by": custody_raw.get("commissioned_by"),
                        "executed_by": custody_raw.get("executed_by"),
                        "delegation_chain": list(custody_raw.get("delegation_chain") or ()),
                    },
                    "uri": uri_raw,
                    "request_id": meta.get("request_id"),
                    "receipt_id": meta.get("receipt_id"),
                    "summary": rec.get("summary") or "",
                }
            )

        deployed = any(ev["status"] == "deployed" or ev["stage"] == "deployed" for ev in events)
        verified = any(ev["stage"] == "verified" and ev["status"] == "succeeded" for ev in events)
        awaiting_human = any(pending_steps.values())
        return {
            "schema": "uritime.urtlog.hil-timeline/v1",
            "run_id": run_id,
            "deployed": deployed,
            "verified": verified,
            "awaiting_human": awaiting_human,
            "actors_observed": actors_observed,
            "event_count": len(events),
            "events": events,
        }

    def logic_tree(
        self,
        ctx: AccessContext,
        *,
        call_prefix: str | None = None,
        op_prefix: str | None = None,
        res_prefix: str | None = None,
        time_prefix: str | None = None,
        repository: str | None = None,
        since_us: int | None = None,
        until_us: int | None = None,
        op_rollup_depth: int = 3,
        limit: int = 400,
    ) -> dict[str, Any]:
        """Build a chronological Logic Tree in Time using O(log N) prefix-family scans under caller ACLs."""
        rows = self.query(
            ctx,
            call_prefix=call_prefix,
            op_prefix=op_prefix,
            res_prefix=res_prefix,
            time_prefix=time_prefix,
            repository=repository,
            since_us=since_us,
            until_us=until_us,
            limit=limit,
            order_asc=True,
        )
        # Group into hierarchical roots by first segment of call_path (root plan/run)
        branches: dict[str, list[dict[str, Any]]] = defaultdict(list)
        op_families: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "failed": 0, "planned": 0, "in_flight": 0})
        time_buckets: dict[str, int] = defaultdict(int)

        for row in rows:
            cpath = row.get("call_path") or f"/{row['event_id']}"
            root_key = "/" + cpath.strip("/").split("/", 1)[0]
            branches[root_key].append(row)

            opath = row["uri"].get("op_path") or "op/unknown"
            op_parts = opath.split("/")
            family_key = "/".join(op_parts[: max(2, min(len(op_parts), op_rollup_depth + 1))])
            bucket = op_families[family_key]
            bucket["total"] += 1
            if row["status"] in {"failed", "unknown"}:
                bucket["failed"] += 1
            if row["kind"] == "intent":
                bucket["planned"] += 1
            if row.get("stage") == "in_flight":
                bucket["in_flight"] += 1

            tpath = row["urt"].get("time_path") or ""
            # Minute-level bucket `t/YYYY/MM/DD/HH/MM`
            tbucket = "/".join(tpath.split("/")[:6]) if tpath else "t/unknown"
            time_buckets[tbucket] += 1

        # Render compact ASCII logic tree for human inspection / Heyasa prompt context
        ascii_lines: list[str] = []
        for root_key, items in branches.items():
            first = items[0]
            ascii_lines.append(
                f"[{first['urt']['at']}] {root_key} ({len(items)} events, commissioned_by={first['custody']['commissioned_by']})"
            )
            for idx, item in enumerate(items):
                connector = "└─" if idx == len(items) - 1 else "├─"
                stage_tag = f"{item['stage']}:{item['log_type']}" if item["stage"] == "in_flight" else item["stage"]
                ascii_lines.append(
                    f"  {connector} [{item['urt']['at']}] {item['kind'].upper():4s} {stage_tag:20s} "
                    f"{item['uri']['op_path']} STATUS({item['status']})"
                )

        return {
            "schema": "uritime.urtlog.logic-tree/v1",
            "principal": ctx.principal,
            "total_events": len(rows),
            "branch_count": len(branches),
            "op_families": [
                {"op_family": k, **v}
                for k, v in sorted(op_families.items(), key=lambda kv: (-kv[1]["failed"], -kv[1]["total"], kv[0]))
            ],
            "time_buckets": [{"bucket": k, "count": v} for k, v in sorted(time_buckets.items())],
            "branches": {k: items for k, items in branches.items()},
            "ascii": "\n".join(ascii_lines),
        }

    def access_insights(
        self,
        ctx: AccessContext,
        *,
        since_us: int | None = None,
        until_us: int | None = None,
        deny_threshold: int = 2,
    ) -> dict[str, Any]:
        """Analyze SOA/POA/URN access_audit entries to detect group deny hotspots and propose advisory ACL actions."""
        audits = self.query_audit(ctx, since_us=since_us, until_us=until_us, limit=1000)
        deny_by_group_target: dict[tuple[str, str], int] = defaultdict(int)
        allow_by_group_target: dict[tuple[str, str], int] = defaultdict(int)
        by_decision: dict[str, int] = defaultdict(int)

        for entry in audits:
            dec = entry["decision"]
            by_decision[dec] += 1
            groups = entry.get("accessor_groups") or [f"principal:{entry['accessor']}"]
            # Roll up target_path to family prefix (first 4 segments)
            tparts = (entry.get("target_path") or "").split("/")
            tfamily = "/".join(tparts[:4])
            for g in groups:
                if dec == "DENY":
                    deny_by_group_target[(g, tfamily)] += 1
                elif dec == "ALLOW":
                    allow_by_group_target[(g, tfamily)] += 1

        recommendations: list[dict[str, Any]] = []
        for (group, tfamily), count in sorted(deny_by_group_target.items(), key=lambda kv: (-kv[1], kv[0])):
            if count >= deny_threshold:
                recommendations.append(
                    {
                        "advisory_only": True,
                        "group": group,
                        "resource_family": tfamily,
                        "deny_count": count,
                        "suggested_action": (
                            f"Review access for group '{group}' on '{tfamily}': {count} DENY events observed; "
                            "either grant explicit read-only rule on summary logs or confirm permanent block."
                        ),
                    }
                )

        return {
            "schema": "uritime.urtlog.access-insights/v1",
            "total_audit_events": len(audits),
            "by_decision": dict(by_decision),
            "deny_hotspots": [
                {"group": g, "resource_family": f, "denies": c}
                for (g, f), c in sorted(deny_by_group_target.items(), key=lambda kv: (-kv[1], kv[0]))[:15]
            ],
            "active_readers": [
                {"group": g, "resource_family": f, "allows": c}
                for (g, f), c in sorted(allow_by_group_target.items(), key=lambda kv: (-kv[1], kv[0]))[:15]
            ],
            "advisory_recommendations": recommendations,
        }

    def plan_dag(
        self,
        ctx: AccessContext,
        *,
        repository: str | None = None,
        include_settled: bool = False,
    ) -> dict[str, Any]:
        intents = self.query(ctx, kind="intent", status="planned", repository=repository, limit=500)
        settled = {} if include_settled else self.settled_plan_statuses(evt["event_id"] for evt in intents)
        if not include_settled and settled:
            intents = [evt for evt in intents if evt["event_id"] not in settled]
        by_id = {evt["event_id"]: evt for evt in intents}
        out_to_producer: dict[str, str] = {}
        for evt in intents:
            for ref in evt["outputs"]:
                if not ref.get("redacted"):
                    out_to_producer[ref["urn"]] = evt["event_id"]

        deps: dict[str, set[str]] = {eid: set() for eid in by_id}
        adj: dict[str, set[str]] = defaultdict(set)
        for evt in intents:
            eid = evt["event_id"]
            for ref in evt["inputs"]:
                producer_id = out_to_producer.get(ref["urn"])
                if producer_id and producer_id != eid:
                    deps[eid].add(producer_id)
                    adj[producer_id].add(eid)

        ready = sorted([eid for eid, d in deps.items() if not d], key=lambda eid: by_id[eid]["urt"]["at_us"])
        ordered: list[dict[str, Any]] = []
        indegree = {eid: len(d) for eid, d in deps.items()}
        while ready:
            eid = ready.pop(0)
            evt = by_id[eid]
            ordered.append(
                {
                    "event_id": eid,
                    "at": evt["urt"]["at"],
                    "uri": evt["uri"]["raw"],
                    "op_path": evt["uri"]["op_path"],
                    "depends_on": sorted(deps[eid]),
                    "dsl": evt["dsl"],
                }
            )
            for nxt in sorted(adj[eid]):
                indegree[nxt] -= 1
                if indegree[nxt] == 0:
                    ready.append(nxt)
                    ready.sort(key=lambda item: by_id[item]["urt"]["at_us"])

        cycle_ids = sorted(eid for eid, deg in indegree.items() if deg > 0)
        return {
            "ok": not cycle_ids,
            "steps": ordered,
            "cycle_event_ids": cycle_ids,
        }

    def failure_brief(
        self,
        ctx: AccessContext,
        *,
        now_us: int,
        window_seconds: int = 7200,
        repository: str | None = None,
    ) -> dict[str, Any]:
        """Summarize recent ACL-projected logs without querying plans or access audit."""
        return self._recent_log_brief(ctx, now_us, window_seconds, repository, outcomes_only=False)

    def outcome_brief(
        self,
        ctx: AccessContext,
        *,
        now_us: int,
        window_seconds: int = 7200,
        repository: str | None = None,
    ) -> dict[str, Any]:
        """Summarize recent terminal outcomes after excluding in-flight events from the sample."""
        return self._recent_log_brief(ctx, now_us, window_seconds, repository, outcomes_only=True)

    def _recent_log_brief(
        self,
        ctx: AccessContext,
        now_us: int,
        window_seconds: int,
        repository: str | None,
        *,
        outcomes_only: bool,
    ) -> dict[str, Any]:
        since_us = now_us - int(window_seconds) * 1_000_000
        recent_logs = self.query(
            ctx, kind="log", repository=repository, since_us=since_us,
            until_us=now_us, outcomes_only=outcomes_only, limit=250,
        )
        failures = [e for e in recent_logs if e["status"] in {"failed", "unknown"}]
        by_uri: dict[str, int] = defaultdict(int)
        by_op_family: dict[str, int] = defaultdict(int)
        for evt in failures:
            by_uri[evt["uri"]["raw"]] += 1
            parts = (evt["uri"].get("op_path") or "").split("/")
            by_op_family["/".join(parts[:4])] += 1
        top_hotspots = [
            {"uri": uri, "failures": count}
            for uri, count in sorted(by_uri.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
        ]
        return {
            "schema": "uritime.urtlog.outcome-brief/v1" if outcomes_only else "uritime.urtlog.failure-brief/v1",
            "principal": ctx.principal,
            "window": {"since": format_utc_us(since_us), "until": format_utc_us(now_us)},
            "recent_log_count": len(recent_logs),
            "failure_count": len(failures),
            "top_failure_hotspots": top_hotspots,
            "failure_op_families": [
                {"op_family": fam, "failures": cnt}
                for fam, cnt in sorted(by_op_family.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
            ],
        }

    def heyasa_brief(
        self,
        ctx: AccessContext,
        *,
        now_us: int,
        window_seconds: int = 7200,
        repository: str | None = None,
    ) -> dict[str, Any]:
        """Summarize recent failures together with plans and access insights."""
        brief = self.failure_brief(ctx, now_us=now_us, window_seconds=window_seconds, repository=repository)
        dag = self.plan_dag(ctx, repository=repository)
        due_now = [
            step for step in dag["steps"]
            if not step["depends_on"] and parse_utc_us(step["at"]) <= now_us
        ]
        since_us = now_us - int(window_seconds) * 1_000_000
        insights = self.access_insights(ctx, since_us=since_us, until_us=now_us)
        return {
            **brief,
            "schema": "uritime.urtlog.heyasa-brief/v2",
            "planned_dag_ok": dag["ok"],
            "planned_steps_count": len(dag["steps"]),
            "ready_to_execute_now": due_now[:10],
            "next_scheduled": dag["steps"][:10],
            "access_audit_summary": insights["by_decision"],
            "access_deny_hotspots": insights["deny_hotspots"][:5],
        }

    def compact(
        self,
        *,
        keep_days: float | None = None,
        max_events: int | None = None,
        vacuum: bool = True,
        dry_run: bool = False,
        now_us: int | None = None,
    ) -> dict[str, Any]:
        """Run atomic retention compaction on events.jsonl and SQLite tables."""
        from .retention import compact_store

        return compact_store(
            self,
            keep_days=keep_days,
            max_events=max_events,
            vacuum=vacuum,
            dry_run=dry_run,
            now_us=now_us,
        ).to_dict()
