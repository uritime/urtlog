"""Durable reservation of URI Bus command keys in the event journal database."""
from __future__ import annotations

from dataclasses import dataclass
import json
import sqlite3
from typing import Any, Literal, TYPE_CHECKING

from . import event_journal

if TYPE_CHECKING:
    from .dsl import UrtEventRecord
    from .store import UrtLogStore

_KEY = "json_extract(record_json, '$.metadata.idem_id')"
_ELIGIBLE = f"source = 'uribus' AND {_KEY} IS NOT NULL"
SCHEMA = f"""
CREATE INDEX IF NOT EXISTS idx_events_uribus_idem_key
ON events({_KEY}, kind, seq DESC) WHERE {_ELIGIBLE};

CREATE TABLE IF NOT EXISTS uribus_idempotency (
    idem_id TEXT PRIMARY KEY,
    input_digest TEXT NOT NULL,
    plan_event_id TEXT NOT NULL UNIQUE,
    phase TEXT NOT NULL CHECK (phase IN ('planned', 'running', 'settled')),
    log_event_id TEXT,
    CHECK ((phase = 'settled') = (log_event_id IS NOT NULL))
);
"""


@dataclass(frozen=True)
class Claim:
    status: Literal["acquired", "planned", "in_progress", "replayed", "conflict", "expired"]
    plan_event_id: str
    receipt: dict[str, Any] | None = None


def _key(record: UrtEventRecord, kind: str) -> tuple[str, str]:
    if record.source != "uribus" or record.kind != kind:
        raise ValueError(f"Expected a URI Bus {kind} record")
    idem_id = record.metadata.get("idem_id")
    input_digest = record.metadata.get("input_digest")
    if not isinstance(idem_id, str) or not idem_id or not isinstance(input_digest, str) or not input_digest:
        raise ValueError("A URI Bus reservation requires a key and input digest")
    return idem_id, input_digest


def _legacy_claim(conn: sqlite3.Connection, idem_id: str) -> tuple[str, str, str, str | None] | None:
    """Find a pre-reservation receipt or an ambiguous pending plan by its indexed key."""
    row = conn.execute(
        "SELECT event_id, causation_id, COALESCE(json_extract(record_json, '$.metadata.input_digest'), '') AS digest "
        f"FROM events WHERE {_ELIGIBLE} "
        f"AND {_KEY} = ? AND kind = 'log' AND causation_id IS NOT NULL "
        "AND json_type(record_json, '$.metadata.receipt') = 'object' ORDER BY seq DESC LIMIT 1",
        (idem_id,),
    ).fetchone()
    if row is not None:
        return row['digest'], row['causation_id'], 'settled', row['event_id']

    row = conn.execute(
        "SELECT event_id, COALESCE(json_extract(record_json, '$.metadata.input_digest'), '') AS digest "
        f"FROM events WHERE {_ELIGIBLE} "
        f"AND {_KEY} = ? AND kind = 'intent' ORDER BY seq DESC LIMIT 1",
        (idem_id,),
    ).fetchone()
    if row is not None:
        # Old PLAN records alone cannot prove whether execution began.
        return row['digest'], row['event_id'], 'running', None
    return None


class UriBusIdempotency:
    def __init__(self, store: UrtLogStore) -> None:
        self._store = store

    def _fast_settled_replay(
        self, idem_id: str, input_digest: str, *, conn: sqlite3.Connection | None = None
    ) -> Claim | None:
        """Serve clean settled idempotent replays without opening a writer transaction.

        Without ``conn`` the lookup runs on an isolated query-only reader inside one
        read transaction, never on the shared writer connection: RC5.52 lost a gateway
        run to ``sqlite3.InterfaceError`` when this read raced the writer thread.
        """
        if conn is None:
            with self._store._evidence_reader() as reader:
                reader.execute("BEGIN")  # one snapshot for the journal, claim and event reads
                return self._fast_settled_replay(idem_id, input_digest, conn=reader)
        target = conn
        if event_journal.needs_recovery(target):
            return None
        prior = target.execute(
            'SELECT input_digest, plan_event_id, phase, log_event_id FROM uribus_idempotency WHERE idem_id = ?',
            (idem_id,),
        ).fetchone()
        if (
            prior is None
            or prior['phase'] != 'settled'
            or prior['input_digest'] != input_digest
            or not prior['log_event_id']
        ):
            return None
        row = target.execute(
            'SELECT record_json FROM events WHERE event_id = ?',
            (prior['log_event_id'],),
        ).fetchone()
        if row is None:
            return None
        return Claim('replayed', prior['plan_event_id'], json.loads(row['record_json'])['metadata']['receipt'])

    def _append(self, conn: sqlite3.Connection, record: UrtEventRecord) -> None:
        if not self._store._insert_record_in_tx(conn, record, strict=True):
            raise ValueError(f"URI Bus event was already reserved: {record.event_id}")
        event_journal.stage_append(conn, self._store.jsonl_path, record.event_id)

    def claim(self, plan: UrtEventRecord, *, plan_only: bool = False) -> Claim:
        """Atomically reserve a key before a handler can run."""
        idem_id, input_digest = _key(plan, 'intent')
        if (replayed := self._fast_settled_replay(idem_id, input_digest)) is not None:
            return replayed
        with self._store._event_connection() as conn:
            with self._store._event_transaction(conn):
                prior = conn.execute(
                    'SELECT input_digest, plan_event_id, phase, log_event_id FROM uribus_idempotency WHERE idem_id = ?',
                    (idem_id,),
                ).fetchone()
                if prior is None:
                    prior = _legacy_claim(conn, idem_id)
                    if prior is not None:
                        self._insert_claim(conn, idem_id, *prior)
                if prior is not None:
                    return self._existing(conn, idem_id, input_digest, *prior, plan_only=plan_only)

                phase = 'planned' if plan_only else 'running'
                self._append(conn, plan)
                self._insert_claim(conn, idem_id, input_digest, plan.event_id, phase, None)
            self._store._recover_event_journal(conn)
        return Claim('planned' if plan_only else 'acquired', plan.event_id)

    @staticmethod
    def _insert_claim(conn, idem_id, input_digest, plan_event_id, phase, log_event_id):
        conn.execute(
            'INSERT INTO uribus_idempotency (idem_id, input_digest, plan_event_id, phase, log_event_id) '
            'VALUES (?, ?, ?, ?, ?)',
            (idem_id, input_digest, plan_event_id, phase, log_event_id),
        )

    @staticmethod
    def _existing(conn, idem_id, input_digest, prior_digest, plan_event_id, phase, log_event_id, *, plan_only):
        if prior_digest != input_digest:
            return Claim('conflict', plan_event_id)
        if phase == 'settled':
            row = conn.execute('SELECT record_json FROM events WHERE event_id = ?', (log_event_id,)).fetchone()
            if row is None:
                return Claim('expired', plan_event_id)
            return Claim('replayed', plan_event_id, json.loads(row['record_json'])['metadata']['receipt'])
        if phase == 'running':
            return Claim('in_progress', plan_event_id)
        if not conn.execute('SELECT 1 FROM events WHERE event_id = ?', (plan_event_id,)).fetchone():
            return Claim('expired', plan_event_id)
        if plan_only:
            return Claim('planned', plan_event_id)
        conn.execute("UPDATE uribus_idempotency SET phase = 'running' WHERE idem_id = ?", (idem_id,))
        return Claim('acquired', plan_event_id)

    def finish(self, log: UrtEventRecord) -> None:
        """Commit the terminal LOG and mark the reservation settled in one transaction."""
        idem_id, input_digest = _key(log, 'log')
        if log.status not in {'succeeded', 'failed', 'canceled'} or not isinstance(log.metadata.get('receipt'), dict):
            raise ValueError('A terminal URI Bus receipt is required')
        with self._store._event_connection() as conn:
            with self._store._event_transaction(conn):
                updated = conn.execute(
                    "UPDATE uribus_idempotency SET phase = 'settled', log_event_id = ? "
                    "WHERE idem_id = ? AND input_digest = ? AND plan_event_id = ? AND phase = 'running'",
                    (log.event_id, idem_id, input_digest, log.causation_id),
                )
                if updated.rowcount != 1:
                    raise ValueError('No matching running URI Bus reservation')
                self._append(conn, log)
            self._store._recover_event_journal(conn)
