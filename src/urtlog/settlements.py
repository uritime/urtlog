"""Retain terminal outcomes in a rebuildable projection of verified archive checkpoints."""
from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Iterable, Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS archived_settlements (
    causation_id TEXT PRIMARY KEY,
    chain_seq INTEGER NOT NULL,
    status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settlement_checkpoints (
    checkpoint_seq INTEGER PRIMARY KEY
);
"""

_MISSING = """
SELECT c.seq, c.archive_path, c.archive_sha256 FROM event_chain_checkpoints c
WHERE NOT EXISTS (SELECT 1 FROM settlement_checkpoints s WHERE s.checkpoint_seq = c.seq)
ORDER BY c.seq
"""

_TERMINAL = ("succeeded", "failed", "canceled")


def _outcomes(path: Path, digest: str) -> Iterator[tuple[str, int, str]]:
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError(f"URTLOG-CHAIN-ARCHIVE-DIGEST: {path}")
        stream.seek(0)
        with gzip.GzipFile(fileobj=stream) as entries:
            for line in entries:
                item = json.loads(line)
                record = json.loads(item["record_json"])
                cause = record.get("causation_id")
                if record["kind"] == "log" and cause is not None and record["status"] in _TERMINAL:
                    yield cause, item["chain_seq"], record["status"]


def _index_checkpoint(conn: sqlite3.Connection, checkpoint: int, name: str, digest: str) -> None:
    # Stage in a private temp table. Reading and decompressing an old archive may take
    # much longer than ordinary appends and must not hold the event store's writer lock.
    with conn:
        conn.execute("CREATE TEMP TABLE IF NOT EXISTS staged_outcomes(causation_id TEXT, chain_seq INTEGER, status TEXT)")
        conn.execute("DELETE FROM temp.staged_outcomes")
        conn.executemany("INSERT INTO temp.staged_outcomes VALUES (?, ?, ?)", _outcomes(Path(name), digest))
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        claimed = conn.execute("INSERT OR IGNORE INTO settlement_checkpoints VALUES (?)", (checkpoint,))
        if claimed.rowcount:
            conn.execute(
                """INSERT INTO archived_settlements(causation_id, chain_seq, status)
                   SELECT causation_id, chain_seq, status FROM temp.staged_outcomes WHERE true
                   ON CONFLICT(causation_id) DO UPDATE SET chain_seq=excluded.chain_seq, status=excluded.status
                   WHERE excluded.chain_seq > archived_settlements.chain_seq"""
            )


def latest_statuses(conn: sqlite3.Connection) -> dict[str, str]:
    """Read live outcomes and archived outcomes from one snapshot, ordered by original insertion."""
    while True:
        with conn:
            conn.execute("BEGIN")
            missing = conn.execute(_MISSING + " LIMIT 1").fetchone()
            if missing is None:
                rows = conn.execute(
                    """SELECT causation_id, status, chain_seq FROM archived_settlements
                       UNION ALL
                       SELECT e.causation_id, e.status, c.chain_seq FROM events e JOIN event_chain c USING(event_id)
                       WHERE e.kind='log' AND e.causation_id IS NOT NULL AND e.status IN (?, ?, ?)
                       ORDER BY chain_seq""",
                    _TERMINAL,
                )
                return {cause: status for cause, status, _ in rows}
        _index_checkpoint(conn, *missing)


def latest_statuses_for(conn: sqlite3.Connection, causation_ids: Iterable[str]) -> dict[str, str]:
    """Read live and archived terminal outcomes strictly for the given causation IDs."""
    targets = tuple(dict.fromkeys(str(cid) for cid in causation_ids if cid))
    if not targets:
        return {}
    while True:
        with conn:
            conn.execute("BEGIN")
            missing = conn.execute(_MISSING + " LIMIT 1").fetchone()
            if missing is None:
                pairs: list[tuple[str, str, int]] = []
                for offset in range(0, len(targets), 400):
                    batch = targets[offset : offset + 400]
                    placeholders = ",".join("?" for _ in batch)
                    pairs.extend(
                        conn.execute(
                            f"SELECT causation_id, status, chain_seq FROM archived_settlements "
                            f"WHERE causation_id IN ({placeholders})",
                            batch,
                        ).fetchall()
                    )
                    pairs.extend(
                        conn.execute(
                            f"""SELECT e.causation_id, e.status, c.chain_seq
                                FROM events e JOIN event_chain c USING(event_id)
                                WHERE e.causation_id IN ({placeholders})
                                  AND +e.kind='log' AND e.status IN (?, ?, ?)""",
                            (*batch, *_TERMINAL),
                        ).fetchall()
                    )
                pairs.sort(key=lambda row: row[2])
                return {cause: status for cause, status, _ in pairs}
        _index_checkpoint(conn, *missing)
