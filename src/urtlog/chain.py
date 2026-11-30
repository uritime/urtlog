"""Tamper-evident hash chain over committed events, with archive-preserving retention.

Every committed event gets one chain link in insertion order:

    chain_hash = sha256(prev_hash + "\\n" + record_json)

where ``record_json`` is the exact canonical text stored in ``events.record_json`` and exported to
``events.jsonl``. Changing, removing or reordering a committed record breaks every later link.

Retention never drops history silently: removed events and their links are first written to a
gzip JSONL archive under ``<state_dir>/archive/``, and a checkpoint row pins the archive's SHA-256.
``verify`` merges archived and live links, so the whole chain stays verifiable after compaction.
"""
from __future__ import annotations

import gzip
import hashlib
from heapq import merge
import json
import os
import sqlite3
from pathlib import Path
from typing import Any, Iterable, Iterator

GENESIS = "0" * 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS event_chain (
    chain_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    prev_hash TEXT NOT NULL,
    chain_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS event_chain_checkpoints (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    created_us INTEGER NOT NULL,
    removed_events INTEGER NOT NULL,
    first_chain_seq INTEGER,
    last_chain_seq INTEGER,
    archive_path TEXT NOT NULL,
    archive_sha256 TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS archived_event_ids (
    checkpoint_seq INTEGER NOT NULL,
    event_id TEXT NOT NULL,
    record_sha256 TEXT NOT NULL,
    PRIMARY KEY (checkpoint_seq, event_id)
);
CREATE INDEX IF NOT EXISTS archived_event_id_lookup ON archived_event_ids(event_id);
"""


def link_hash(prev_hash: str, record_json: str) -> str:
    return hashlib.sha256(f"{prev_hash}\n{record_json}".encode("utf-8")).hexdigest()


def head(conn: sqlite3.Connection) -> str:
    """Hash of the newest link (highest chain_seq), whether it is live or already archived."""
    live = conn.execute("SELECT chain_seq, chain_hash FROM event_chain ORDER BY chain_seq DESC LIMIT 1").fetchone()
    archived = conn.execute(
        "SELECT last_chain_seq, archive_path FROM event_chain_checkpoints "
        "WHERE last_chain_seq IS NOT NULL ORDER BY last_chain_seq DESC LIMIT 1"
    ).fetchone()
    if archived and (not live or archived[0] > live[0]):
        for item in _read_archive(Path(archived[1])):
            if item["chain_seq"] == archived[0]:
                return item["chain_hash"]
        raise ValueError(f"URTLOG-CHAIN-ARCHIVE-MISSING: last link {archived[0]} not in {archived[1]}")
    return live[1] if live else GENESIS


def link(conn: sqlite3.Connection, event_id: str, record_json: str) -> str:
    """Append one link inside the caller's write transaction and return its hash."""
    prev = head(conn)
    digest = link_hash(prev, record_json)
    conn.execute(
        "INSERT INTO event_chain(event_id, prev_hash, chain_hash) VALUES (?, ?, ?)",
        (event_id, prev, digest),
    )
    return digest


def backfill(conn: sqlite3.Connection) -> int:
    """Link events committed before the chain existed, in their original insertion order."""
    rows = conn.execute(
        "SELECT e.event_id, e.record_json FROM events e "
        "LEFT JOIN event_chain c ON c.event_id = e.event_id "
        "WHERE c.event_id IS NULL ORDER BY e.seq"
    ).fetchall()
    for event_id, record_json in rows:
        link(conn, event_id, record_json)
    return len(rows)


def needs_backfill(conn: sqlite3.Connection) -> bool:
    """Fast O(1) check whether legacy/unchained rows exist at either end of events."""
    oldest = conn.execute("SELECT event_id FROM events ORDER BY seq ASC LIMIT 1").fetchone()
    if oldest is None:
        return False
    if conn.execute("SELECT 1 FROM event_chain WHERE event_id=?", (oldest[0],)).fetchone() is None:
        return True
    newest = conn.execute("SELECT event_id FROM events ORDER BY seq DESC LIMIT 1").fetchone()
    return newest is not None and conn.execute(
        "SELECT 1 FROM event_chain WHERE event_id=?", (newest[0],)
    ).fetchone() is None


def missing_archive_indexes(conn: sqlite3.Connection):
    return conn.execute(
        "SELECT seq, archive_path, archive_sha256 FROM event_chain_checkpoints c "
        "WHERE NOT EXISTS (SELECT 1 FROM archived_event_ids a WHERE a.checkpoint_seq=c.seq)"
    )


def index_archive(conn: sqlite3.Connection, checkpoint: int, items: Iterable[dict]) -> None:
    conn.executemany(
        "INSERT INTO archived_event_ids(checkpoint_seq,event_id,record_sha256) VALUES (?,?,?)",
        ((checkpoint, item["event_id"], hashlib.sha256(item["record_json"].encode()).hexdigest()) for item in items),
    )


def migrate_archive_indexes(conn: sqlite3.Connection) -> None:
    for checkpoint, name, expected in missing_archive_indexes(conn).fetchall():
        path = Path(name)
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError(f"URTLOG-CHAIN-ARCHIVE-DIGEST: {path}")
        index_archive(conn, checkpoint, _read_archive(path))


def archive_removed(
    conn: sqlite3.Connection, state_dir: Path, removed_ids: Iterable[str], created_us: int
) -> dict[str, Any] | None:
    """Write removed events with their links to a durable archive and pin it with a checkpoint.

    Must run inside the retention write transaction, before the rows are deleted.
    """
    ids = list(removed_ids)
    if not ids:
        return None
    items: list[dict[str, Any]] = []
    for offset in range(0, len(ids), 500):
        batch = ids[offset : offset + 500]
        placeholders = ",".join("?" for _ in batch)
        items.extend(
            {"chain_seq": r[0], "event_id": r[1], "prev_hash": r[2], "chain_hash": r[3], "record_json": r[4]}
            for r in conn.execute(
                "SELECT c.chain_seq, c.event_id, c.prev_hash, c.chain_hash, e.record_json "
                f"FROM event_chain c JOIN events e ON e.event_id = c.event_id WHERE c.event_id IN ({placeholders})",
                batch,
            )
        )
    items.sort(key=lambda item: item["chain_seq"])
    archive_dir = state_dir / "archive"
    archive_dir.mkdir(parents=True, exist_ok=True)
    path = archive_dir / f"events-{created_us}-{items[0]['chain_seq'] if items else 0}.jsonl.gz"
    if path.is_symlink():
        raise ValueError("Refusing to write a symlinked event archive")
    tmp = path.with_name(path.name + ".tmp")
    payload = b"".join(
        json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"
        for item in items
    )
    with open(tmp, "wb") as handle:
        with gzip.GzipFile(fileobj=handle, mode="wb", mtime=0) as gz:
            gz.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)
    _fsync_dir(archive_dir)
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    checkpoint = conn.execute(
        "INSERT INTO event_chain_checkpoints(created_us, removed_events, first_chain_seq, last_chain_seq, "
        "archive_path, archive_sha256) VALUES (?, ?, ?, ?, ?, ?)",
        (
            created_us,
            len(ids),
            items[0]["chain_seq"] if items else None,
            items[-1]["chain_seq"] if items else None,
            str(path),
            sha,
        ),
    )
    index_archive(conn, checkpoint.lastrowid, items)
    for offset in range(0, len(ids), 500):
        batch = ids[offset : offset + 500]
        placeholders = ",".join("?" for _ in batch)
        conn.execute(f"DELETE FROM event_chain WHERE event_id IN ({placeholders})", batch)
    return {"archive_path": str(path), "archive_sha256": sha, "archived_events": len(items)}


def verify(conn: sqlite3.Connection) -> dict[str, Any]:
    """Recompute the full chain (archives + live store). Never modifies state."""
    problems: list[dict[str, Any]] = []
    archived_streams: list[Iterator[dict[str, Any]]] = []
    archives = conn.execute(
        "SELECT seq, archive_path, archive_sha256 FROM event_chain_checkpoints ORDER BY seq"
    ).fetchall()
    for seq, archive_path, expected in archives:
        path = Path(archive_path)
        if not path.is_file():
            problems.append({"code": "URTLOG-CHAIN-ARCHIVE-MISSING", "checkpoint": seq, "path": archive_path})
            continue
        with path.open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        if actual != expected:
            problems.append({"code": "URTLOG-CHAIN-ARCHIVE-DIGEST", "checkpoint": seq, "path": archive_path})
            continue
        archived_streams.append(_read_archive(path))
    live = (
        {"chain_seq": r[0], "event_id": r[1], "prev_hash": r[2], "chain_hash": r[3], "record_json": r[4]}
        for r in conn.execute(
            "SELECT c.chain_seq, c.event_id, c.prev_hash, c.chain_hash, e.record_json "
            "FROM event_chain c LEFT JOIN events e ON e.event_id = c.event_id ORDER BY c.chain_seq"
        )
    )
    unlinked = conn.execute(
        "SELECT count(*) FROM events e LEFT JOIN event_chain c ON c.event_id = e.event_id WHERE c.event_id IS NULL"
    ).fetchone()[0]
    if unlinked:
        problems.append({"code": "URTLOG-CHAIN-UNLINKED", "events": unlinked})
    link_count = 0
    archived_count = 0
    previous = GENESIS
    failed = False
    # Every retention checkpoint is already sorted on chain_seq. A checkpoint
    # can interleave with live rows and other archives when timestamps arrive late.
    for item in merge(*archived_streams, live, key=lambda entry: entry["chain_seq"]):
        link_count += 1
        archived_count += int("archived" in item)
        if failed:
            continue
        error = _link_error(previous, item)
        if error:
            problems.append({"code": error, "event_id": item["event_id"], "chain_seq": item["chain_seq"]})
            failed = True
        else:
            previous = item["chain_hash"]
    return {
        "schema": "uritime.urtlog.chain-verification/v1",
        "ok": not problems,
        "links": link_count,
        "archived_links": archived_count,
        "archives": len(archives),
        "head": previous if not problems else None,
        "problems": problems,
    }


def _link_error(previous: str, item: dict[str, Any]) -> str | None:
    if item["record_json"] is None:
        return "URTLOG-CHAIN-RECORD-MISSING"
    if item["prev_hash"] != previous:
        return "URTLOG-CHAIN-BROKEN"
    if link_hash(previous, item["record_json"]) != item["chain_hash"]:
        return "URTLOG-CHAIN-RECORD-CHANGED"
    return None


def _read_archive(path: Path) -> Iterator[dict[str, Any]]:
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield {**json.loads(line), "archived": True}


def _fsync_dir(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)
