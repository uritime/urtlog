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

# Applied by SCHEMA for new stores and lazily by expire_archives: existing stores skip SCHEMA.
EXPIRY_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS event_chain_expired (
    checkpoint_seq INTEGER PRIMARY KEY,
    expired_us INTEGER NOT NULL,
    created_us INTEGER NOT NULL,
    removed_events INTEGER NOT NULL,
    first_chain_seq INTEGER,
    last_chain_seq INTEGER,
    archive_path TEXT NOT NULL,
    archive_sha256 TEXT NOT NULL
)""",
    # Hash of the last expired link before each retained link, so verify can resume there.
    "CREATE TABLE IF NOT EXISTS event_chain_anchors (chain_seq INTEGER PRIMARY KEY, chain_hash TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS event_chain_anchor_hash ON event_chain_anchors(chain_hash)",
)
SCHEMA += "".join(f"{ddl};\n" for ddl in EXPIRY_SCHEMA)


def _has_expiry_tables(conn: sqlite3.Connection) -> bool:
    return conn.execute(
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('event_chain_expired','event_chain_anchors')"
    ).fetchone()[0] == 2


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

    Must run inside the retention write transaction, before the rows are deleted. Rows are
    streamed in chain order into the gzip file, so memory stays bounded by one batch.
    """
    ids = list(removed_ids)
    if not ids:
        return None
    conn.execute("CREATE TEMP TABLE IF NOT EXISTS retention_removed(event_id TEXT PRIMARY KEY)")
    conn.execute("DELETE FROM temp.retention_removed")
    conn.executemany("INSERT OR IGNORE INTO temp.retention_removed VALUES (?)", ((i,) for i in ids))
    # Retention deletes by requested ID, but the archive's inner joins omit missing
    # records or links. Check each selected ID under the same write lock before
    # opening any file, even when both endpoints passed the startup probe.
    matched = conn.execute(
        "SELECT count(*) FROM temp.retention_removed r "
        "WHERE EXISTS (SELECT 1 FROM event_chain c WHERE c.event_id = r.event_id) "
        "AND EXISTS (SELECT 1 FROM events e WHERE e.event_id = r.event_id)"
    ).fetchone()[0]
    if matched != len(ids):
        raise ValueError(f"URTLOG-CHAIN-UNLINKED: retention requested={len(ids)} matched={matched}")
    rows = conn.execute(
        "SELECT c.chain_seq, c.event_id, c.prev_hash, c.chain_hash, e.record_json "
        "FROM event_chain c JOIN temp.retention_removed r ON r.event_id = c.event_id "
        "JOIN events e ON e.event_id = c.event_id ORDER BY c.chain_seq"
    )
    first = rows.fetchone()
    first_seq = first[0] if first else 0
    archive_dir = state_dir / "archive"
    archive_dir.mkdir(parents=True, exist_ok=True)
    path = archive_dir / f"events-{created_us}-{first_seq}.jsonl.gz"
    if path.is_symlink():
        raise ValueError("Refusing to write a symlinked event archive")
    tmp = path.with_name(path.name + ".tmp")
    index: list[tuple[str, str]] = []
    last_seq = None
    with open(tmp, "wb") as handle:
        with gzip.GzipFile(fileobj=handle, mode="wb", mtime=0) as gz:
            for r in ([first] if first else []), rows:
                for seq, event_id, prev_hash, chain_hash, record_json in r:
                    item = {"chain_seq": seq, "event_id": event_id, "prev_hash": prev_hash,
                            "chain_hash": chain_hash, "record_json": record_json}
                    gz.write(json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n")
                    index.append((event_id, hashlib.sha256(record_json.encode()).hexdigest()))
                    last_seq = seq
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)
    _fsync_dir(archive_dir)
    with path.open("rb") as stream:
        sha = hashlib.file_digest(stream, "sha256").hexdigest()
    checkpoint = conn.execute(
        "INSERT INTO event_chain_checkpoints(created_us, removed_events, first_chain_seq, last_chain_seq, "
        "archive_path, archive_sha256) VALUES (?, ?, ?, ?, ?, ?)",
        (created_us, len(ids), first_seq if first else None, last_seq, str(path), sha),
    )
    conn.executemany(
        "INSERT INTO archived_event_ids(checkpoint_seq,event_id,record_sha256) VALUES (?,?,?)",
        ((checkpoint.lastrowid, event_id, digest) for event_id, digest in index),
    )
    conn.execute(
        "DELETE FROM event_chain WHERE event_id IN (SELECT event_id FROM temp.retention_removed)"
    )
    conn.execute("DELETE FROM temp.retention_removed")
    return {"archive_path": str(path), "archive_sha256": sha, "archived_events": len(index)}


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
    previous_seq = 0
    anchored = 0
    expiry_tables = _has_expiry_tables(conn)
    for item in merge(*archived_streams, live, key=lambda entry: entry["chain_seq"]):
        link_count += 1
        archived_count += int("archived" in item)
        if failed:
            continue
        error = _link_error(previous, item)
        if error == "URTLOG-CHAIN-BROKEN" and expiry_tables and _anchored(conn, item, previous_seq):
            # Links before this one were expired on purpose; resume from their pinned hash.
            anchored += 1
            error = _link_error(item["prev_hash"], item)
        previous_seq = item["chain_seq"]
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
        "expired_archives": (
            conn.execute("SELECT count(*) FROM event_chain_expired").fetchone()[0] if expiry_tables else 0
        ),
        "anchored_gaps": anchored,
        "head": previous if not problems else None,
        "problems": problems,
    }


def _anchored(conn: sqlite3.Connection, item: dict[str, Any], previous_seq: int) -> bool:
    """True when an expired link between the previous checked link and this one owns its prev_hash."""
    row = conn.execute(
        "SELECT 1 FROM event_chain_anchors WHERE chain_hash=? AND chain_seq>? AND chain_seq<? LIMIT 1",
        (item["prev_hash"], previous_seq, item["chain_seq"]),
    ).fetchone()
    return row is not None


def _next_orphan_audit_seq(conn: sqlite3.Connection) -> int:
    """Allocate a negative sequence for synthetic orphan-prefix audit rows."""
    lowest = conn.execute("SELECT min(checkpoint_seq) FROM event_chain_expired").fetchone()[0]
    return min(0, int(lowest if lowest is not None else 0)) - 1


def expire_archives(
    conn: sqlite3.Connection, archive_dir: Path, cutoff_us: int, expired_us: int, *, dry_run: bool = False
) -> dict[str, Any]:
    """Retire checkpoints created before ``cutoff_us`` so their archive files can be deleted.

    Runs inside the retention write transaction. Each archive is digest-checked and read once:
    the hash of every expired link followed by a retained one becomes an anchor, the checkpoint
    row moves to ``event_chain_expired`` and its ID tombstones are dropped. The checkpoint that
    holds the chain head is never expired. Delete the files with ``delete_expired_files`` after commit.
    """
    live_max = conn.execute("SELECT max(chain_seq) FROM event_chain").fetchone()[0] or 0
    archived_max = conn.execute("SELECT max(last_chain_seq) FROM event_chain_checkpoints").fetchone()[0] or 0
    rows = conn.execute(
        "SELECT seq, created_us, removed_events, first_chain_seq, last_chain_seq, archive_path, archive_sha256 "
        "FROM event_chain_checkpoints WHERE created_us < ? ORDER BY seq",
        (cutoff_us,),
    ).fetchall()
    expired: list[tuple] = []
    runs: list[list] = []  # [first_seq, last_seq, last_hash] of contiguous expired links
    problems: list[dict[str, Any]] = []
    for row in rows:
        seq, last_seq, name, digest = row[0], row[4], Path(row[5]), row[6]
        if last_seq is not None and last_seq == archived_max and archived_max > live_max:
            continue  # holds the chain head; head() still reads it
        if not name.is_file() or name.is_symlink() or name.parent.resolve() != archive_dir.resolve():
            problems.append({"code": "URTLOG-CHAIN-ARCHIVE-MISSING", "checkpoint": seq, "path": str(name)})
            continue
        with name.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                problems.append({"code": "URTLOG-CHAIN-ARCHIVE-DIGEST", "checkpoint": seq, "path": str(name)})
                continue
        for item in _read_archive(name):
            if runs and runs[-1][1] + 1 == item["chain_seq"]:
                runs[-1][1:] = [item["chain_seq"], item["chain_hash"]]
            else:
                runs.append([item["chain_seq"], item["chain_seq"], item["chain_hash"]])
        expired.append(row)
    runs.sort()
    merged: list[list] = []
    for run in runs:
        if merged and merged[-1][1] + 1 >= run[0]:
            if run[1] > merged[-1][1]:
                merged[-1][1:] = run[1:]
        else:
            merged.append(list(run))
    report = {
        "archives_expired": len(expired),
        "archive_bytes_freed": sum(Path(r[5]).stat().st_size for r in expired),
        "anchors_added": len(merged),
        "problems": problems,
    }
    if dry_run or not expired:
        return report
    for ddl in EXPIRY_SCHEMA:  # not executescript: that would commit the caller's transaction
        conn.execute(ddl)
    conn.executemany(
        "INSERT OR REPLACE INTO event_chain_anchors(chain_seq, chain_hash) VALUES (?, ?)",
        ((last, digest) for _, last, digest in merged),
    )
    # An older anchor directly before a newly expired run no longer precedes a retained link.
    conn.executemany("DELETE FROM event_chain_anchors WHERE chain_seq=?", ((first - 1,) for first, _, _ in merged))
    for seq, created, removed, first, last, name, digest in expired:
        collision = conn.execute(
            "SELECT archive_path FROM event_chain_expired WHERE checkpoint_seq=?", (seq,)
        ).fetchone()
        if collision is not None:
            if not str(collision[0]).startswith("orphan-prefix://"):
                raise ValueError(
                    f"URTLOG-CHAIN-EXPIRED-CONFLICT checkpoint={seq} archive={collision[0]}"
                )
            conn.execute(
                "UPDATE event_chain_expired SET checkpoint_seq=? WHERE checkpoint_seq=?",
                (_next_orphan_audit_seq(conn), seq),
            )
        conn.execute(
            "INSERT INTO event_chain_expired VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (seq, expired_us, created, removed, first, last, name, digest),
        )
        conn.execute("DELETE FROM archived_event_ids WHERE checkpoint_seq=?", (seq,))
        conn.execute("DELETE FROM event_chain_checkpoints WHERE seq=?", (seq,))
    return report


def delete_expired_files(conn: sqlite3.Connection, archive_dir: Path) -> int:
    """Delete archive files of committed expired checkpoints. Idempotent; returns files removed."""
    removed = 0
    if not _has_expiry_tables(conn):
        return 0
    root = archive_dir.resolve()
    for (name,) in conn.execute("SELECT archive_path FROM event_chain_expired").fetchall():
        path = Path(name)
        if path.is_file() and not path.is_symlink() and path.parent.resolve() == root:
            path.unlink()
            removed += 1
    if removed:
        _fsync_dir(archive_dir)
    return removed


def anchor_orphaned_prefix(
    conn: sqlite3.Connection, *, now_us: int, dry_run: bool = True
) -> dict[str, Any]:
    """Anchor and prune event_chain links whose events were deleted before archive retention."""
    rows = conn.execute(
        "SELECT c.chain_seq, c.event_id, c.chain_hash FROM event_chain c "
        "LEFT JOIN events e ON e.event_id = c.event_id "
        "LEFT JOIN archived_event_ids a ON a.event_id = c.event_id "
        "WHERE e.event_id IS NULL AND a.event_id IS NULL ORDER BY c.chain_seq"
    ).fetchall()
    if not rows:
        return {
            "schema": "uritime.urtlog.orphan-anchor/v1",
            "dry_run": dry_run,
            "orphaned_links": 0,
            "first_chain_seq": None,
            "last_chain_seq": None,
            "boundary_anchors": 0,
            "anchored": False,
        }
    anchors: list[tuple[int, str]] = []
    for idx, (seq, _eid, digest) in enumerate(rows):
        if idx + 1 == len(rows) or rows[idx + 1][0] != seq + 1:
            anchors.append((seq, digest))
    first_seq, last_seq = rows[0][0], rows[-1][0]
    report: dict[str, Any] = {
        "schema": "uritime.urtlog.orphan-anchor/v1",
        "dry_run": dry_run,
        "orphaned_links": len(rows),
        "first_chain_seq": first_seq,
        "last_chain_seq": last_seq,
        "boundary_anchors": len(anchors),
        "anchored": False,
    }
    if dry_run:
        return report
    for ddl in EXPIRY_SCHEMA:  # not executescript: preserve caller transaction
        conn.execute(ddl)
    conn.executemany(
        "INSERT OR IGNORE INTO event_chain_anchors(chain_seq, chain_hash) VALUES (?, ?)",
        anchors,
    )
    audit_seq = _next_orphan_audit_seq(conn)
    summary = json.dumps(
        {"first_chain_seq": first_seq, "last_chain_seq": last_seq, "orphaned_links": len(rows), "boundary_seqs": [s for s, _ in anchors]},
        sort_keys=True,
        separators=(",", ":"),
    )
    summary_sha = hashlib.sha256(summary.encode()).hexdigest()
    conn.execute(
        "INSERT INTO event_chain_expired VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (audit_seq, int(now_us), int(now_us), len(rows), first_seq, last_seq, f"orphan-prefix://urtlog/seq-{first_seq}-{last_seq}", summary_sha),
    )
    seqs = [(r[0],) for r in rows]
    for off in range(0, len(seqs), 1000):
        conn.executemany("DELETE FROM event_chain WHERE chain_seq=?", seqs[off : off + 1000])
    report["anchored"] = True
    report["audit_checkpoint_seq"] = audit_seq
    return report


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
