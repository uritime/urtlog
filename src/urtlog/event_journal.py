"""Recover the JSONL side of an event transaction while SQLite serializes writers."""
from __future__ import annotations

from collections.abc import Iterable
import json
import os
from pathlib import Path
import sqlite3
from tempfile import mkstemp

SCHEMA = """
CREATE TABLE IF NOT EXISTS event_journal (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    pending_kind TEXT CHECK (pending_kind IN ('append', 'rebuild')),
    event_id TEXT,
    byte_offset INTEGER
);
"""


def _size(path: Path) -> int:
    if path.is_symlink():
        raise ValueError("Refusing to write a symlinked event journal")
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return 0


def _sync_directory(path: Path) -> None:
    if os.name != "posix":
        return
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _replace(path: Path, lines: Iterable[bytes]) -> None:
    _size(path)
    fd, name = mkstemp(dir=path.parent, prefix=".events.jsonl.")
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.writelines(lines)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        _sync_directory(path)
    finally:
        temporary.unlink(missing_ok=True)


def _line(record_json: str) -> bytes:
    return record_json.encode("utf-8") + b"\n"


def _adopt_existing(conn: sqlite3.Connection, path: Path) -> None:
    """Compare old journals once and preserve the exact bytes of matching rows."""
    remaining = dict(conn.execute("SELECT event_id, record_json FROM events ORDER BY seq"))
    existing: list[bytes] = []
    if _size(path):
        with path.open("rb") as stream:
            for line in stream:
                try:
                    record = json.loads(line)
                    expected = remaining.pop(record["event_id"])
                except (KeyError, TypeError, ValueError) as error:
                    raise ValueError("Cannot reconcile existing event journal") from error
                if not line.endswith(b"\n") or line.rstrip(b"\r\n") != expected.encode("utf-8"):
                    raise ValueError("Existing event journal differs from SQLite")
                existing.append(line)
    if remaining:
        _replace(path, existing + [_line(record) for record in remaining.values()])
    conn.execute("INSERT INTO event_journal(singleton) VALUES (1)")


def _finish_append(path: Path, offset: int, line: bytes) -> None:
    if _size(path) < offset:
        raise ValueError("Event journal is shorter than its committed prefix")
    with path.open("a+b") as stream:
        stream.seek(offset)
        tail = stream.read(len(line) + 1)
        if not line.startswith(tail):
            raise ValueError("Event journal tail conflicts with its pending record")
        stream.write(line[len(tail):])
        stream.flush()
        os.fsync(stream.fileno())
    _sync_directory(path)


def needs_recovery(conn: sqlite3.Connection) -> bool:
    row = conn.execute("SELECT pending_kind FROM event_journal WHERE singleton = 1").fetchone()
    return row is None or row[0] is not None


def recover(conn: sqlite3.Connection, path: Path) -> None:
    """Replay under BEGIN IMMEDIATE, before any subsequent event transaction."""
    row = conn.execute("SELECT pending_kind, event_id, byte_offset FROM event_journal").fetchone()
    if row is None:
        _adopt_existing(conn, path)
        return
    kind, event_id, offset = row
    if kind is None:
        return
    if kind == "append":
        stored = conn.execute("SELECT record_json FROM events WHERE event_id = ?", (event_id,)).fetchone()
        if stored is None or offset is None:
            raise ValueError("Missing authoritative pending event")
        _finish_append(path, offset, _line(stored[0]))
    else:
        rows = conn.execute("SELECT record_json FROM events ORDER BY at_us, seq")
        _replace(path, (_line(record[0]) for record in rows))
    conn.execute("UPDATE event_journal SET pending_kind = NULL, event_id = NULL, byte_offset = NULL WHERE singleton = 1")


def stage_append(conn: sqlite3.Connection, path: Path, event_id: str) -> None:
    conn.execute(
        "UPDATE event_journal SET pending_kind = 'append', event_id = ?, byte_offset = ? WHERE singleton = 1",
        (event_id, _size(path)),
    )


def stage_rebuild(conn: sqlite3.Connection) -> None:
    conn.execute("UPDATE event_journal SET pending_kind = 'rebuild' WHERE singleton = 1")
