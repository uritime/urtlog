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


class _TailConflict(ValueError):
    pass


def _append_fsync_enabled() -> bool:
    """Return whether JSONL append transactions call os.fsync() after flush."""
    val = os.environ.get("URTLOG_JSONL_FSYNC", "1").strip().lower()
    return val not in {"0", "false", "no", "off"}


def _drop_zero_fill(path: Path, offset: int) -> None:
    """Truncate a NUL-only tail left by power loss after the committed prefix.

    A crash can leave the file extended with zero-filled blocks whose data never
    reached the disk. Valid JSONL never contains a NUL byte, so such a tail holds
    no record and the pending record is still authoritative in SQLite. Any other
    tail is left untouched and keeps failing closed.
    """
    if _size(path) <= offset:
        return
    with path.open("r+b") as stream:
        stream.seek(offset)
        while chunk := stream.read(1 << 20):
            if chunk.count(0) != len(chunk):
                return
        stream.truncate(offset)
        stream.flush()
        os.fsync(stream.fileno())


def _finish_append(path: Path, offset: int, line: bytes) -> None:
    if _size(path) < offset:
        raise ValueError("Event journal is shorter than its committed prefix")
    _drop_zero_fill(path, offset)
    created = not path.exists()
    with path.open("a+b") as stream:
        stream.seek(offset)
        tail = stream.read(len(line) + 1)
        if not line.startswith(tail):
            raise _TailConflict("Event journal tail conflicts with its pending record")
        stream.write(line[len(tail):])
        stream.flush()
        if _append_fsync_enabled():
            os.fsync(stream.fileno())
    if created:
        _sync_directory(path)


def _parse_line_event_id(raw: bytes, message: str) -> str:
    """Extract and validate a JSONL event_id, raising ValueError on malformed rows."""
    try:
        event_id = json.loads(raw)["event_id"]
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError(message) from error
    if not isinstance(event_id, str):
        raise ValueError(message)
    return event_id


def _pending_items(pending: bytes | Iterable[bytes], message: str) -> list[tuple[str, bytes]]:
    raw_items = [pending] if isinstance(pending, (bytes, bytearray)) else list(pending)
    items: list[tuple[str, bytes]] = []
    seen: set[str] = set()
    for raw_item in raw_items:
        for line in bytes(raw_item).splitlines(keepends=True):
            event_id = _parse_line_event_id(line, message)
            if event_id in seen:
                raise ValueError(message)
            seen.add(event_id)
            items.append((event_id, line))
    return items


def _finish_mixed_append(
    conn: sqlite3.Connection,
    path: Path,
    offset: int,
    pending: bytes | Iterable[bytes],
) -> None:
    """An older writer can publish its committed rows between our two transactions."""
    message = "Event journal tail conflicts with its pending record"
    pending_items = _pending_items(pending, message)
    if not pending_items:
        return
    pending_by_id = dict(pending_items)

    tail_ids: set[str] = set()
    seen_pending: set[str] = set()
    zero_tail_at: int | None = None
    with path.open("rb") as stream:
        stream.seek(offset)
        while True:
            end = stream.tell()
            raw = stream.readline()
            if not raw.endswith(b"\n"):
                remaining = b"".join(line for eid, line in pending_items if eid not in seen_pending)
                if raw and raw.count(0) == len(raw):
                    zero_tail_at = end
                elif not remaining.startswith(raw):
                    raise ValueError(message)
                break
            event_id = _parse_line_event_id(raw, message)
            if event_id in tail_ids:
                raise ValueError(message)
            row = conn.execute("SELECT record_json FROM events WHERE event_id = ?", (event_id,)).fetchone()
            if not row or _line(row[0]) != raw:
                raise ValueError(message)
            tail_ids.add(event_id)
            if pending_by_id.get(event_id) == raw:
                seen_pending.add(event_id)

        # Never bless a duplicate of a committed prefix entry, including pending IDs.
        forbidden_prefix_ids = tail_ids | pending_by_id.keys()
        stream.seek(0)
        while stream.tell() < offset:
            raw = stream.readline()
            event_id = _parse_line_event_id(raw, message)
            if event_id in forbidden_prefix_ids or stream.tell() > offset:
                raise ValueError(message)
    if zero_tail_at is not None:
        _drop_zero_fill(path, zero_tail_at)
    remaining = b"".join(line for eid, line in pending_items if eid not in seen_pending)
    _finish_append(path, end, remaining)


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
        if not isinstance(event_id, str) or offset is None:
            raise ValueError("Missing authoritative pending event")
        lines: list[bytes] = []
        for pending_id in event_id.split("\n"):
            stored = conn.execute("SELECT record_json FROM events WHERE event_id = ?", (pending_id,)).fetchone()
            if stored is None:
                raise ValueError("Missing authoritative pending event")
            lines.append(_line(stored[0]))
        try:
            _finish_append(path, offset, b"".join(lines))
        except _TailConflict:
            _finish_mixed_append(conn, path, offset, lines)
    else:
        rows = conn.execute("SELECT record_json FROM events ORDER BY at_us, seq")
        _replace(path, (_line(record[0]) for record in rows))
    conn.execute("UPDATE event_journal SET pending_kind = NULL, event_id = NULL, byte_offset = NULL WHERE singleton = 1")


def stage_append(conn: sqlite3.Connection, path: Path, event_id: str) -> None:
    conn.execute(
        "UPDATE event_journal SET pending_kind = 'append', event_id = ?, byte_offset = ? WHERE singleton = 1",
        (event_id, _size(path)),
    )


def stage_batch_append(conn: sqlite3.Connection, path: Path, event_ids: list[str]) -> None:
    """Stage one or more newly linked events at the current JSONL offset."""
    if not event_ids:
        return
    if len(event_ids) == 1:
        stage_append(conn, path, event_ids[0])
        return
    conn.execute(
        "UPDATE event_journal SET pending_kind = 'append', event_id = ?, byte_offset = ? WHERE singleton = 1",
        ("\n".join(event_ids), _size(path)),
    )


def stage_rebuild(conn: sqlite3.Connection) -> None:
    conn.execute("UPDATE event_journal SET pending_kind = 'rebuild' WHERE singleton = 1")
