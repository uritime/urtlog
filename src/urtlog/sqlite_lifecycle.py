"""One read-connection lifecycle for UrtLog's SQLite stores.

The evidence store and the registry each grew the same reader: an independent
connection, a ``sqlite3.Row`` factory, a busy timeout and ``PRAGMA query_only=ON``.
Two copies drift — one of them raced the writer connection for months (RC5.49 lost
17 of 192 gateway runs) — so the shape lives here and both stores delegate to it.

Writers keep their own long-lived connections. This module is for reads only: it
opens no business transaction and cannot write.
"""

from __future__ import annotations

import os
from functools import partial
import sqlite3
import threading
from contextlib import closing, contextmanager
from typing import Iterator

from .values import positive_int

DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_BUSY_TIMEOUT_MS = 10_000
VALID_WAL_CHECKPOINT_MODES = frozenset({"PASSIVE", "FULL", "RESTART", "TRUNCATE"})

_LOCAL = threading.local()

# Readers a forked child inherited from its parent. SQLite connections must not be
# used across fork, and closing one in the child is not safe either, so the child
# keeps them referenced (never used, never closed) and opens its own (RC5.54).
_INHERITED: list[dict[tuple[object, ...], sqlite3.Connection]] = []

# Every persistent reader this process opened, by database path, with the thread
# cache that holds it. A store's ``close()`` uses this to close its readers in all
# threads; thread-local storage alone cannot reach another thread's cache.
_OPEN_LOCK = threading.Lock()
_OPEN: dict[str, list[tuple[int, dict[tuple[object, ...], sqlite3.Connection], tuple[object, ...], sqlite3.Connection]]] = {}
# Open store objects per path. Several stores may share one path (one per thread
# is common), and the thread caches are shared between them: only the last close
# may close the path's readers.
_OWNERS: dict[str, int] = {}


def _open_reader(db_path: object, timeout: float, busy_timeout_ms: int) -> sqlite3.Connection:
    """Open one query-only connection with the shared pragmas."""

    reader = sqlite3.connect(db_path, timeout=timeout, check_same_thread=False)
    reader.row_factory = sqlite3.Row
    reader.execute(f"PRAGMA busy_timeout={busy_timeout_ms}")
    reader.execute("PRAGMA query_only=ON")
    return reader


class SqliteLifecycleError(ValueError):
    """Invalid lifecycle argument; ``code`` is stable for callers and tests."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail

_positive_int = partial(positive_int, error=SqliteLifecycleError)


def _positive_number(value: object, code: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        raise SqliteLifecycleError(code, repr(value))
    return float(value)


@contextmanager
def reader_connection(
    db_path: object,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
) -> Iterator[sqlite3.Connection]:
    """Yield an isolated, query-only connection for durable reads."""

    _positive_number(timeout, "sqlite_lifecycle_timeout_invalid")
    busy = _positive_int(busy_timeout_ms, "sqlite_lifecycle_busy_timeout_invalid")
    with closing(_open_reader(db_path, float(timeout), busy)) as reader:
        yield reader

def _thread_readers() -> dict[tuple[object, ...], sqlite3.Connection]:
    pid = os.getpid()
    readers = getattr(_LOCAL, "readers", None)
    if readers is not None and getattr(_LOCAL, "pid", pid) != pid:
        _INHERITED.append(readers)
        readers = None
    if readers is None:
        readers = {}
        _LOCAL.readers = readers
    _LOCAL.pid = pid
    return readers


@contextmanager
def persistent_reader(
    db_path: object,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
) -> Iterator[sqlite3.Connection]:
    """Lease this thread's reusable query-only connection.

    Reuse avoids a connect per read (the RC5.33 registry mechanism). The
    connection never leaves its thread, and every lease ends with a rollback so an
    open read transaction cannot pin the WAL.
    """

    timeout_value = _positive_number(timeout, "sqlite_lifecycle_timeout_invalid")
    busy = _positive_int(busy_timeout_ms, "sqlite_lifecycle_busy_timeout_invalid")
    key = (str(db_path), timeout_value, busy)
    cache = _thread_readers()
    reader = cache.get(key)
    if reader is None:
        reader = _open_reader(db_path, timeout_value, busy)
        cache[key] = reader
        with _OPEN_LOCK:
            _OPEN.setdefault(str(db_path), []).append((os.getpid(), cache, key, reader))
    try:
        yield reader
    finally:
        while reader.in_transaction:
            reader.rollback()


def close_persistent_readers() -> int:
    """Close this thread's pooled readers and report how many were closed."""

    cache = getattr(_LOCAL, "readers", None)
    if not cache:
        return 0
    if getattr(_LOCAL, "pid", os.getpid()) != os.getpid():
        # Inherited from the parent: forget it here, never close the parent's connections.
        _INHERITED.append(cache)
        _LOCAL.readers = {}
        _LOCAL.pid = os.getpid()
        return 0
    closed = 0
    for reader in cache.values():
        try:
            reader.close()
            closed += 1
        except sqlite3.Error:  # already closed
            closed += 1
    _forget(lambda entry: entry[1] is cache)
    cache.clear()
    return closed


def _forget(match) -> None:
    with _OPEN_LOCK:
        for path in list(_OPEN):
            kept = [entry for entry in _OPEN[path] if not match(entry)]
            if kept:
                _OPEN[path] = kept
            else:
                del _OPEN[path]


def acquire_owner(db_path: object) -> None:
    """Record one open store on ``db_path``; pair with :func:`release_owner`."""

    with _OPEN_LOCK:
        key = str(db_path)
        _OWNERS[key] = _OWNERS.get(key, 0) + 1


def release_owner(db_path: object) -> int:
    """Release one store on ``db_path``; the last release closes the path's readers.

    Returns the number of readers closed (0 while other stores remain open).
    """

    key = str(db_path)
    with _OPEN_LOCK:
        remaining = _OWNERS.get(key, 0) - 1
        if remaining > 0:
            _OWNERS[key] = remaining
            return 0
        _OWNERS.pop(key, None)
        entries = _OPEN.pop(key, [])
    return _close_entries(entries)


def close_readers_for(db_path: object) -> int:
    """Close every persistent reader of ``db_path`` in all threads of this process.

    Stores call :func:`release_owner` instead, which closes only after the last
    store on the path. Each reader is evicted from its thread's cache, so a store
    reopened on the same path gets a fresh connection. No thread may be reading
    the path when this runs: closing a connection in use in another thread is
    unsafe. Readers inherited across fork belong to the parent: they are
    forgotten here, never closed.
    """

    with _OPEN_LOCK:
        entries = _OPEN.pop(str(db_path), [])
    return _close_entries(entries)


def _close_entries(entries) -> int:
    pid = os.getpid()
    closed = 0
    for owner, cache, key, reader in entries:
        if owner != pid:
            _INHERITED.append({key: reader})
            continue
        if cache.get(key) is reader:
            cache.pop(key, None)
        try:
            reader.close()
        except sqlite3.Error:  # already closed
            pass
        closed += 1
    return closed


def close_connection(conn: sqlite3.Connection, *, db_path: str | Path, reader_owner: bool) -> None:
    """Close one store connection and release shared readers when this store owns them."""
    try:
        conn.close()
    finally:
        if reader_owner:
            release_owner(db_path)


def checkpoint_wal(conn: sqlite3.Connection, mode: str = "PASSIVE") -> tuple[int, int, int]:
    """Run PRAGMA wal_checkpoint on a writer connection and return (busy, log, checkpointed)."""
    normalized = mode.strip().upper()
    if normalized not in VALID_WAL_CHECKPOINT_MODES:
        raise ValueError(f"Unsupported WAL checkpoint mode: {mode!r}")
    row = conn.execute(f"PRAGMA wal_checkpoint({normalized})").fetchone()
    if row is None:
        return (0, 0, 0)
    return (int(row[0]), int(row[1]), int(row[2]))


def close_store(store: object) -> None:
    """Close a store's writer connection and release its shared readers once."""
    reader_owner = bool(getattr(store, "_reader_owner", False))
    if reader_owner:
        store._reader_owner = False
    close_connection(store.conn, db_path=store.db_path, reader_owner=reader_owner)
