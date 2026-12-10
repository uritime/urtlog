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
import sqlite3
import threading
from contextlib import closing, contextmanager
from typing import Iterator

DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_BUSY_TIMEOUT_MS = 10_000

_LOCAL = threading.local()

# Readers a forked child inherited from its parent. SQLite connections must not be
# used across fork, and closing one in the child is not safe either, so the child
# keeps them referenced (never used, never closed) and opens its own (RC5.54).
_INHERITED: list[dict[tuple[object, ...], sqlite3.Connection]] = []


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


def _positive_number(value: object, code: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        raise SqliteLifecycleError(code, repr(value))
    return float(value)


def _positive_int(value: object, code: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise SqliteLifecycleError(code, repr(value))
    return value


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
    cache.clear()
    return closed
