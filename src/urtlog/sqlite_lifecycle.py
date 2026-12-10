"""One read-connection lifecycle for UrtLog's SQLite stores.

The evidence store and the registry each grew the same reader: an independent
connection, a ``sqlite3.Row`` factory, a busy timeout and ``PRAGMA query_only=ON``.
Two copies drift — one of them raced the writer connection for months (RC5.49 lost
17 of 192 gateway runs) — so the shape lives here and both stores delegate to it.

Writers keep their own long-lived connections. This module is for reads only: it
opens no business transaction and cannot write.
"""

from __future__ import annotations

import sqlite3
from contextlib import closing, contextmanager
from typing import Iterator

DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_BUSY_TIMEOUT_MS = 10_000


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
    with closing(sqlite3.connect(db_path, timeout=timeout)) as reader:
        reader.row_factory = sqlite3.Row
        reader.execute(f"PRAGMA busy_timeout={busy}")
        reader.execute("PRAGMA query_only=ON")
        yield reader
