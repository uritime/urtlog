"""Atomic retention and compaction for URTLog JSONL and SQLite event stores.

Preserves UnifiedRegistry (``registry.sqlite3``), ``access_audit``, ``audit.jsonl``,
and content-addressed ``vault/`` untouched while bounding ``events.jsonl`` and
``urilog.sqlite3`` by age (``keep_days``) and/or count (``max_events``).
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import tempfile
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .store import UrtLogStore

_BATCH_SIZE = 500
_US_PER_DAY = 86_400 * 1_000_000


@dataclass(frozen=True)
class RetentionPolicy:
    keep_days: float | None = None
    max_events: int | None = None
    vacuum: bool = True
    dry_run: bool = False
    now_us: int | None = None

    def __post_init__(self) -> None:
        if self.keep_days is None and self.max_events is None:
            raise ValueError("RetentionPolicy requires at least one of keep_days or max_events")
        if self.keep_days is not None:
            if isinstance(self.keep_days, bool) or not isinstance(self.keep_days, (int, float)):
                raise ValueError("keep_days must be a positive finite number")
            if not math.isfinite(self.keep_days) or self.keep_days <= 0:
                raise ValueError("keep_days must be a positive finite number")
        if self.max_events is not None:
            if isinstance(self.max_events, bool) or not isinstance(self.max_events, int) or self.max_events < 0:
                raise ValueError("max_events must be a non-negative integer")
        if self.now_us is not None:
            if isinstance(self.now_us, bool) or not isinstance(self.now_us, int) or self.now_us < 0:
                raise ValueError("now_us must be a non-negative integer microsecond timestamp")


@dataclass(frozen=True)
class RetentionReport:
    schema: str
    dry_run: bool
    events_before: int
    events_after: int
    removed_events: int
    jsonl_bytes_before: int
    jsonl_bytes_after: int
    sqlite_bytes_before: int
    sqlite_bytes_after: int
    vacuumed: bool
    registry_preserved: bool = True
    audit_preserved: bool = True
    vault_preserved: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _file_size(path: Path) -> int:
    try:
        return path.stat().st_size if path.exists() else 0
    except OSError:
        return 0


def _sqlite_total_size(db_path: Path) -> int:
    return (
        _file_size(db_path)
        + _file_size(Path(f"{db_path}-wal"))
        + _file_size(Path(f"{db_path}-shm"))
    )


def _sync_dir(directory: Path) -> None:
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _atomic_write_lines(path: Path, lines: list[str]) -> None:
    if path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlinked log path: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=path.parent,
        prefix=".events.jsonl.compact.",
        delete=False,
    ) as handle:
        tmp_path = Path(handle.name)
        try:
            for line in lines:
                handle.write(line)
                handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
    os.replace(tmp_path, path)
    _sync_dir(path.parent)


def _now_utc_us() -> int:
    return int(datetime.now(timezone.utc).timestamp() * 1_000_000)


def compact_store(
    store: "UrtLogStore",
    *,
    keep_days: float | None = None,
    max_events: int | None = None,
    vacuum: bool = True,
    dry_run: bool = False,
    now_us: int | None = None,
) -> RetentionReport:
    """Prune expired/excess event rows and atomically rewrite events.jsonl + SQLite."""
    policy = RetentionPolicy(
        keep_days=keep_days,
        max_events=max_events,
        vacuum=vacuum,
        dry_run=dry_run,
        now_us=now_us,
    )
    if store.db_path.is_symlink() or store.jsonl_path.is_symlink():
        raise ValueError("Refusing to compact symlinked store files")

    jsonl_before = _file_size(store.jsonl_path)
    sqlite_before = _sqlite_total_size(store.db_path)

    rows = store.conn.execute(
        "SELECT seq, event_id, at_us, record_json FROM events ORDER BY at_us ASC, seq ASC"
    ).fetchall()
    events_before = len(rows)

    kept = list(rows)
    if policy.keep_days is not None:
        reference_us = policy.now_us if policy.now_us is not None else _now_utc_us()
        cutoff_us = reference_us - int(policy.keep_days * _US_PER_DAY)
        kept = [row for row in kept if int(row["at_us"]) >= cutoff_us]
    if policy.max_events is not None:
        kept = kept[-policy.max_events :] if policy.max_events > 0 else []

    kept_ids = {str(row["event_id"]) for row in kept}
    removed_ids = [str(row["event_id"]) for row in rows if str(row["event_id"]) not in kept_ids]
    events_after = len(kept)
    removed_count = len(removed_ids)

    if policy.dry_run:
        return RetentionReport(
            schema="uritime.urtlog.retention-report/v1",
            dry_run=True,
            events_before=events_before,
            events_after=events_after,
            removed_events=removed_count,
            jsonl_bytes_before=jsonl_before,
            jsonl_bytes_after=jsonl_before,
            sqlite_bytes_before=sqlite_before,
            sqlite_bytes_after=sqlite_before,
            vacuumed=False,
        )

    if removed_ids:
        with store.conn:
            for offset in range(0, len(removed_ids), _BATCH_SIZE):
                batch = removed_ids[offset : offset + _BATCH_SIZE]
                placeholders = ",".join("?" for _ in batch)
                store.conn.execute(f"DELETE FROM events WHERE event_id IN ({placeholders})", batch)
                store.conn.execute(f"DELETE FROM events_fts WHERE event_id IN ({placeholders})", batch)
        _atomic_write_lines(store.jsonl_path, [str(row["record_json"]) for row in kept])

    vacuumed = False
    if policy.vacuum and (removed_ids or _file_size(Path(f"{store.db_path}-wal")) > 0):
        store.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        store.conn.execute("VACUUM")
        store.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        vacuumed = True

    return RetentionReport(
        schema="uritime.urtlog.retention-report/v1",
        dry_run=False,
        events_before=events_before,
        events_after=events_after,
        removed_events=removed_count,
        jsonl_bytes_before=jsonl_before,
        jsonl_bytes_after=_file_size(store.jsonl_path),
        sqlite_bytes_before=sqlite_before,
        sqlite_bytes_after=_sqlite_total_size(store.db_path),
        vacuumed=vacuumed,
    )


def compact_state_dir(
    state_dir: Path | str,
    *,
    keep_days: float | None = None,
    max_events: int | None = None,
    vacuum: bool = True,
    dry_run: bool = False,
    now_us: int | None = None,
) -> RetentionReport:
    """Open an URTLog state directory and run bounded atomic retention compaction."""
    from .store import UrtLogStore

    with UrtLogStore(state_dir, wire_audit_sink=False) as store:
        return compact_store(
            store,
            keep_days=keep_days,
            max_events=max_events,
            vacuum=vacuum,
            dry_run=dry_run,
            now_us=now_us,
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m urtlog.retention",
        description="Atomic retention and compaction for URTLog JSONL and SQLite event stores",
    )
    parser.add_argument("--state", type=Path, required=True, help="URTLog state directory")
    parser.add_argument("--keep-days", type=float, default=None, help="Retain events newer than N days")
    parser.add_argument("--max-events", type=int, default=None, help="Retain at most N most-recent events")
    parser.add_argument("--no-vacuum", action="store_true", help="Skip SQLite VACUUM and WAL truncation")
    parser.add_argument("--dry-run", action="store_true", help="Compute retention counts without modifying files")
    args = parser.parse_args(argv)
    report = compact_state_dir(
        args.state,
        keep_days=args.keep_days,
        max_events=args.max_events,
        vacuum=not args.no_vacuum,
        dry_run=args.dry_run,
    )
    print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
