"""Atomic retention and compaction for URTLog JSONL and SQLite event stores.

Preserves UnifiedRegistry (``registry.sqlite3``), ``access_audit``, ``audit.jsonl``,
and content-addressed ``vault/`` untouched while bounding ``events.jsonl`` and
``urilog.sqlite3`` by age (``keep_days``) and/or count (``max_events``).
"""
from __future__ import annotations

import argparse
from contextlib import nullcontext
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import sqlite3
from typing import TYPE_CHECKING, Any, Iterable

from . import chain, contracts, event_journal

if TYPE_CHECKING:
    from .store import UrtLogStore

_BATCH_SIZE = 500
_US_PER_DAY = 86_400 * 1_000_000


@dataclass(frozen=True)
class RetentionPolicy:
    keep_days: float | None = None
    max_events: int | None = None
    preserve_sources: tuple[str, ...] = ()
    vacuum: bool = True
    dry_run: bool = False
    now_us: int | None = None
    archive_keep_days: float | None = None

    def __post_init__(self) -> None:
        if self.keep_days is None and self.max_events is None and self.archive_keep_days is None:
            raise ValueError("RetentionPolicy requires at least one of keep_days, max_events or archive_keep_days")
        if self.archive_keep_days is not None:
            if isinstance(self.archive_keep_days, bool) or not isinstance(self.archive_keep_days, (int, float)):
                raise ValueError("archive_keep_days must be a positive finite number")
            if not math.isfinite(self.archive_keep_days) or self.archive_keep_days <= 0:
                raise ValueError("archive_keep_days must be a positive finite number")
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
        if isinstance(self.preserve_sources, (str, bytes)) or not isinstance(self.preserve_sources, tuple):
            raise ValueError("preserve_sources must be a tuple of non-empty strings")
        if any(not isinstance(src, str) or not src.strip() for src in self.preserve_sources):
            raise ValueError("preserve_sources must contain non-empty strings")


def _normalize_preserve_sources(sources: Iterable[str] | None) -> tuple[str, ...]:
    if sources is None:
        return ()
    if isinstance(sources, (str, bytes)):
        raise ValueError("preserve_sources must be an iterable of non-empty strings")
    return tuple(src.strip() if isinstance(src, str) else src for src in sources)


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
    archive_path: str | None = None
    archive_sha256: str | None = None
    archives_expired: int = 0
    archive_bytes_freed: int = 0
    archive_problems: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _file_size(path: Path) -> int:
    try:
        return path.stat().st_size if path.exists() else 0
    except OSError:
        return 0


def _checkpoint_sibling_sqlite(db_path: Path) -> bool:
    """Truncate uncheckpointed WAL frames on sibling SQLite stores (e.g., registry.sqlite3)."""
    if not db_path.is_file() or _file_size(Path(f"{db_path}-wal")) <= 0:
        return False
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(str(db_path), timeout=5.0)
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return True
    except sqlite3.Error:
        return False
    finally:
        if conn is not None:
            conn.close()


def _sqlite_total_size(db_path: Path) -> int:
    return (
        _file_size(db_path)
        + _file_size(Path(f"{db_path}-wal"))
        + _file_size(Path(f"{db_path}-shm"))
    )


def _now_utc_us() -> int:
    return int(datetime.now(timezone.utc).timestamp() * 1_000_000)


def compact_store(
    store: "UrtLogStore",
    *,
    keep_days: float | None = None,
    max_events: int | None = None,
    preserve_sources: Iterable[str] | None = None,
    vacuum: bool = True,
    dry_run: bool = False,
    now_us: int | None = None,
    archive_keep_days: float | None = None,
) -> RetentionReport:
    """Prune expired/excess event rows and atomically rewrite events.jsonl + SQLite."""
    policy = RetentionPolicy(
        keep_days=keep_days,
        max_events=max_events,
        preserve_sources=_normalize_preserve_sources(preserve_sources),
        vacuum=vacuum,
        dry_run=dry_run,
        now_us=now_us,
        archive_keep_days=archive_keep_days,
    )
    if store.db_path.is_symlink() or store.jsonl_path.is_symlink():
        raise ValueError("Refusing to compact symlinked store files")

    jsonl_before = _file_size(store.jsonl_path)
    sqlite_before = _sqlite_total_size(store.db_path)

    transaction = nullcontext(store.conn) if policy.dry_run else store._event_transaction()
    with transaction as conn:
        rows = conn.execute("SELECT event_id, at_us, source FROM events ORDER BY at_us, seq").fetchall()
        events_before = len(rows)
        reference_us = policy.now_us if policy.now_us is not None else _now_utc_us()
        pinned_ids = contracts.pinned_contract_event_ids(conn, now_us=reference_us)
        kept = rows
        if policy.keep_days is not None:
            cutoff_us = reference_us - int(policy.keep_days * _US_PER_DAY)
            kept = [row for row in kept if row["at_us"] >= cutoff_us]
        if policy.max_events is not None:
            if policy.max_events <= 0:
                kept = []
            elif policy.preserve_sources:
                preserved_set = set(policy.preserve_sources)
                preserved = [row for row in kept if row["source"] in preserved_set]
                if len(preserved) >= policy.max_events:
                    kept = preserved[-policy.max_events :]
                else:
                    remaining = policy.max_events - len(preserved)
                    others = [row for row in kept if row["source"] not in preserved_set]
                    kept_other_ids = {row["event_id"] for row in others[-remaining:]}
                    kept = [
                        row
                        for row in kept
                        if row["source"] in preserved_set or row["event_id"] in kept_other_ids
                    ]
            else:
                kept = kept[-policy.max_events :]
        kept_ids = {row["event_id"] for row in kept} | (pinned_ids & {row["event_id"] for row in rows})
        removed_ids = [row["event_id"] for row in rows if row["event_id"] not in kept_ids]
        events_after = len(kept_ids)
        removed_count = len(removed_ids)

        archived = None
        if removed_ids and not policy.dry_run:
            # History is never dropped silently: archive removed events with their chain links first.
            archived = chain.archive_removed(
                conn, store.state_dir, removed_ids,
                policy.now_us if policy.now_us is not None else _now_utc_us(),
            )
            for offset in range(0, len(removed_ids), _BATCH_SIZE):
                batch = removed_ids[offset : offset + _BATCH_SIZE]
                placeholders = ",".join("?" for _ in batch)
                conn.execute(f"DELETE FROM events WHERE event_id IN ({placeholders})", batch)
                conn.execute(f"DELETE FROM events_fts WHERE event_id IN ({placeholders})", batch)
            event_journal.stage_rebuild(conn)

        expiry = {"archives_expired": 0, "archive_bytes_freed": 0, "problems": []}
        if policy.archive_keep_days is not None:
            reference_us = policy.now_us if policy.now_us is not None else _now_utc_us()
            expiry = chain.expire_archives(
                conn, store.state_dir / "archive", reference_us - int(policy.archive_keep_days * _US_PER_DAY),
                reference_us, dry_run=policy.dry_run,
            )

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
            archives_expired=expiry["archives_expired"],
            archive_bytes_freed=expiry["archive_bytes_freed"],
            archive_problems=tuple(expiry["problems"]),
        )

    if policy.archive_keep_days is not None:
        chain.delete_expired_files(store.conn, store.state_dir / "archive")

    if removed_ids:
        store._recover_event_journal()

    vacuumed = False
    if policy.vacuum and (removed_ids or expiry["archives_expired"] or _file_size(Path(f"{store.db_path}-wal")) > 0):
        store.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        store.conn.execute("VACUUM")
        store.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        vacuumed = True
    if policy.vacuum:
        _checkpoint_sibling_sqlite(store.state_dir / "registry.sqlite3")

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
        archive_path=archived["archive_path"] if archived else None,
        archive_sha256=archived["archive_sha256"] if archived else None,
        archives_expired=expiry["archives_expired"],
        archive_bytes_freed=expiry["archive_bytes_freed"],
        archive_problems=tuple(expiry["problems"]),
    )


def compact_state_dir(
    state_dir: Path | str,
    *,
    keep_days: float | None = None,
    max_events: int | None = None,
    preserve_sources: Iterable[str] | None = None,
    vacuum: bool = True,
    dry_run: bool = False,
    now_us: int | None = None,
    archive_keep_days: float | None = None,
) -> RetentionReport:
    """Open an URTLog state directory and run bounded atomic retention compaction."""
    from .store import UrtLogStore

    with UrtLogStore(state_dir, wire_audit_sink=False, recover_journal=not dry_run) as store:
        return compact_store(
            store,
            keep_days=keep_days,
            max_events=max_events,
            preserve_sources=preserve_sources,
            vacuum=vacuum,
            dry_run=dry_run,
            now_us=now_us,
            archive_keep_days=archive_keep_days,
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m urtlog.retention",
        description="Atomic retention and compaction for URTLog JSONL and SQLite event stores",
    )
    parser.add_argument("--state", type=Path, required=True, help="URTLog state directory")
    parser.add_argument("--keep-days", type=float, default=None, help="Retain events newer than N days")
    parser.add_argument("--max-events", type=int, default=None, help="Retain at most N most-recent events")
    parser.add_argument(
        "--preserve-source",
        action="append",
        default=[],
        dest="preserve_sources",
        help="Preserve events from this source before trimming excess events under --max-events",
    )
    parser.add_argument(
        "--archive-keep-days",
        type=float,
        default=None,
        help="Delete retention archives created more than N days ago, keeping the chain verifiable",
    )
    parser.add_argument("--no-vacuum", action="store_true", help="Skip SQLite VACUUM and WAL truncation")
    parser.add_argument("--dry-run", action="store_true", help="Compute retention counts without modifying files")
    args = parser.parse_args(argv)
    report = compact_state_dir(
        args.state,
        keep_days=args.keep_days,
        max_events=args.max_events,
        preserve_sources=tuple(args.preserve_sources),
        vacuum=not args.no_vacuum,
        dry_run=args.dry_run,
        archive_keep_days=args.archive_keep_days,
    )
    print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
