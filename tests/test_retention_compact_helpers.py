"""Unit tests for decomposed compact_store retention selection and finalize helpers."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from urtlog.retention import (
    _US_PER_DAY,
    RetentionPolicy,
    _build_retention_report,
    _compute_compaction_removals,
    _partition_rows_by_sources,
    _resolve_reference_us,
    _select_kept_rows_by_max_events,
    compact_store,
)


def _rows() -> list[dict[str, object]]:
    return [
        {"event_id": "e1", "at_us": 1 * _US_PER_DAY, "source": "ops"},
        {"event_id": "e2", "at_us": 2 * _US_PER_DAY, "source": "audit"},
        {"event_id": "e3", "at_us": 5 * _US_PER_DAY, "source": "ops"},
        {"event_id": "e4", "at_us": 6 * _US_PER_DAY, "source": "audit"},
        {"event_id": "e5", "at_us": 7 * _US_PER_DAY, "source": "ops"},
    ]


def test_reference_partition_max_events_and_compaction_removals() -> None:
    p_explicit = RetentionPolicy(keep_days=1, now_us=1234)
    assert _resolve_reference_us(p_explicit) == 1234
    assert _resolve_reference_us(RetentionPolicy(keep_days=1)) > 0

    rows = _rows()
    preserved, others = _partition_rows_by_sources(rows, {"audit"})
    assert [r["event_id"] for r in preserved] == ["e2", "e4"]
    assert [r["event_id"] for r in others] == ["e1", "e3", "e5"]

    assert _select_kept_rows_by_max_events(rows, 0, ()) == []
    assert [r["event_id"] for r in _select_kept_rows_by_max_events(rows, 2, ())] == ["e4", "e5"]
    assert [r["event_id"] for r in _select_kept_rows_by_max_events(rows, 1, ("audit",))] == ["e4"]
    # Keep both audit rows plus newest non-audit row while preserving original sequence
    assert [r["event_id"] for r in _select_kept_rows_by_max_events(rows, 3, ("audit",))] == ["e2", "e4", "e5"]

    policy = RetentionPolicy(
        keep_days=3,
        max_events=2,
        preserve_sources=("audit",),
        now_us=7 * _US_PER_DAY,
    )
    events_after, removed_ids = _compute_compaction_removals(
        rows,
        policy,
        reference_us=7 * _US_PER_DAY,
        pinned_ids={"e1", "nonexistent"},
    )
    # Age filter keeps e3(5d), e4(6d), e5(7d); max_events=2 + audit keeps e4(audit) + e5(ops); pinned keeps e1
    assert events_after == 3
    assert removed_ids == ["e2", "e3"]


def test_build_retention_report_and_symlink_refusal(tmp_path: Path) -> None:
    dry_report = _build_retention_report(
        dry_run=True,
        events_before=5,
        events_after=3,
        removed_count=2,
        jsonl_before=100,
        jsonl_after=100,
        sqlite_before=200,
        sqlite_after=200,
        vacuumed=False,
        archived=None,
        expiry={"archives_expired": 1, "archive_bytes_freed": 50, "problems": [{"x": 1}]},
    )
    assert dry_report.dry_run is True
    assert dry_report.archive_path is None
    assert dry_report.archives_expired == 1
    assert dry_report.archive_problems == ({"x": 1},)

    live_report = _build_retention_report(
        dry_run=False,
        events_before=5,
        events_after=3,
        removed_count=2,
        jsonl_before=100,
        jsonl_after=60,
        sqlite_before=200,
        sqlite_after=120,
        vacuumed=True,
        archived={"archive_path": "archive/batch.jsonl.gz", "archive_sha256": "abc"},
        expiry={"archives_expired": 0, "archive_bytes_freed": 0, "problems": []},
    )
    assert live_report.archive_path == "archive/batch.jsonl.gz"
    assert live_report.archive_sha256 == "abc"
    assert live_report.vacuumed is True

    real_file = tmp_path / "real.sqlite3"
    real_file.write_text("x", encoding="utf-8")
    link_db = tmp_path / "link.sqlite3"
    link_db.symlink_to(real_file)
    fake_store = SimpleNamespace(db_path=link_db, jsonl_path=tmp_path / "events.jsonl")
    with pytest.raises(ValueError, match="symlinked store files"):
        compact_store(fake_store, keep_days=1)  # type: ignore[arg-type]
