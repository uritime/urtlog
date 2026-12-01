"""Tests for atomic retention and compaction of URTLog JSONL + SQLite event stores."""
from __future__ import annotations

import json
from pathlib import Path
import pytest

from urtlog.dsl import DataRef, OperationUri, UrtEventRecord, UrtTime
from urtlog.registry import RegistryEntry, UnifiedRegistry
from urtlog.retention import RetentionPolicy, compact_state_dir, main as retention_main
from urtlog.security import AccessContext
from urtlog.store import UrtLogStore

_US_PER_DAY = 86_400 * 1_000_000


def _make_record(
    idx: int,
    at_us: int,
    *,
    source: str = "pilot",
    summary: str | None = None,
) -> UrtEventRecord:
    return UrtEventRecord(
        event_id=f"evt-ret-{idx:04d}",
        kind="log",
        source=source,
        urt=UrtTime(at_us=at_us),
        uri=OperationUri.parse(f"proc://heyasa/pilot/step-{idx:04d}"),
        inputs=(DataRef(urn=f"urn:uritime:pilot:in:{idx:04d}", role="input"),),
        outputs=(DataRef(urn=f"urn:uritime:pilot:out:{idx:04d}", role="output"),),
        status="succeeded",
        repository="heyasa/heyasa",
        summary=summary or f"pilot event number {idx:04d} payload " + ("x" * 200),
    )


def test_retention_policy_rejects_invalid_inputs() -> None:
    with pytest.raises(ValueError, match="at least one"):
        RetentionPolicy()
    with pytest.raises(ValueError, match="keep_days"):
        RetentionPolicy(keep_days=0)
    with pytest.raises(ValueError, match="keep_days"):
        RetentionPolicy(keep_days=-1.5)
    with pytest.raises(ValueError, match="keep_days"):
        RetentionPolicy(keep_days=float("nan"))
    with pytest.raises(ValueError, match="max_events"):
        RetentionPolicy(max_events=-1)
    with pytest.raises(ValueError, match="max_events"):
        RetentionPolicy(max_events=True)
    with pytest.raises(ValueError, match="preserve_sources"):
        RetentionPolicy(max_events=5, preserve_sources=("",))
    with pytest.raises(ValueError, match="preserve_sources"):
        RetentionPolicy(max_events=5, preserve_sources=("  ",))


def test_dry_run_predicts_pruning_without_mutating_store(tmp_path: Path) -> None:
    base_us = 1_795_000_000_000_000
    with UrtLogStore(tmp_path) as store:
        for idx in range(10):
            store.append(_make_record(idx, base_us + idx * 1_000_000))
        jsonl_before = store.jsonl_path.read_text(encoding="utf-8")
        report = store.compact(max_events=4, dry_run=True)
        assert report["dry_run"] is True
        assert report["events_before"] == 10
        assert report["events_after"] == 4
        assert report["removed_events"] == 6
        assert report["vacuumed"] is False
        assert store.jsonl_path.read_text(encoding="utf-8") == jsonl_before
        assert store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 10


def test_max_events_compacts_jsonl_sqlite_urns_and_fts(tmp_path: Path) -> None:
    base_us = 1_795_000_000_000_000
    ctx = AccessContext(principal="heyasa", roles=frozenset({"assistant"}), max_sensitivity="internal")
    with UrtLogStore(tmp_path) as store:
        for idx in range(12):
            store.append(_make_record(idx, base_us + idx * 1_000_000, summary=f"uniquemarker{idx:04d}"))
        report = store.compact(max_events=3, vacuum=True)
        assert report["dry_run"] is False
        assert report["events_before"] == 12
        assert report["events_after"] == 3
        assert report["removed_events"] == 9
        assert report["jsonl_bytes_after"] < report["jsonl_bytes_before"]
        assert report["vacuumed"] is True

        jsonl_lines = [json.loads(line) for line in store.jsonl_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert [row["event_id"] for row in jsonl_lines] == ["evt-ret-0009", "evt-ret-0010", "evt-ret-0011"]

        assert store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 3
        assert store.conn.execute("SELECT COUNT(*) FROM event_urns").fetchone()[0] == 6
        assert store.conn.execute("SELECT COUNT(*) FROM events_fts").fetchone()[0] == 3
        assert store.query(ctx, text_query="uniquemarker0002") == []
        kept_match = store.query(ctx, text_query="uniquemarker0011")
        assert len(kept_match) == 1
        assert kept_match[0]["event_id"] == "evt-ret-0011"


def test_keep_days_and_preserves_registry_and_audit(tmp_path: Path) -> None:
    now_us = 1_795_500_000_000_000
    with UnifiedRegistry(tmp_path) as registry:
        registry.upsert(
            RegistryEntry(
                entry_id="heyasa:proc://heyasa/keep/me",
                kind="uri",
                address="proc://heyasa/keep/me",
                owner="heyasa",
                system="heyasa",
                description="Must remain untouched by event compaction",
            )
        )
    ctx = AccessContext(principal="heyasa", roles=frozenset({"assistant"}), max_sensitivity="internal")
    with UrtLogStore(tmp_path) as store:
        store.append(_make_record(1, now_us - 10 * _US_PER_DAY))
        store.append(_make_record(2, now_us - 5 * _US_PER_DAY))
        store.append(_make_record(3, now_us - 1 * _US_PER_DAY))
        # Trigger at least one access_audit record before compacting.
        _ = store.query(ctx, limit=5)
        audit_before = store.conn.execute("SELECT COUNT(*) FROM access_audit").fetchone()[0]

        report = store.compact(keep_days=3, now_us=now_us, vacuum=True)
        assert report["events_before"] == 3
        assert report["events_after"] == 1
        assert report["removed_events"] == 2
        assert report["registry_preserved"] is True
        assert report["audit_preserved"] is True
        assert store.conn.execute("SELECT COUNT(*) FROM access_audit").fetchone()[0] == audit_before

    with UnifiedRegistry(tmp_path) as registry:
        found = registry.search(ctx, kind="uri", text="keep/me", limit=5)
        assert len(found) == 1
        assert found[0]["address"] == "proc://heyasa/keep/me"


def test_combined_policy_and_cli_module_entrypoint(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    now_us = 1_795_500_000_000_000
    with UrtLogStore(tmp_path) as store:
        for idx in range(8):
            store.append(_make_record(idx, now_us - (7 - idx) * _US_PER_DAY))

    rc = retention_main(["--state", str(tmp_path), "--max-events", "2", "--dry-run"])
    assert rc == 0
    dry_out = json.loads(capsys.readouterr().out)
    assert dry_out["dry_run"] is True
    assert dry_out["removed_events"] == 6

    report = compact_state_dir(tmp_path, keep_days=4.5, max_events=2, now_us=now_us, vacuum=True)
    assert report.events_after == 2
    assert report.removed_events == 6
    assert report.jsonl_bytes_after < report.jsonl_bytes_before


def test_preserve_sources_retains_evaluations_during_noisy_burst(tmp_path: Path) -> None:
    base_us = 1_795_000_000_000_000
    with UrtLogStore(tmp_path) as store:
        for idx in range(3):
            store.append(_make_record(idx, base_us + idx * 1_000_000, source="operation-evaluator"))
        for idx in range(3, 13):
            store.append(_make_record(idx, base_us + idx * 1_000_000, source="willman.rest"))

    report = compact_state_dir(
        tmp_path,
        max_events=5,
        preserve_sources=("operation-evaluator",),
        vacuum=True,
    )
    assert report.events_before == 13
    assert report.events_after == 5
    assert report.removed_events == 8

    with UrtLogStore(tmp_path) as store:
        rows = store.conn.execute("SELECT event_id, source FROM events ORDER BY at_us, seq").fetchall()
        assert [(r["event_id"], r["source"]) for r in rows] == [
            ("evt-ret-0000", "operation-evaluator"),
            ("evt-ret-0001", "operation-evaluator"),
            ("evt-ret-0002", "operation-evaluator"),
            ("evt-ret-0011", "willman.rest"),
            ("evt-ret-0012", "willman.rest"),
        ]
        jsonl_ids = [json.loads(line)["event_id"] for line in store.jsonl_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert jsonl_ids == [
            "evt-ret-0000",
            "evt-ret-0001",
            "evt-ret-0002",
            "evt-ret-0011",
            "evt-ret-0012",
        ]


def test_preserve_sources_cli_flag_and_cap(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base_us = 1_795_000_000_000_000
    with UrtLogStore(tmp_path) as store:
        for idx in range(4):
            store.append(_make_record(idx, base_us + idx * 1_000_000, source="operation-evaluator"))

    rc = retention_main(
        [
            "--state",
            str(tmp_path),
            "--max-events",
            "2",
            "--preserve-source",
            "operation-evaluator",
            "--no-vacuum",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["events_before"] == 4
    assert out["events_after"] == 2
    assert out["removed_events"] == 2
    with UrtLogStore(tmp_path) as store:
        ids = [r["event_id"] for r in store.conn.execute("SELECT event_id FROM events ORDER BY at_us, seq")]
        assert ids == ["evt-ret-0002", "evt-ret-0003"]


def test_retention_truncates_sibling_registry_wal(tmp_path: Path) -> None:
    import sqlite3

    base_us = 1_795_000_000_000_000
    with UrtLogStore(tmp_path) as store:
        store.append(_make_record(0, base_us))
    reg = UnifiedRegistry(tmp_path)
    reg.upsert(
        RegistryEntry(
            entry_id="test:reg-wal-1",
            kind="uri",
            address="proc://heyasa/pilot/wal-check",
            owner="heyasa",
            system="heyasa",
        )
    )
    reg.close()
    # Force non-empty registry WAL while keeping another connection open so SQLite retains -wal on disk
    reg_db = tmp_path / "registry.sqlite3"
    reader = sqlite3.connect(str(reg_db))
    try:
        reader.execute("SELECT COUNT(*) FROM registry_entries").fetchone()
        conn = sqlite3.connect(str(reg_db))
        conn.execute("PRAGMA wal_autocheckpoint=0")
        conn.execute(
            "UPDATE registry_entries SET description = ? WHERE entry_id = ?",
            ("updated wal frame", "test:reg-wal-1"),
        )
        conn.commit()
        conn.close()
        assert (tmp_path / "registry.sqlite3-wal").stat().st_size > 0

        report = compact_state_dir(tmp_path, max_events=10, vacuum=True)
        assert report.events_after == 1
        assert (tmp_path / "registry.sqlite3-wal").stat().st_size == 0
    finally:
        reader.close()
