"""Tests for bounded SQLite journal_size_limit and periodic PASSIVE WAL checkpoints."""
from __future__ import annotations

from pathlib import Path
import sqlite3
import pytest

from urtlog.dsl import OperationUri, UrtEventRecord, UrtTime
from urtlog.registry import RegistryEntry, UnifiedRegistry
from urtlog.store import (
    _DEFAULT_JOURNAL_SIZE_LIMIT_BYTES,
    UrtLogStore,
)


def _record(idx: int) -> UrtEventRecord:
    return UrtEventRecord(
        event_id=f"evt-wal-{idx:04d}",
        kind="log",
        source="wal-test",
        urt=UrtTime(at_us=1_796_000_000_000_000 + idx * 1000),
        uri=OperationUri.parse(f"proc://heyasa/wal/step-{idx:04d}"),
        status="succeeded",
        repository="heyasa/heyasa",
        summary=f"wal checkpoint test {idx:04d}",
    )


def _entry(idx: int) -> RegistryEntry:
    return RegistryEntry(
        entry_id=f"test:wal:{idx}",
        kind="uri",
        address=f"proc://heyasa/wal/op-{idx}",
        owner="heyasa",
        system="heyasa",
        description=f"desc {idx}",
    )


def test_store_and_registry_set_journal_size_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with UrtLogStore(tmp_path / "default") as store:
        assert store.conn.execute("PRAGMA journal_size_limit").fetchone()[0] == _DEFAULT_JOURNAL_SIZE_LIMIT_BYTES
        with store._event_connection() as conn:
            assert conn.execute("PRAGMA journal_size_limit").fetchone()[0] == _DEFAULT_JOURNAL_SIZE_LIMIT_BYTES

    with UnifiedRegistry(tmp_path / "reg_default") as reg:
        assert reg.conn.execute("PRAGMA journal_size_limit").fetchone()[0] == 8 * 1024 * 1024

    monkeypatch.setenv("URTLOG_SQLITE_JOURNAL_SIZE_LIMIT", "4194304")
    monkeypatch.setenv("URTLOG_REGISTRY_JOURNAL_SIZE_LIMIT", "1048576")
    with UrtLogStore(tmp_path / "override") as store:
        assert store.conn.execute("PRAGMA journal_size_limit").fetchone()[0] == 4_194_304
        with store._event_connection() as conn:
            assert conn.execute("PRAGMA journal_size_limit").fetchone()[0] == 4_194_304
    with UnifiedRegistry(tmp_path / "reg_override") as reg:
        assert reg.conn.execute("PRAGMA journal_size_limit").fetchone()[0] == 1_048_576


def test_checkpoint_wal_returns_tuple_and_validates_mode(tmp_path: Path) -> None:
    with UrtLogStore(tmp_path / "s") as store:
        store.append(_record(0))
        res = store.checkpoint_wal("PASSIVE")
        assert isinstance(res, tuple) and len(res) == 3
        assert all(isinstance(v, int) for v in res)
        with pytest.raises(ValueError):
            store.checkpoint_wal("BOGUS")

    with UnifiedRegistry(tmp_path / "r") as reg:
        reg.upsert(_entry(0))
        res = reg.checkpoint_wal("PASSIVE")
        assert isinstance(res, tuple) and len(res) == 3
        assert all(isinstance(v, int) for v in res)
        with pytest.raises(ValueError):
            reg.checkpoint_wal("INVALID")


def test_periodic_passive_checkpoint_triggers_and_respects_disable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("URTLOG_WAL_CHECKPOINT_INTERVAL_S", "0.01")
    with UrtLogStore(tmp_path / "store") as store:
        # Hold a second open connection without active txn so WAL checkpoint behavior is observable
        observer = sqlite3.connect(str(store.db_path))
        try:
            store._last_wal_checkpoint_monotonic -= 1.0
            prev = store._last_wal_checkpoint_monotonic
            store.append(_record(1))
            assert store._last_wal_checkpoint_monotonic > prev

            monkeypatch.setenv("URTLOG_WAL_CHECKPOINT_INTERVAL_S", "0")
            store._last_wal_checkpoint_monotonic -= 1.0
            frozen = store._last_wal_checkpoint_monotonic
            store.append(_record(2))
            assert store._last_wal_checkpoint_monotonic == frozen
        finally:
            observer.close()

    monkeypatch.setenv("URTLOG_WAL_CHECKPOINT_INTERVAL_S", "0.01")
    with UnifiedRegistry(tmp_path / "reg") as reg:
        reg._last_wal_checkpoint_monotonic -= 1.0
        prev_reg = reg._last_wal_checkpoint_monotonic
        reg.upsert(_entry(1))
        assert reg._last_wal_checkpoint_monotonic > prev_reg

        monkeypatch.setenv("URTLOG_WAL_CHECKPOINT_INTERVAL_S", "0")
        reg._last_wal_checkpoint_monotonic -= 1.0
        frozen_reg = reg._last_wal_checkpoint_monotonic
        reg.upsert(_entry(2))
        assert reg._last_wal_checkpoint_monotonic == frozen_reg
