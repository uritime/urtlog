"""Tests for bounded SQLite journal_size_limit and periodic PASSIVE WAL checkpoints."""
from __future__ import annotations

from pathlib import Path
import sqlite3
import threading
import pytest

from urtlog import PolyglotUriCatalog, UrnVault
from urtlog.dsl import OperationUri, UrtEventRecord, UrtTime
from urtlog.registry import RegistryEntry, UnifiedRegistry
from urtlog.security import AccessContext
from urtlog.server import UrtServiceFacade, build_rest_server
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


def test_rest_server_offloads_wal_checkpoint_and_stops_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checkpoint_event = threading.Event()
    calls: list[str] = []
    real_connect = sqlite3.connect

    class _TrackingConn:
        def __init__(self, inner: sqlite3.Connection, target: str) -> None:
            self._inner = inner
            self._target = target

        def execute(self, sql: str, *args, **kwargs):
            if "wal_checkpoint(PASSIVE)" in sql:
                calls.append(self._target)
                if len(calls) >= 2:
                    checkpoint_event.set()
            return self._inner.execute(sql, *args, **kwargs)

        def close(self) -> None:
            self._inner.close()

        def __getattr__(self, name: str):
            return getattr(self._inner, name)

    import urtlog.server as server_mod

    def _patched_connect(db_arg, *args, **kwargs):
        conn = real_connect(db_arg, *args, **kwargs)
        s = str(db_arg)
        if not s.startswith("file:") and s.endswith(("urilog.sqlite3", "registry.sqlite3")):
            return _TrackingConn(conn, Path(s).name)
        return conn

    monkeypatch.setenv("URTLOG_WAL_CHECKPOINT_INTERVAL_S", "0.02")
    with UrtLogStore(tmp_path / "store") as store, UnifiedRegistry(tmp_path / "reg") as reg:
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), reg, catalog=PolyglotUriCatalog())
        monkeypatch.setattr(server_mod.sqlite3, "connect", _patched_connect)
        server = build_rest_server(facade, host="127.0.0.1", port=0)
        try:
            assert store.inline_wal_checkpoint is False
            assert reg.inline_wal_checkpoint is False
            assert checkpoint_event.wait(timeout=2.0)
            assert "urilog.sqlite3" in calls
            assert "registry.sqlite3" in calls
        finally:
            server.server_close()

        assert not any(t.name == "urtlog-wal-checkpoint" and t.is_alive() for t in threading.enumerate())


def test_query_without_joins_and_settled_plan_statuses_multi_batch(tmp_path: Path) -> None:
    ctx = AccessContext(principal="tester", roles=frozenset({"operator", "admin"}), groups=frozenset({"ops"}))
    with UrtLogStore(tmp_path) as store:
        plan_ids: list[str] = []
        records: list[UrtEventRecord] = []
        for idx in range(420):
            pid = f"plan-{idx:04d}"
            plan_ids.append(pid)
            records.append(
                UrtEventRecord(
                    event_id=pid,
                    kind="intent",
                    source="uribus",
                    urt=UrtTime(at_us=1_796_100_000_000_000 + idx * 10),
                    uri=OperationUri.parse("proc://uribus/system/ping"),
                    status="planned",
                    summary=f"plan {idx}",
                )
            )
            if idx % 2 == 0:
                records.append(
                    UrtEventRecord(
                        event_id=f"log-{idx:04d}-a",
                        kind="log",
                        source="uribus",
                        urt=UrtTime(at_us=1_796_100_000_000_000 + idx * 10 + 1),
                        uri=OperationUri.parse("proc://uribus/system/ping"),
                        status="failed",
                        causation_id=pid,
                        summary=f"log fail {idx}",
                    )
                )
                records.append(
                    UrtEventRecord(
                        event_id=f"log-{idx:04d}-b",
                        kind="log",
                        source="uribus",
                        urt=UrtTime(at_us=1_796_100_000_000_000 + idx * 10 + 2),
                        uri=OperationUri.parse("proc://uribus/system/ping"),
                        status="succeeded",
                        causation_id=pid,
                        summary=f"log ok {idx}",
                    )
                )
        store.append_many(records)

        queried = store.query(ctx, kind="intent", source="uribus", limit=500, order_asc=False)
        assert len(queried) == 420
        assert queried[0]["event_id"] == "plan-0419"

        settled = store.settled_plan_statuses(plan_ids)
        assert len(settled) == 210
        assert settled["plan-0000"] == "succeeded"
        assert settled["plan-0418"] == "succeeded"
        assert "plan-0419" not in settled
