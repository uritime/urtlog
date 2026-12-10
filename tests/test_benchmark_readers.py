"""Contract tests for the evidence read benchmark (ticket-190)."""

from __future__ import annotations

from contextlib import closing
from pathlib import Path

import pytest

from urtlog import UrtLogStore
from urtlog.benchmark_readers import (
    SCHEMA,
    BenchmarkError,
    benchmark_matrix,
    benchmark_read_path,
    main,
)
from urtlog.dsl import OperationUri, UrtEventRecord, UrtTime

STATUS_URI = OperationUri.parse("proc://twinpilot/agent/run")


def _store_with_events(tmp_path: Path, count: int = 4) -> tuple[UrtLogStore, list[str], Path]:
    store = UrtLogStore(tmp_path / "store")
    ids = [f"evt-{index}" for index in range(count)]
    for index, event_id in enumerate(ids):
        store.append(
            UrtEventRecord(
                event_id=event_id,
                kind="log",
                source="uribus",
                uri=STATUS_URI,
                urt=UrtTime(at_us=index + 1),
                status="succeeded",
            )
        )
    return store, ids, store.db_path


def test_single_measurement_reports_the_expected_shape(tmp_path: Path) -> None:
    store, ids, database = _store_with_events(tmp_path)
    try:
        row = benchmark_read_path(database, ids, clients=2, reads_per_client=5)
    finally:
        store.close()

    assert row["mode"] == "pooled"
    assert row["clients"] == 2
    assert row["reads"] == 10
    assert row["ops_per_sec"] > 0
    assert row["p95_ms"] >= row["p50_ms"] >= 0
    assert set(row) == {
        "mode",
        "clients",
        "reads",
        "elapsed_seconds",
        "ops_per_sec",
        "p50_ms",
        "p95_ms",
    }


def test_matrix_covers_every_requested_client_count(tmp_path: Path) -> None:
    store, ids, database = _store_with_events(tmp_path)
    try:
        document = benchmark_matrix(
            database, ids, clients=[1, 2], reads_per_client=3, modes=("pooled", "per_call")
        )
    finally:
        store.close()

    assert document["schema"] == SCHEMA
    assert [(row["mode"], row["clients"]) for row in document["rows"]] == [
        ("pooled", 1),
        ("pooled", 2),
        ("per_call", 1),
        ("per_call", 2),
    ]
    assert all(row["reads"] == 3 * row["clients"] for row in document["rows"])


def test_invalid_inputs_fail_closed(tmp_path: Path) -> None:
    store, ids, database = _store_with_events(tmp_path)
    try:
        with pytest.raises(BenchmarkError) as missing:
            benchmark_read_path(tmp_path / "absent.sqlite3", ids, clients=1, reads_per_client=1)
        assert missing.value.code == "benchmark_database_missing"

        with pytest.raises(BenchmarkError) as mode:
            benchmark_read_path(database, ids, clients=1, reads_per_client=1, mode="fastest")
        assert mode.value.code == "benchmark_mode_invalid"

        with pytest.raises(BenchmarkError) as clients:
            benchmark_read_path(database, ids, clients=0, reads_per_client=1)
        assert clients.value.code == "benchmark_clients_invalid"

        with pytest.raises(BenchmarkError) as reads:
            benchmark_read_path(database, ids, clients=1, reads_per_client=0)
        assert reads.value.code == "benchmark_reads_invalid"

        with pytest.raises(BenchmarkError) as events:
            benchmark_read_path(database, [], clients=1, reads_per_client=1)
        assert events.value.code == "benchmark_event_ids_empty"
    finally:
        store.close()


def test_cli_writes_json_and_reports_errors(tmp_path: Path, capsys) -> None:
    store, ids, database = _store_with_events(tmp_path)
    try:
        code = main(
            ["--db", str(database), "--events", ",".join(ids), "--clients", "1", "--reads", "2"]
        )
    finally:
        store.close()

    assert code == 0
    payload = capsys.readouterr().out
    assert '"schema": "urtlog.evidence-read-benchmark/v1"' in payload

    assert main(["--db", str(tmp_path / "absent.sqlite3"), "--events", "evt-0"]) == 2
    assert "benchmark_database_missing" in capsys.readouterr().err
