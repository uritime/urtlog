"""LOG-016 storage benchmark harness regression tests."""
from __future__ import annotations

from pathlib import Path

import pytest

from urtlog.storage_benchmark import SCHEMA, percentile, run_storage_benchmark


def test_percentile_is_deterministic_and_validated():
    assert percentile([], 50) is None
    assert percentile([4.0], 95) == 4.0
    assert percentile([1.0, 2.0, 3.0, 4.0], 50) == 2.5
    assert percentile([1.0, 2.0, 3.0, 4.0], 95) == pytest.approx(3.85)
    assert percentile([1.0, 2.0, 3.0, 4.0], 100) == 4.0
    with pytest.raises(ValueError):
        percentile([1.0], -1)
    with pytest.raises(ValueError):
        percentile([1.0], 101)


def test_storage_benchmark_small_run_reports_percentiles_rss_disk_and_cold_start(tmp_path: Path):
    report = run_storage_benchmark(
        sizes=(20,),
        state_dir=tmp_path / "bench-state",
        query_iterations=2,
        replay_iterations=2,
        query_limit=5,
    )
    assert report["schema"] == SCHEMA
    assert report["sizes"] == [20]
    result = report["results"][0]
    assert result["events"] == 20
    for metric in ("append_ms", "query_ms", "replay_ms"):
        for key in ("p50", "p95", "p99"):
            assert result[metric][key] is not None and result[metric][key] >= 0.0
    assert result["replay_ms"]["replayed_events"] == 20
    assert result["cold_start_ms"] >= 0.0
    assert result["reopen_ms"] >= 0.0
    assert result["maxrss_kb"] > 0
    assert result["disk_bytes"] > 0
    assert (tmp_path / "bench-state" / "size-20" / "urilog.sqlite3").is_file()
    assert (tmp_path / "bench-state" / "size-20" / "events.jsonl").is_file()


def test_storage_benchmark_validation():
    with pytest.raises(ValueError):
        run_storage_benchmark(sizes=())
    with pytest.raises(ValueError):
        run_storage_benchmark(sizes=(0,))
    with pytest.raises(ValueError):
        run_storage_benchmark(sizes=(1,), query_iterations=0)
    with pytest.raises(ValueError):
        run_storage_benchmark(sizes=(1,), replay_iterations=0)
    with pytest.raises(ValueError):
        run_storage_benchmark(sizes=(1,), query_limit=2001)
