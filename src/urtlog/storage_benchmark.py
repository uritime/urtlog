"""Configurable deterministic storage benchmark harness for URTLog (LOG-016).

Measures append/query/replay latency percentiles, max RSS, disk usage and cold
start over isolated UrtLogStore instances.  Tests use small event counts; the
same harness accepts 10k/100k/1M event sizes for operator runs.
"""
from __future__ import annotations

import math
from pathlib import Path
import resource
import tempfile
import time
from typing import Any, Sequence

from .dsl import OperationUri, UrtEventRecord, UrtTime
from .security import AccessContext
from .store import UrtLogStore

SCHEMA = "uritime.urtlog.storage-benchmark/v1"


def percentile(values: Sequence[float], p: float) -> float | None:
    """Return the p-th percentile using deterministic linear interpolation."""
    if isinstance(p, bool) or not isinstance(p, (int, float)) or not math.isfinite(float(p)) or not 0 <= float(p) <= 100:
        raise ValueError("p must be a finite number between 0 and 100")
    data = sorted(float(value) for value in values)
    if not data:
        return None
    if len(data) == 1:
        return data[0]
    rank = (len(data) - 1) * (float(p) / 100.0)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return data[low]
    fraction = rank - low
    return data[low] + (data[high] - data[low]) * fraction


def _latency_summary(values: Sequence[float]) -> dict[str, float | None]:
    return {
        "p50": percentile(values, 50),
        "p95": percentile(values, 95),
        "p99": percentile(values, 99),
    }


def _disk_bytes(root: Path) -> int:
    total = 0
    for path in root.rglob("*"):
        if path.is_file():
            try:
                total += path.stat().st_size
            except OSError:
                continue
    return total


def _positive_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{label} must be a positive integer")
    return value


def run_storage_benchmark(
    *,
    sizes: Sequence[int] = (10_000,),
    state_dir: str | Path | None = None,
    query_iterations: int = 20,
    replay_iterations: int = 5,
    query_limit: int = 100,
    keep: bool = False,
) -> dict[str, Any]:
    if not isinstance(sizes, Sequence) or isinstance(sizes, (str, bytes)) or not sizes:
        raise ValueError("sizes must be a non-empty sequence of positive integers")
    normalized_sizes = [_positive_int(size, "size") for size in sizes]
    query_iterations = _positive_int(query_iterations, "query_iterations")
    replay_iterations = _positive_int(replay_iterations, "replay_iterations")
    query_limit = _positive_int(query_limit, "query_limit")
    if query_limit > 2000:
        raise ValueError("query_limit must not exceed 2000")
    base_dir = Path(state_dir) if state_dir is not None else None
    temp_dir = None
    if base_dir is None:
        temp_dir = tempfile.TemporaryDirectory(prefix="urtlog-storage-bench-")
        root = Path(temp_dir.name)
    else:
        root = base_dir
        root.mkdir(parents=True, exist_ok=True)
    results: list[dict[str, Any]] = []
    try:
        for size in normalized_sizes:
            target = root / f"size-{size}"
            target.mkdir(parents=True, exist_ok=True)
            started = time.perf_counter()
            store = UrtLogStore(target)
            cold_start_ms = (time.perf_counter() - started) * 1000.0
            operation = OperationUri.parse("proc://bench/events/write")
            base_us = 1_700_000_000_000_000
            append_lat: list[float] = []
            try:
                for index in range(size):
                    record = UrtEventRecord(
                        event_id=f"bench-{size}-{index:08d}",
                        kind="log",
                        source="bench",
                        urt=UrtTime(at_us=base_us + index),
                        uri=operation,
                        status="succeeded",
                        summary=f"event {index}",
                    )
                    t0 = time.perf_counter()
                    store.append(record)
                    append_lat.append((time.perf_counter() - t0) * 1000.0)
                ctx = AccessContext(
                    principal="bench",
                    roles=frozenset({"admin"}),
                    max_sensitivity="secret",
                )
                query_lat: list[float] = []
                for _ in range(query_iterations):
                    t0 = time.perf_counter()
                    store.query(ctx, source="bench", limit=min(size, query_limit))
                    query_lat.append((time.perf_counter() - t0) * 1000.0)
                replay_lat: list[float] = []
                replay_count = 0
                for _ in range(replay_iterations):
                    t0 = time.perf_counter()
                    cursor = None
                    seen = 0
                    while True:
                        page = store.query_page(
                            ctx,
                            source="bench",
                            limit=min(size, 1000),
                            order_asc=True,
                            cursor=cursor,
                        )
                        seen += int(page["count"])
                        cursor = page.get("next_cursor")
                        if not cursor:
                            break
                    replay_lat.append((time.perf_counter() - t0) * 1000.0)
                    replay_count = seen
            finally:
                store.close()
            reopen_started = time.perf_counter()
            reopened = UrtLogStore(target)
            reopen_ms = (time.perf_counter() - reopen_started) * 1000.0
            reopened.close()
            results.append({
                "events": size,
                "append_ms": {**_latency_summary(append_lat), "total": sum(append_lat)},
                "query_ms": _latency_summary(query_lat),
                "replay_ms": {**_latency_summary(replay_lat), "replayed_events": replay_count},
                "cold_start_ms": cold_start_ms,
                "reopen_ms": reopen_ms,
                "maxrss_kb": int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss),
                "disk_bytes": _disk_bytes(target),
            })
    finally:
        if temp_dir is not None and not keep:
            temp_dir.cleanup()
    return {
        "schema": SCHEMA,
        "engine": "sqlite+jsonl",
        "sizes": normalized_sizes,
        "results": results,
    }


__all__ = ["SCHEMA", "percentile", "run_storage_benchmark"]
