"""Benchmark the durable evidence read path across client counts.

The RC5.50 gateway benchmark (384 operations, 1–32 clients) lives outside this
repository, so its numbers cannot be reproduced from here. This harness measures
the layer that actually changed: reads of committed evidence through the reader
pool, reported with the same metrics (ops/s, p50, p95) and the same client
fan-out.

It runs offline and needs no LLM gateway. The small-size mode is used by tests;
the CLI mode is for real measurements on a host.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Iterable, Sequence

from . import sqlite_lifecycle

SCHEMA = "urtlog.evidence-read-benchmark/v1"
DEFAULT_CLIENTS = (1, 2, 4, 8, 16, 32)
DEFAULT_READS_PER_CLIENT = 200
MODES = ("pooled", "per_call")


class BenchmarkError(ValueError):
    """Invalid benchmark argument; ``code`` is stable for callers and tests."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def _positive_int(value: object, code: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise BenchmarkError(code, repr(value))
    return value


def _percentile(sorted_values: Sequence[float], fraction: float) -> float:
    if not sorted_values:
        return 0.0
    index = max(0, min(len(sorted_values) - 1, int(round(fraction * (len(sorted_values) - 1)))))
    return sorted_values[index]


def _read_once(db_path: Path, event_id: str, mode: str, timeout: float, busy_ms: int) -> None:
    if mode == "pooled":
        with sqlite_lifecycle.persistent_reader(
            db_path, timeout=timeout, busy_timeout_ms=busy_ms
        ) as reader:
            reader.execute("SELECT record_json FROM events WHERE event_id = ?", (event_id,)).fetchone()
        return
    import sqlite3

    with closing(sqlite3.connect(db_path, timeout=timeout)) as reader:
        reader.row_factory = sqlite3.Row
        reader.execute(f"PRAGMA busy_timeout={busy_ms}")
        reader.execute("PRAGMA query_only=ON")
        reader.execute("SELECT record_json FROM events WHERE event_id = ?", (event_id,)).fetchone()


def benchmark_read_path(
    db_path: Path | str,
    event_ids: Iterable[str],
    *,
    clients: int,
    reads_per_client: int,
    mode: str = "pooled",
    timeout: float = 30.0,
    busy_timeout_ms: int = 10_000,
) -> dict[str, Any]:
    """Run one client-count measurement and return its metrics."""

    path = Path(db_path)
    if not path.is_file():
        raise BenchmarkError("benchmark_database_missing", str(path))
    if mode not in MODES:
        raise BenchmarkError("benchmark_mode_invalid", str(mode))
    workers = _positive_int(clients, "benchmark_clients_invalid")
    reads = _positive_int(reads_per_client, "benchmark_reads_invalid")
    ids = [str(value) for value in event_ids]
    if not ids:
        raise BenchmarkError("benchmark_event_ids_empty")

    latencies: list[list[float]] = [[] for _ in range(workers)]
    errors: list[str] = []
    barrier = threading.Barrier(workers)

    def client(index: int) -> None:
        try:
            barrier.wait(timeout=30)
            local = latencies[index]
            for step in range(reads):
                event_id = ids[(index + step) % len(ids)]
                started = time.perf_counter_ns()
                _read_once(path, event_id, mode, timeout, busy_timeout_ms)
                local.append((time.perf_counter_ns() - started) / 1e6)
        except Exception as error:  # pragma: no cover - surfaced through ``errors``
            errors.append(f"{type(error).__name__}: {error}")

    threads = [threading.Thread(target=client, args=(index,), daemon=True) for index in range(workers)]
    started_at = time.perf_counter()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    elapsed = time.perf_counter() - started_at

    flat = sorted(value for chunk in latencies for value in chunk)
    completed = len(flat)
    if errors:
        raise BenchmarkError("benchmark_client_failed", "; ".join(sorted(set(errors))[:3]))
    if completed != workers * reads:
        raise BenchmarkError("benchmark_incomplete", f"{completed}/{workers * reads}")

    return {
        "mode": mode,
        "clients": workers,
        "reads": completed,
        "elapsed_seconds": round(elapsed, 6),
        "ops_per_sec": round(completed / elapsed, 2) if elapsed else 0.0,
        "p50_ms": round(statistics.median(flat), 4),
        "p95_ms": round(_percentile(flat, 0.95), 4),
    }


def benchmark_matrix(
    db_path: Path | str,
    event_ids: Iterable[str],
    *,
    clients: Iterable[int] = DEFAULT_CLIENTS,
    reads_per_client: int = DEFAULT_READS_PER_CLIENT,
    modes: Iterable[str] = ("pooled",),
    timeout: float = 30.0,
    busy_timeout_ms: int = 10_000,
) -> dict[str, Any]:
    """Run every requested client count and mode; results stay in request order."""

    ids = list(event_ids)
    rows: list[dict[str, Any]] = []
    for mode in modes:
        for count in clients:
            rows.append(
                benchmark_read_path(
                    db_path,
                    ids,
                    clients=count,
                    reads_per_client=reads_per_client,
                    mode=mode,
                    timeout=timeout,
                    busy_timeout_ms=busy_timeout_ms,
                )
            )
    return {"schema": SCHEMA, "database": str(db_path), "rows": rows}

def render_text(document: dict[str, Any]) -> str:
    lines = [f"schema: {document['schema']}", f"database: {document['database']}"]
    lines.append(f"{'mode':10} {'clients':>7} {'reads':>6} {'op/s':>9} {'p50 ms':>8} {'p95 ms':>8}")
    for row in document["rows"]:
        lines.append(
            f"{row['mode']:10} {row['clients']:>7} {row['reads']:>6} "
            f"{row['ops_per_sec']:>9} {row['p50_ms']:>8} {row['p95_ms']:>8}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path, help="Evidence store database")
    parser.add_argument("--events", required=True, help="Comma-separated event ids to read")
    parser.add_argument("--clients", default=",".join(str(c) for c in DEFAULT_CLIENTS))
    parser.add_argument("--reads", type=int, default=DEFAULT_READS_PER_CLIENT)
    parser.add_argument("--mode", action="append", choices=MODES, default=None)
    parser.add_argument("--format", choices=("json", "text"), default="json")
    args = parser.parse_args(argv)

    clients = [int(part) for part in args.clients.split(",") if part.strip()]
    try:
        document = benchmark_matrix(
            args.db,
            [part.strip() for part in args.events.split(",") if part.strip()],
            clients=clients,
            reads_per_client=args.reads,
            modes=args.mode or ("pooled",),
        )
    except BenchmarkError as error:
        print(json.dumps({"schema": SCHEMA, "error": str(error)}), file=sys.stderr)
        return 2
    rendered = (
        json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        if args.format == "json"
        else render_text(document) + "\n"
    )
    sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
