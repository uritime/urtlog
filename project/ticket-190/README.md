# Ticket 190: Benchmark evidence reads across client counts

- **ID**: ticket-190
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-10

## Goal and scope

EVD-086/EVD-094 cannot be re-measured here: the RC5.50 Gateway harness
(`gateway_adapter.py`, `unified_adaptive.py`, `test_benchmark.py`) lives only in an
external package, and `run_d1_registry_benchmark` needs a live LLM gateway. What
*can* be measured on this host is the layer that changed — durable evidence reads.

Scope:
- `src/urtlog/benchmark_readers.py` — offline harness: barrier-synchronised client
  threads, per-worker latency, `ops/s` + `p50`/`p95`, pooled vs `connect`-per-read
- `tests/test_benchmark_readers.py` — shape and fail-closed contract (no timing assertions)

## Acceptance criteria

- [x] AC-01: `benchmark_read_path()` reports `mode`, `clients`, `reads`, `elapsed_seconds`, `ops_per_sec`, `p50_ms`, `p95_ms` for one client count.
- [x] AC-02: `benchmark_matrix()` covers every requested client count and mode, in request order, with `reads == clients * reads_per_client`.
- [x] AC-03: Invalid input fails closed with stable codes (`benchmark_database_missing`, `benchmark_mode_invalid`, `benchmark_clients_invalid`, `benchmark_reads_invalid`, `benchmark_event_ids_empty`).
- [x] AC-04: A failing client surfaces as `benchmark_client_failed` instead of silently lowering the sample.
- [x] AC-05: CLI writes JSON (`urilog.evidence-read-benchmark/v1`) or a text table, and exits 2 on input errors.
- [x] AC-06: No throughput threshold is asserted in tests — the suite is not timing-flaky.

## Measurement on this host (200 events, 200 reads/client)

```
mode       clients  reads      op/s   p50 ms   p95 ms
pooled           1    200  86614.81   0.0061   0.0124
pooled           2    400  66510.85   0.0209   0.0531
pooled           4    800  40629.31   0.0552   0.2164
pooled           8   1600  34155.77   0.0108   1.0344
pooled          16   3200  25147.59   0.0144   2.5924
pooled          32   6400  30562.73    0.013   3.7649
per_call         1    200   2161.75   0.4026   1.0319
per_call         2    400    2321.3    0.743   1.1915
per_call         4    800    2256.0   1.5279   3.3959
per_call         8   1600   1968.89   4.0502   5.7797
per_call        16   3200   1894.28   8.5636  12.0637
per_call        32   6400    1780.2  17.9015  28.4977
```

At 32 clients the pool delivers **30 563 op/s vs 1 780 op/s** (≈17×) and
**p95 3.76 ms vs 28.50 ms** (≈7.6× lower). The `per_call` row degrades linearly
with client count, which is the connect-per-read cost the pool removes.

## Verification evidence

- `python3 -m pytest tests/test_benchmark_readers.py -q` — **4 passed**
- `./project/governance-check.sh` — `GOV-PASS: passed (0 errors, 0 warnings)`
- measurement above, produced by `benchmark_matrix()` on this host

## Not claimed

This is the **evidence read path**, not the RC5.50 Gateway benchmark: no LLM, no
policy evaluation, no writer pressure, single host, one series. It makes the read
layer measurable inside the repository; reproducing the 384-operation Gateway table
still requires importing that harness (uritime/urtlog#186).

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 52/100 |
| Complexity | M |
| Estimated effort | 51 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
