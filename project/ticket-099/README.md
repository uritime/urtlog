# Ticket 099: Add CQRS Postgres ES v2, ClickHouse HTTP, and NDJSON partition offload bridge

- **ID**: ticket-099
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-30

## Goal and scope

Add a zero-dependency incremental CQRS replication and SQLite-offload bridge module
(`src/urtlog/cqrs_sink.py`) aligned with `wellmanifest/data-plane` (`postgres-es-v2`),
kept strictly disjoint from `src/urtlog/store.py`, `src/urtlog/chain.py`, and
`deployment.json`:
- Read-only `CqrsReplicator` with bounded batch cursoring (`events` + `event_chain`,
  `access_audit`), `replication_lag()`, strict hash-chain verification (`GENESIS` /
  `prev_hash` / `chain_hash`), and atomic watermark persistence.
- `PostgresEsSink` (duck-typed DB-API 2.0) implementing `wellmanifest/data-plane`
  `postgres-es-v2` patterns: deterministic `audit_lane_for()` sharding, validated
  per-transaction `SET LOCAL synchronous_commit` policy (`'on'` for events, `'off'`
  for access-audit telemetry), idempotent `ON CONFLICT DO NOTHING`, and rollback on failure.
- `ClickHouseHttpSink` (stdlib `urllib.request`) with validated `http`/`https` endpoints
  and `ReplacingMergeTree(seq)` `JSONEachRow` ingestion.
- `NdjsonPartitionSink` for date-partitioned cold/DuckDB NDJSON offload with symlink guards.

## Acceptance criteria

- [x] AC-01: `CqrsReplicator` replicates `events` and `access_audit` in bounded batches via read-only SQLite URI connections, checks hash chains before sink writes/watermark advances, and tracks replication lag.
- [x] AC-02: `PostgresEsSink`, `ClickHouseHttpSink`, and `NdjsonPartitionSink` implement `CqrsSink` idempotently within `src/urtlog/cqrs_sink.py` (`<= 420` lines).
- [x] AC-03: Unit tests in `tests/test_cqrs_sink.py` (`<= 380` lines), `./project/governance-check.sh` (`GOV-PASS`), and `wellman check` pass.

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
