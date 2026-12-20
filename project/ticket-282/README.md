# Ticket 282: Add live PostgreSQL integration tests for PostgresEsSink (LOG-011)

- **ID**: ticket-282
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-20

## Goal and scope

Add live PostgreSQL integration tests for `PostgresEsSink` and
`CqrsReplicator` in `tests/test_postgres_live_sink.py` covering idempotent
schema creation, JSONB + shard-lane round-trip, conflict-safe idempotency,
transaction rollback, and batch throughput under `event_sync_commit` /
`audit_sync_commit` (`LOG-011`).

## Acceptance criteria

- [x] AC-01: Live PostgreSQL tests execute in an isolated schema when `URTLOG_TEST_POSTGRES_DSN` is set and skip cleanly when unset.
- [x] AC-02: Verify schema idempotence, `CqrsReplicator` hash-chain sync, JSONB/lane persistence, atomic rollback, and batch writes against real PostgreSQL 16.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 56/100 |
| Complexity | M |
| Estimated effort | 44 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
