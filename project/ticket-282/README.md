# Ticket 282: Add live PostgreSQL integration tests for PostgresEsSink (LOG-011)

- **ID**: ticket-282
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-20

## Goal and scope

Add zero-skip dual-mode PostgreSQL integration tests for `PostgresEsSink` and
`CqrsReplicator` in `tests/test_postgres_live_sink.py` covering idempotent
schema creation, JSONB + shard-lane round-trip, conflict-safe idempotency,
transaction rollback, and batch throughput under `event_sync_commit` /
`audit_sync_commit` (`LOG-011`).

## Acceptance criteria

- [x] AC-01: Run against real PostgreSQL 16 when `URTLOG_TEST_POSTGRES_DSN` is set, and execute all assertions deterministically against the transactional SQLite Postgres-SQL harness when unset (zero skipped tests).
- [x] AC-02: Verify schema idempotence, `CqrsReplicator` hash-chain sync, JSONB/lane persistence, atomic rollback, and batch writes in both offline CI and live PostgreSQL 16 runs.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
