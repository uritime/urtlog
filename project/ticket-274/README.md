# Ticket 274: URTLog shared CQRS sink contract tests

- **ID**: ticket-274
- **Owner**: opencode (session uritime-audit-20261219)
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-19

## Goal and scope

Add cross-sink contract regression tests for existing PostgresEsSink,
ClickHouseHttpSink and NdjsonPartitionSink (LOG-011). No production code is
duplicated; this proves shared adapter behavior.

## Acceptance criteria

- [ ] AC-01: All three sinks pass shared contract tests for ensure_schema, write_events/write_audits counts, empty batches and flush.
- [ ] AC-02: Postgres sink transaction rollback on failed audit batch is verified.
- [ ] AC-03: New contract tests and the full existing URTLog suite pass; evidence records commands, results and base SHA.

## Session authorization

The user continuation request of 2026-12-19 extends the authorized URITime
audit/refactoring session as `SESSION_EXECUTION_AUTHORIZATION`. No push or
package publication is authorized.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
