# Ticket 273: URTLog storage benchmark harness

- **ID**: ticket-273
- **Owner**: opencode (session uritime-audit-20261219)
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-19

## Goal and scope

Implement LOG-016 configurable deterministic storage benchmark harness measuring
append/query/replay percentile latency, RSS, disk usage and cold start over
isolated UrtLogStore instances.

## Acceptance criteria

- [ ] AC-01: Harness reports p50/p95/p99 append/query/replay latency, maxrss KiB, disk bytes and cold start for configured event counts.
- [ ] AC-02: Tests validate small deterministic runs and input validation without slow 1M runs.
- [ ] AC-03: New regression tests and the full existing URTLog suite pass; evidence records commands, results and base SHA.

## Session authorization

The user continuation request of 2026-12-19 extends the authorized URITime
audit/refactoring session as `SESSION_EXECUTION_AUTHORIZATION`. No push or
package publication is authorized.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
