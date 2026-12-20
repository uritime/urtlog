# Ticket 272: URTLog versioned schema upcast chain

- **ID**: ticket-272
- **Owner**: opencode (session uritime-audit-20261219)
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-19

## Goal and scope

Implement LOG-002 explicit versioned schema migrations and upcasters over
historical URTLog record fixtures without mutating stored history.

## Acceptance criteria

- [ ] AC-01: Chain applies registered migrations deterministically from a source schema to the current schema and rejects missing paths, cycles and ambiguous branches.
- [ ] AC-02: Historical fixture JSON/records are upcast and validated without mutating input.
- [ ] AC-03: New regression tests and the full existing URTLog suite pass; evidence records commands, results and base SHA.

## Session authorization

The user continuation request of 2026-12-19 extends the authorized URITime
audit/refactoring session as `SESSION_EXECUTION_AUTHORIZATION`. No push or
package publication is authorized.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
