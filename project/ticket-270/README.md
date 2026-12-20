# Ticket 270: URTLog projections and bounded agent context

- **ID**: ticket-270
- **Owner**: opencode (session uritime-audit-20261219)
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-19

## Goal and scope

Implement LOG-009 deterministic projection checkpoints/snapshots/rebuild and
LOG-015 bounded deterministic agent context queries over URTLog event records.

## Acceptance criteria

- [ ] AC-01: Versioned projection engine supports incremental apply, checkpoint/snapshot/resume, rebuild and deterministic comparison with full replay.
- [ ] AC-02: Bounded agent context selects by URN, URI, URT and correlation, honors token/record limits and returns provenance.
- [ ] AC-03: New regression tests and the full existing URTLog suite pass; evidence records commands, results and base SHA.

## Session authorization

The user continuation request of 2026-12-19 extends the authorized URITime
audit/refactoring session as `SESSION_EXECUTION_AUTHORIZATION`. No push or
package publication is authorized.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
