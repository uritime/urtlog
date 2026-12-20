# Ticket 275: URTLog verified store backup and restore

- **ID**: ticket-275
- **Owner**: opencode (session uritime-audit-20261219)
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-19

## Goal and scope

Implement LOG-004/LOG-012 verified backup and restore for URTLog store state
directories with SHA-256 manifest, dry-run, symlink/tamper rejection and
post-restore chain verification.

## Acceptance criteria

- [ ] AC-01: Backup creates a manifest with file digests and verifies cleanly; tampered or missing files fail closed.
- [ ] AC-02: Restore supports dry-run, refuses non-empty targets unless forced, and restored store opens, queries and verifies its chain.
- [ ] AC-03: New regression tests and the full existing URTLog suite pass; evidence records commands, results and base SHA.

## Session authorization

The user continuation request of 2026-12-19 extends the authorized URITime
audit/refactoring session as `SESSION_EXECUTION_AUTHORIZATION`. No push or
package publication is authorized.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
