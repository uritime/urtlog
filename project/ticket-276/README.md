# Ticket 276: URTLog Python compatibility CI matrix

- **ID**: ticket-276
- **Owner**: opencode (session uritime-audit-20261219)
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-20

## Goal and scope

Add Python 3.11/3.12/3.13 CI compatibility matrix for URTLog with pinned GitHub
Actions and no publish or secret access.

## Acceptance criteria

- [ ] AC-01: Workflow runs full URTLog pytest suite on Python 3.11, 3.12 and 3.13 for push/PR to main.
- [ ] AC-02: Actions are pinned to commit SHAs; permissions are read-only.
- [ ] AC-03: Governance gate and full URTLog suite pass; evidence records commands, results and base SHA.

## Session authorization

The user continuation request of 2026-12-19 extends the authorized URITime
audit/refactoring session as `SESSION_EXECUTION_AUTHORIZATION`. No push or
package publication is authorized.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
