# Ticket 162: Record audited reconciliation and allow one retry after a non-retryable breaker trip

- **ID**: ticket-162
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-04

## Goal and scope

A non-retryable class (for example `state_corruption` from
`project_plan_existing_work_requires_reconciliation`) trips the breaker and then
blocks the very evaluation that could reset it, so a reconciled state still waits
out the whole window. This ticket adds an explicit, audited reconciliation record
that permits exactly one retry.

Scope: `src/urtlog/evaluation.py` (`record_circuit_breaker_reconcile()` plus the
`reconciled_override` verdict) and `tests/test_evaluation.py`.

Out of scope: changing failure classification, fabricating a success evaluation,
and CLI/REST wiring (`src/urtlog/cli.py` is reserved by `ticket-128`).

## Acceptance criteria

- [ ] AC-01: The trip stays visible, the audit record names the superseded evaluation, one retry is permitted, and a new failure consumes the override.
- [ ] AC-02: Unbounded URN, evidence or `supersedes` values are refused.
- [ ] AC-03: `governance-check.sh --base 1462acc` passes; the evaluation suite is green.
