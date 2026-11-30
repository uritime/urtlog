# Ticket 088: Apply durable idempotency to URI Bus dispatch and recovery

- **ID**: ticket-088
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Use ticket 086's journal reservations in URI Bus dispatch and recovery.

SESSION_EXECUTION_AUTHORIZATION: The user requested integration, verification and deployment through protected publication.

## Acceptance criteria

- [x] AC-01: Two URI Bus instances sharing SQLite execute a keyed read once and return the persisted receipt on retry.
- [x] AC-02: A repeat after restart can find an old receipt, preserve a typed failure and avoid dispatch after retention.
- [x] AC-03: Recovery advances a planned key once and skips an unsettled execution whose outcome is unknown.

- [x] AC-04: The loopback HTTP client preserves the retryable marker on an unsettled key.
