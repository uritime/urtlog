# Ticket 086: Persist UriBus idempotency claims in the event store

- **ID**: ticket-086
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Add an atomic SQLite reservation for URI Bus plans and receipts in the event store.

SESSION_EXECUTION_AUTHORIZATION: The user requested continuation of the URI Bus repairs after testing concurrent callers and historical receipts.

## Acceptance criteria

- [x] AC-01: Two store connections racing for the same key admit one claimant.
- [x] AC-02: A reopened store finds a pre-upgrade receipt outside the newest 500 bus events.
- [x] AC-03: Claim and terminal receipt use the event journal transaction. A key with mismatched input is rejected and a lost terminal payload cannot trigger another execution.

- [x] AC-04: Separate worker processes share one reservation. Hard process exit before PLAN commit or after PLAN or LOG commit leaves only the committed records, and replay follows the journal state after reopening.

## Integration boundary

The storage layer reserves a key before executing a handler and commits its
terminal receipt with the LOG. A reservation with an unknown outcome survives
process exit. Its handler can run again only after a safe recovery decision.

Ticket 084 and PR 81 hold `src/urtlog/uribus.py` for typed failure replay. After
that scope is released, connect reservations to dispatch and recovery and repeat
the two-instance and post-restart tests through the public API.
