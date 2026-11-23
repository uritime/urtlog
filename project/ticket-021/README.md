# Ticket 021: Recover URTLog event journal after interrupted writes

- **ID**: ticket-021
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-11-23

## Goal and scope

PLF-29711 follows the interrupted-write evidence from Heyasa PLF-29383.
The user's instruction to continue and merge authorizes implementation,
validation and protected publication (SESSION_EXECUTION_AUTHORIZATION).

## Acceptance criteria

- AC-01. Retain a recovery record in the event transaction and complete
  interrupted JSONL writes on reopen without duplicate lines.
- AC-02. Recover an existing store with missing journal entries, preserve
  existing bytes, and refuse conflicting identities or divergent history.
- AC-03. Coordinate retention and event writers using the same durable
  recovery boundary. Dry-run retention leaves journal contents unchanged.
- AC-04. Test interruptions before and after journal I/O, including partial
  writes, retry, contention and retention.
