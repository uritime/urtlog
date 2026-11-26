# Ticket 053: Tamper-evident hash chain and archive-preserving retention for the event store

- **ID**: ticket-053
- **Owner**: agent:claude-code (SESSION_EXECUTION_AUTHORIZATION from user request)
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-26

## Goal and scope

The store is used as the "truth about the system" (event history), but nothing proved that committed
records were not changed later, and `compact_store` deleted events outright. Add a SHA-256 hash chain
over committed records (same transaction as the insert), backfill existing stores, make retention
archive removed events with their chain links and pin each archive by SHA-256 in a checkpoint, and
expose `UrtLogStore.verify_chain()` / `urtlog verify-chain`.

## Acceptance criteria

- [x] AC-01: Modified, deleted or reordered records and tampered archives are detected; after compaction the full chain (archive + live) verifies and new appends continue it; existing tests and governance-check pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

Assessment unavailable: runtime not installed.
<!-- ticket-radar:end -->
