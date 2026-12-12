# Ticket 211: Share SQLite close and WAL checkpoint lifecycle

- **ID**: ticket-211
- **Owner**: agent:opencode
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-12

## Goal and scope

Remove the duplicated `close` and `checkpoint_wal` bodies in the evidence store
and registry by delegating to `sqlite_lifecycle`, which already owns the
reader lifecycle.

## reDUP evidence

`checkpoint_wal` and `close` were 100% structural duplicates between
`src/urtlog/registry.py` and `src/urtlog/store.py` (9 and 7 lines).

## Acceptance criteria

- [x] AC-01: `sqlite_lifecycle` owns `VALID_WAL_CHECKPOINT_MODES`, `close_connection` and `checkpoint_wal`.
- [x] AC-02: `UrtLogStore` and `Registry` delegate their public methods without changing behavior.
- [x] AC-03: `_VALID_WAL_CHECKPOINT_MODES` remains importable from `store` for compatibility.
- [x] AC-04: The full URTLog suite passes (672 tests).

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
