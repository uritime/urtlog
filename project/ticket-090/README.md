# Ticket 090: Skip redundant DDL on initialized UrtLogStore opens and align journal test timeout

- **ID**: ticket-090
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Eliminate redundant `executescript(...)` / `PRAGMA journal_mode=WAL` write-lock storms whenever an already-initialized `UrtLogStore` is opened concurrently, and align `tests/test_event_journal.py` future timeouts with `_SQLITE_TIMEOUT_SECONDS = 30.0` so concurrent Docker-volume `fsync` writes do not trigger spurious `TimeoutError` failures in `onedev/local-verify`.

## Acceptance criteria

- [x] AC-01: Add `_REQUIRED_TABLES` check in `UrtLogStore.__init__` (`src/urtlog/store.py`) so initialized stores skip redundant DDL `executescript(...)` while preserving fresh initialization and incremental migrations.
- [x] AC-02: Update `tests/test_event_journal.py` concurrent writer timeout to `30`s, add `test_reopen_initialized_store_skips_ddl_write_lock_storm`, and pass `PYTHONPATH=src pytest -q`, `./project/governance-check.sh --actor agent`, and `wellman check`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
