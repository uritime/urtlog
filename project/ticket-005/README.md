# Ticket 005: Add atomic retention and compaction module for URTLog JSONL and SQLite stores

- **ID**: ticket-005
- **Owner**: antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-21
- **Execution authority**: `SESSION_EXECUTION_AUTHORIZATION` (user directive: "tak" to build retention/compaction for `uritime/urtlog`)

## Goal and scope

Add a standalone, zero-dependency retention and compaction module (`src/urtlog/retention.py`, runnable as `python -m urtlog.retention`) and expose `UrtLogStore.compact(...)` in `src/urtlog/store.py` so long-running `URTLOG_STATE_DIR` stores can bound `events.jsonl` and `urilog.sqlite3` growth atomically without disturbing `registry.sqlite3`, `access_audit`, `audit.jsonl`, or `vault/`.

## Acceptance criteria

- [x] AC-01: `RetentionPolicy` validates inputs fail-closed (requires at least one of positive `keep_days` or non-negative `max_events`, rejects booleans, negative values, and non-finite floats).
- [x] AC-02: `dry_run=True` computes exact retention counts without modifying `events.jsonl` or `urilog.sqlite3`.
- [x] AC-03: `compact_store` / `UrtLogStore.compact` prunes expired/excess events across `events`, `event_urns` (CASCADE), and `events_fts`, rewrites `events.jsonl` atomically (`fsync` + `os.replace`), checkpoints WAL and runs `VACUUM` when enabled, while preserving `registry.sqlite3`, `access_audit`, and `vault/`.
- [x] AC-04: Full `pytest tests` suite and `./project/governance-check.sh --base origin/main` pass with 0 errors.
