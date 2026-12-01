# Ticket 117: Bypass REST req_lock for settled UriBus replays and make JSONL append fsync configurable

- **ID**: ticket-117
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-01

## Goal and scope

Eliminate `uritime-urtlog-api` (`:18799`) REST lock contention on settled UriBus replays and make per-append JSONL `os.fsync()` configurable:
- `src/urtlog/event_journal.py`: gate per-append `os.fsync()` in `_finish_append()` behind `URTLOG_JSONL_FSYNC` (default enabled; disabled for `0`/`false`/`no`/`off`), while keeping `stream.flush()` and atomic `_replace()` fsyncs unconditional.
- `src/urtlog/uribus_idempotency.py` & `src/urtlog/uribus.py`: add optional read-only WAL `conn` support on `_fast_settled_replay()` and expose `UriBus.try_fast_replay()`.
- `src/urtlog/server.py`: open a dedicated read-only WAL `replay_conn` guarded by `replay_lock` in `build_rest_server()` so `POST /v1/uribus/call` serves clean settled idempotent replays without waiting on coarse `req_lock`, closing `replay_conn` in `server_close()`.

## Acceptance criteria

- [x] AC-01: `URTLOG_JSONL_FSYNC=0` skips `os.fsync()` in `_finish_append()` while preserving valid JSONL output and hash-chain integrity, and defaults to calling `os.fsync()`.
- [x] AC-02: `UriBus.try_fast_replay()` serves settled idempotent replays via a caller-supplied read-only WAL connection and falls back cleanly (`None`) for misses/unsettled/dirty journals.
- [x] AC-03: `build_rest_server()` serves settled `POST /v1/uribus/call` replays without blocking on `req_lock` when another writer holds `req_lock`.
- [x] AC-04: Regression tests (`tests/test_uribus_replay_and_fsync.py`), module line-count bounds (`<= 500`), `./project/governance-check.sh --base origin/main`, and `wellman check --root .` pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 56/100 |
| Complexity | M |
| Estimated effort | 60 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
