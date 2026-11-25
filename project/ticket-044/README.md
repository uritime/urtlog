# Ticket 044: Retry transient SQLite lock contention on UrtLogStore event transactions

- **ID**: ticket-044
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-25

## Goal and scope

When multiple host services (`willmux-reflex`, `willman.rest`, `heyasa`, `validator-agent`, `coding-agent`, `monag`) concurrently write to the shared `URTLOG_STATE_DIR` SQLite store (`urilog.sqlite3`), `UrtLogStore._event_transaction` can fail with `sqlite3.OperationalError: database is locked` on `BEGIN IMMEDIATE` after the 10s default connection timeout.

Increase SQLite connection timeout and explicit `PRAGMA busy_timeout` to 30 seconds in `UrtLogStore` (`src/urtlog/store.py`) and add bounded exponential-backoff retry for transient SQLite `locked`/`busy` errors on schema initialization and `BEGIN IMMEDIATE` acquisition, while failing closed on non-lock errors and retry exhaustion.

## Acceptance criteria

- [x] AC-01: `UrtLogStore.__init__` and `_event_connection` configure `timeout=30.0` and `PRAGMA busy_timeout=30000` without weakening `PRAGMA foreign_keys=ON` or `PRAGMA synchronous=FULL`.
- [x] AC-02: `_event_transaction` (`BEGIN IMMEDIATE`) and schema initialization retry transient `sqlite3.OperationalError` lock/busy errors with bounded backoff and fail closed on non-lock errors or retry exhaustion.
- [x] AC-03: Unit tests in `tests/test_event_journal.py` verify busy timeout configuration, transient lock recovery, and fail-closed behavior; full `pytest` and `./project/governance-check.sh` pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 52/100 |
| Complexity | M |
| Estimated effort | 51 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
