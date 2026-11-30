# Ticket 096: Optimize UrtLogStore open backfill probe, single-connection append, and SQLite memory PRAGMAs

- **ID**: ticket-096
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-30

## Goal and scope

Optimize `UrtLogStore` open and single-record append paths without altering hash-chain or journal durability semantics:
- Replace the full-table `LEFT JOIN` scan in `chain.needs_backfill()` with an `O(1)` endpoint check (`oldest` + `newest` `seq`) so opening large already-chained SQLite stores avoids full table scans.
- Reuse a single `_event_connection()` across `_event_transaction()` and `_recover_event_journal()` inside `_append_record()` instead of opening and configuring two SQLite connections per append.
- Set `PRAGMA temp_store=MEMORY` and `PRAGMA cache_size=-4096` on initialized connections.
- Add `idx_events_at_us_status` and partial `idx_events_reflex_opened` covering indexes with one-time zero-lock-on-reopen migration for existing stores.

## Acceptance criteria

- [x] AC-01: `chain.needs_backfill()` detects empty, fully chained, legacy unchained, and tail unchained stores in `O(1)`.
- [x] AC-02: `store.append()` opens and closes at most one writer connection per call when `connection is None`.
- [x] AC-03: Unit tests in `tests/test_event_journal.py` and the full pytest suite pass with `GOV-PASS`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 60/100 |
| Complexity | L |
| Estimated effort | 62 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
