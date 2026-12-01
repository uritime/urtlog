# Ticket 115: Optimize UriBus SQLite WAL writes, settled replay fast-path, event query index, and targeted recovery

- **ID**: ticket-115
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-01

## Goal and scope

Optimize `uritime-urtlog-api` (`:18799`) write/query latency and lock contention across:
- `src/urtlog/store.py`: default WAL writer `PRAGMA synchronous=NORMAL` (configurable override `URTLOG_SQLITE_SYNCHRONOUS=FULL`) and composite index `idx_events_source_kind_time` (`events(source, kind, at_us, seq)`) auto-migrated onto existing stores.
- `src/urtlog/uribus_idempotency.py`: lock-guarded read fast-path `_fast_settled_replay` when `event_journal` is clean so settled idempotent replays do not open writer transactions (`_event_connection()`), while conflicts, in-progress/planned/expired keys, and dirty journals fall through unchanged.
- `src/urtlog/uribus.py`: targeted `settled_plan_statuses(plan_ids)` filtering in `recover_unsettled_plans()` to avoid scanning all archived settlements.

## Acceptance criteria

- [x] AC-01: `_event_connection()` defaults to `PRAGMA synchronous=NORMAL` in WAL mode with `URTLOG_SQLITE_SYNCHRONOUS=FULL` override.
- [x] AC-02: `idx_events_source_kind_time` is created on fresh stores, auto-migrated onto existing stores, and eliminates `TEMP B-TREE FOR ORDER BY` on `source`/`kind`/`at_us` queries.
- [x] AC-03: `UriBusIdempotency.claim()` serves clean settled replays via `_fast_settled_replay()` without opening writer transactions while preserving fallback for conflicts, running/planned/expired claims, and dirty journals.
- [x] AC-04: `UriBus.recover_unsettled_plans()` skips `settled_plan_statuses()` when empty and passes targeted `plan_ids` otherwise.
- [x] AC-05: Targeted pytest suite, line-count limits (`<= 500`), `./project/governance-check.sh --base origin/main`, and `wellman check --root .` pass.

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
| Estimated effort | 57 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
