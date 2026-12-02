# Ticket 142: Release req_lock during external UriBus HTTP/D1 I/O and optimize pilot SQL queries

- **ID**: ticket-142
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-01

## Goal and scope

Eliminate UriBus REST stalls/timeouts (`>10s` wait behind slow external HTTP / D1 calls) and optimize slow SQLite pilot/reuse queries in `urtlog`:
1. Decouple local SQLite serialization (`_store_lock` / `req_lock`) in `UriBus`, `UrtServiceFacade`, and `build_rest_server` from slow external I/O handlers (`proc://uribus/decision/d1`, `proc://tellmesh/{decisions/request,decisions/sync,resources/sync,events/sync}`, `proc://uribus/profile/conformance`, `proc://uribus/system/ping`).
2. Dispatch `POST /v1/uribus/call` outside global `req_lock` and reject unknown `GET` paths with `404` before acquiring `req_lock`.
3. Add `idx_events_at_us_seq ON events(at_us, seq)` to `store.py` schema + auto-migration, use `e.at_us >= ?` for `source='uribus'` in `compute_plan_to_log_metrics`, and skip `_urn_refs_by_event_id` when ACL policy cannot drop rows by URN.

## Acceptance criteria

- [x] AC-01: Scope approved by human owner (`ontynuuj napraiwanie, zbadaj co widac w uribus i zbadaj co mozna poprawic`).
- [x] AC-02: `POST /v1/uribus/call` and external/I-O UriBus handlers do not block concurrent readers (`/v1/events`, `plan-to-log`, `sandbox/last-check`, unknown GET `404`).
- [x] AC-03: `idx_events_at_us_seq` eliminates temp B-tree sorting in `compute_uribus_reuse_summary`, `compute_plan_to_log_metrics(source='uribus')` seeks on `e.at_us >= ?`, and `_urn_refs_by_event_id` is skipped when URN drop cannot trigger.
- [x] AC-04: Concurrency and SQLite/ACL regression tests pass along with `governance-check.sh` and `wellman check`.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 72/100 |
| Complexity | L |
| Estimated effort | 74 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
