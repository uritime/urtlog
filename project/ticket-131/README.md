# Ticket 131: Add covering service-kind-time and kind-time indexes for UriBus sandbox queries

- **ID**: ticket-131
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-01

## Goal and scope

Add covering SQLite B-tree indexes `idx_events_service_kind_time` (`(uri_service, kind, at_us, seq)`) and `idx_events_kind_time` (`(kind, at_us, seq)`) in `store.py` (including legacy migration via `_REQUIRED_EVENT_INDEXES`) so `query_last_sandbox_check()` and kind-ordered queries avoid full-table scans and temp B-tree sorts.

## Acceptance criteria

- [x] AC-01: `_SCHEMA_SQL` and `_REQUIRED_EVENT_INDEXES` create `idx_events_service_kind_time` and `idx_events_kind_time` on fresh and legacy stores without temp B-tree sorts.
- [x] AC-02: Full `pytest`, `./project/governance-check.sh --base origin/main`, and `wellman check` pass.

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
