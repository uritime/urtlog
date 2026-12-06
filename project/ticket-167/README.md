# Ticket 167: Reconcile mixed-writer tail conflicts during staged batch append recovery

- **ID**: ticket-167
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-06

## Goal and scope

Allow `urtlog.event_journal.recover()` to reconcile mixed-writer JSONL tail appends when `pending_kind='append'` stages multiple `event_id` rows joined by `\n` (via `stage_batch_append`), matching the single-event `_finish_mixed_append()` path and failing closed on altered, duplicate, truncated, or unbacked tail bytes.

## Acceptance criteria

- [x] AC-01: `_finish_mixed_append` and `recover` in `src/urtlog/event_journal.py` reconcile mixed-writer JSONL tails for multi-event `stage_batch_append` records as well as single-event appends.
- [x] AC-02: Unverified, altered, duplicate, prefix-colliding, or truncated batch tails fail closed with `ValueError("Event journal tail conflicts with its pending record")` without mutating `events.jsonl`.
- [x] AC-03: Regression tests in `tests/test_event_journal.py` cover batch mixed-writer recovery states and invalid-tail rejection; `pytest`, `wellman check`, and `./project/governance-check.sh` pass.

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
