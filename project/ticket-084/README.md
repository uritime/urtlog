# Ticket 084: Preserve typed UriBus failures on idempotent replay

- **ID**: ticket-084
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Keep the error classification of a completed UriBus request when a caller
retries with the same idempotency key. Restore the recorded typed error
without calling the handler again.

## Acceptance criteria

- AC-01: A typed failure keeps its HTTP status and error code on retry,
  including after re-opening the journal, with one handler invocation.
- AC-02: Existing terminal records without an HTTP status retain the
  established classifications for built-in errors.
- AC-03: Successful replays and structured execution receipts retain their
  existing behavior.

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
