# Ticket 010: Keep POA refresh dry runs read-only and bound loop reports

- **ID**: ticket-010
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-11-21

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION from the request to continue, merge and test PLF-29708. Correct the verified POA preview and indefinite report accumulation in the merged refresh tool.

## Acceptance criteria

- [x] AC-01: Dry run validates the publisher response and leaves both missing and existing destination state untouched.
- [x] AC-02: Publisher outages and invalid snapshots fail the dry-run catalog check.
- [x] AC-03: Indefinite mode retains only the last report. Bounded mode and the per-cycle callback retain their current behavior.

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
