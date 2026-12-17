# Ticket 264: Report plans unsettled past a grace window separately from in-flight plans

- **ID**: ticket-264
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-17

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION under PLF-36795. Heyasa's autonomy gate reports URIBUS_UNSETTLED_PLANS whenever any plan is in flight: on 2026-12-17 11:55Z the only unsettled plan was a d1 decision call made 11 s earlier (48 of 49 plans settled in 24 h, p95 plan-to-log 15 s).

## Acceptance criteria

- [x] AC-01: plan-to-log metrics report unsettled_stale and stale_after_seconds; a plan made a moment ago is pending but not stale, and stale_after_seconds=0 counts it as stale.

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
