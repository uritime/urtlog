# Ticket 149: Query newest UriBus intents in recover_unsettled_plans

- **ID**: ticket-149
- **Owner**: agent:gemini
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-03

## Goal and scope

Query the newest bounded `uribus` intents (`order_asc=False`) in `UriBus.recover_unsettled_plans()` while replaying them in chronological order (`reversed(plans)`), matching `compute_plan_to_log_metrics()` so bounded recovery does not starve newer unsettled plans behind historical intents.

## Acceptance criteria

- [x] AC-01: `UriBus.recover_unsettled_plans()` queries newest bounded intents (`order_asc=False`) and processes them chronologically (`reversed(plans)`), verified by `test_recover_unsettled_plans_selects_newest_plans_when_bounded` and existing UriBus recovery tests.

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
