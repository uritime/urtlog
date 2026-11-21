# Ticket 011: Measure the POA refresh interval between cycle starts

- **ID**: ticket-011
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-11-21

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION from the request to continue, merge and test PLF-29708. Measure the periodic POA refresh interval from each cycle start so that time spent refreshing sources does not extend the schedule.

## Acceptance criteria

- [x] AC-01: With a 240-second interval and two 60-second discovery timeouts, the next catalogue refresh starts at 240 seconds.
- [x] AC-02: When a cycle takes longer than the interval, the next starts without an additional wait.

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
