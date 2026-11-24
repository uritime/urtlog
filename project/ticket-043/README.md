# Ticket 043: Read failure context without rebuilding the URTLog plan

- **ID**: ticket-043
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-24

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION covers the requested URTLog rollout in the
Heyasa dependency chain. Provide a bounded read for the command and cyclic
failure context. The read uses the existing ACL and time and repository filters.

## Acceptance criteria

- [x] AC-01: Failure-only and full briefs agree on the log-derived fields.
- [x] AC-02: The failure-only read skips the plan graph and access-audit queries.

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
