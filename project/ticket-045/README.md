# Ticket 045: Keep terminal URTLog outcomes visible in busy streams

- **ID**: ticket-045
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-25

## Goal and scope

Give decision callers a scoped view of recent terminal outcomes. When 250
newer in-flight records fill the current sample, it hides a known recent
failure in the same repository.

SESSION_EXECUTION_AUTHORIZATION: the user asked to continue correcting
URTLog inputs for automation and deliver the fixes through independent merge.

## Acceptance criteria

- [x] AC-01. Apply the terminal-status filter before the 250-record cap.
- [x] AC-02. Keep repository and caller visibility filters on the projection.
- [x] AC-03. Preserve the existing log-sample brief for its current callers.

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
