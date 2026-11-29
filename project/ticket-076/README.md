# Ticket 076: Enforce the planned URN input digest before execution

- **ID**: ticket-076
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Enforce the content identity of versioned input references in URTLog plans. The request to continue testing and improving URI Bus authorizes this bounded session.

## Acceptance criteria

- [x] AC-01. A plan with a matching input digest runs on the verified input.
- [x] AC-02. A mismatch emits a terminal failure and stops before calling the handler.
- [x] AC-03. Unversioned input references continue to resolve to the current authorized content.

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
