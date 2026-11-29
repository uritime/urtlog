# Ticket 078: Keep protected summaries off the unfiltered UriBus handler

- **ID**: ticket-078
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Retire the UriBus brief handler that substitutes operator permissions. The request to repair and run the UriBus authorizes this bounded delivery.

## Acceptance criteria

- [x] AC-01. UriBus refuses the unrestricted brief operation.
- [x] AC-02. Existing REST and MCP brief reads preserve the caller's access policy.
- [x] AC-03. The UriBus ping still runs and returns the same plan and log on replay.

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
