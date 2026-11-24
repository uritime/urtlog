# Ticket 033: Read URTLOG_STATE_DIR in command and service entry points (PLF-29787)

- **ID**: ticket-033
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-24

## Goal and scope

PLF-29787. Direct the CLI and service entry points to the operator-configured URTLog journal, as the instrumentation bridge does. An append and a query from separate working directories previously created two local stores while the named journal stayed empty.

## Acceptance criteria

- [x] AC-01: Read and append from distinct directories in the same URTLOG_STATE_DIR journal. Explicit --state overrides the environment and a blank or unset environment preserves the local .urtlog default.
- [x] AC-02: Both the MCP and REST command entry points resolve the same configured state directory.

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
