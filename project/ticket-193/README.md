# Ticket 193: record cyclic and scheduled agent processes (timers, cron, agents) in uribus

- **ID**: ticket-193
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-11

## Goal and scope

Provide one view of every cyclic and scheduled process on the host and record their runs in
uribus/URTLog (`src/urtlog/schedule_inventory.py`):

- `show [--agents-only] [--json]`: user and system timers (schedule, next/last run, last
  result, agent flag), cron entries, and running agent processes with RSS/swap.
- `record --state DIR`: reads systemd's per-run journal messages after a saved cursor
  (UNIT_STARTED, UNIT_FAILED, UNIT_RESOURCES). For each timer-activated unit and window it
  appends one aggregate event with run count, failures, CPU, memory/swap peak and writes.
  At most 3 failed runs per unit and window get their own event. An inventory snapshot,
  stored in the vault, is appended whenever the schedule changes.
- `units`: prints the user service and timer that run `record` at idle priority.

## Acceptance criteria

- [x] AC-01: The inventory lists timers of both scopes, cron and agent processes
  (`node /…/claude/cli.js` included); `--agents-only` filters the view.
- [x] AC-02: `record` aggregates runs, ignores non-timer units, caps failure events,
  is incremental by cursor, and falls back to the window when the cursor is unusable.
- [x] AC-03: On the live host (126 timers, 14 cron entries, about 250 agent processes),
  `record` on a copy of the store takes 9 s and 38 MB on the first run and 1.5 s afterwards.

## Session authorization

SESSION_EXECUTION_AUTHORIZATION: on 2026-12-11 the user asked for a view of all cyclic and
scheduled agent processes, all recorded in uribus ("podglad na wszystkie procesy agentow
cykliczne i planowane, powinny byc wszystkie zapisane w uribus").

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
