# Ticket 222: feat(urtlog): support HiL deployed statuses and /v1/hil-timeline

- **ID**: ticket-222
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-13

## Goal and scope

Add HiL statuses (`awaiting_human`, `approved`, `rejected`, `deployed`) and stages (`awaiting_human`, `human_decided`, `dispatched`, `deployed`, `verified`) to `urtlog.dsl`, include `deployed` in `uribus_pilot._TERMINAL_STATUSES`, and expose ACL-filtered `UrtLogStore.hil_timeline(...)` plus `GET /v1/hil-timeline?run_id=...` in `server.py`.

## Acceptance criteria

- [x] AC-01: `UrtEventRecord` and `parse_dsl_line` accept HiL statuses/stages and infer matching stages automatically for log events.
- [x] AC-02: `UrtLogStore.hil_timeline` and `GET /v1/hil-timeline?run_id=...` return chronological per-actor timeline, custody, and `deployed`/`verified` flags under caller ACLs.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 56/100 |
| Complexity | M |
| Estimated effort | 60 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
