# Ticket 048: Watch native Autonom snapshots for immediate URTLog ingest

- **ID**: ticket-048
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-11-25

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION for STARTER-050. Observe the durable native snapshot independently of the producer exit status. The startup run reconciles the latest available snapshot.

## Acceptance criteria

- [x] AC-01: The user path triggers a oneshot on a native snapshot write and reconciles an already present snapshot on startup.
- [x] AC-02: With isolated state, verify initial ingest, replay and a new failed probe, followed by independent validation.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 48/100 |
| Complexity | M |
| Estimated effort | 47 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
