# Ticket 047: Ingest durable Autonom cycle observations for Heyasa

- **ID**: ticket-047
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-11-25

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION. Companion delivery for subactor/autonom STARTER-050 under PLF-25979. Import the native cycle document written by the deployed observer using the existing URTLog ingest CLI.

## Acceptance criteria

- [x] AC-01: A validated cycle yields a canonical summary and causally linked probe findings readable by Heyasa.
- [x] AC-02: Replaying across restart is idempotent. An unreadable probe or invalid snapshot cannot report a healthy cycle, and raw diagnostic output stays outside the journal.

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
| Estimated effort | 54 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
