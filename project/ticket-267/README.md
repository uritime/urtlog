# Ticket 267: Reject incomplete retention archives before deletion

- **ID**: ticket-267
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-12-18

## Goal and scope

Require complete archive coverage of every event selected for retention before deletion. SESSION_EXECUTION_AUTHORIZATION covers this bounded fix, synthetic tests and a separate PR for independent review. No deployment, live datastore access, migration or automatic repair.

## Acceptance criteria

- [x] AC-01: Abort before writing an archive, checkpoint or index if any selected event or its chain link is missing.
- [x] AC-02: Keep the SQLite rows, searchable entries, event journal and previous archives intact after rejection, including a gap between linked endpoints.
- [x] AC-03: On complete input, archive exactly the selected records in chain order with matching counts, and preserve the existing retention and verification behavior.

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
