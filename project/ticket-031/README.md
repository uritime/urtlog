# Ticket 031: Reuse the URTLog writer connection across an append batch

- **ID**: ticket-031
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-24

## Goal and scope

PLF-22314 covers the cost of the durable event append path used by MaskFleet
and DisplayNet importers. SESSION_EXECUTION_AUTHORIZATION was supplied by
the operator's request to continue improving URTLog logging.

Keep one SQLite writer connection open for a batch. Each record still
commits and publishes independently, so an interrupted iterator cannot
undo its successful prefix. Both single and batch writes use the existing
journal recovery and SQLite locking.

## Acceptance criteria

- [x] AC-01: A nonempty batch opens one writer connection, and an empty
  batch opens none.
- [x] AC-02: An interrupted iterator or partial journal write recovers
  without duplicates and retains committed records.
- [x] AC-03: Measure the connection count and elapsed time of identical
  batches on the accepted base and the candidate.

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
