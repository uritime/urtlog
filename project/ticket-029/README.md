# Ticket 029: Recover validated legacy appends while a native journal event is pending (PLF-29782)

- **ID**: ticket-029
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-23

## Goal and scope

Restore first-fact CI delivery when a legacy URTLog writer has appended independently committed events past a native journal offset. Preserve the existing journal and verify every intervening record against its authoritative SQLite row.

## Acceptance criteria

- [x] AC-01: Complete an absent or partial pending append exactly once. Preserve existing bytes and reject unverified, duplicate or corrupted evidence. Reopen and replay the original CI recovery.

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
