# Ticket 101: Stream URTLog hash-chain verification for large histories

- **ID**: ticket-101
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-30

## Goal and scope

Verify URTLog hash chains with streaming live and archived records so SHS can recover runtime history without materializing the event stream.

## Acceptance criteria

- AC-01: Preserve ledger verification, counts and corruption diagnostics for live and archived links.
- AC-02: Verify an 8 MiB event chain in less than 2 MiB of traced Python allocation.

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
