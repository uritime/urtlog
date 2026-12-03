# Ticket 161: Recover an event journal whose tail is zero-filled after power loss

- **ID**: ticket-161
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-03

## Goal and scope

After the 2026-12-03 host crash shs-router-1 crash-looped (100 restarts): its events.jsonl ended in 583 NUL bytes after the committed prefix, so recovery raised 'Event journal tail conflicts with its pending record'. A NUL-only tail holds no record (JSONL never contains NUL) and the pending record is authoritative in SQLite, so recovery now truncates it and replays the record. Any other tail keeps failing closed.

## Acceptance criteria

- [x] AC-01: NUL-only tails (583 bytes, several blocks) are truncated and the pending record replayed.
- [x] AC-02: A tail mixing NUL and other bytes still fails closed and is preserved.
- [x] AC-03: Governance and Wellman checks pass.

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
