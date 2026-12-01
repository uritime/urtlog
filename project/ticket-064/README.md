# Ticket 064: Preserve envelope semantics when importing EventOps SQLite events

- **ID**: ticket-064
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Preserve EventOps event type, stream reference and event digest when reading SQLite envelopes. Use restricted visibility when an envelope lacks the producer’s classification. Keep an explicit live record’s kind, status and sensitivity.

## Acceptance criteria

- [x] AC-01 A scheduled native event imports as a planned intent with planned stream and event references.
- [x] AC-02 A native geofence event stays on a local subject. A second import adds zero events and the two-link journal verifies.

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
