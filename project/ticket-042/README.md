# Ticket 042: PLF-29789 Allow fact intake to persist independent checks before model advice

- **ID**: ticket-042
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-24

## Goal and scope

Add a compatible explicit mode for durable nonblocking fact intake and deliver outstanding advisories with the native retry consumer. Retain idempotence, crash and recovery behavior and existing CLI contracts.

## Acceptance criteria

- [x] During a pending advice request, a second observation is durably accepted. Replay and restart reuse the episode.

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
