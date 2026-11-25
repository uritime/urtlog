# Ticket 046: Prevent Reflex readback from generating new URTLog observations

- **ID**: ticket-046
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-11-25

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION under workspace PLF-25979. Protect the URTLog and Reflex exchange for Heyasa from turning journal readbacks into new evidence.

## Acceptance criteria

- [x] AC-01: Replaying normalized URTLog observations through mixed Reflex ingest produces no additional log entries. Genuine Reflex findings and new advisory proposals are still published.
- [ ] AC-02: SDK and ingest agree across restart; independent publication verifies the source.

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
