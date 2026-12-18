# Ticket 268: Classify unlinked chain failures by reason code

- **ID**: ticket-268
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-12-18

## Goal and scope

Classify the structured unlinked-chain reason in operation evaluations. SESSION_EXECUTION_AUTHORIZATION covers this bounded correction, synthetic verification with existing consumers and a separate PR for independent review. No deployment, live datastore access, migration or repair.

## Acceptance criteria

- [x] AC-01: Classify the exact URTLOG-CHAIN-UNLINKED reason code as state_corruption and preserve explicit classifications and successful outcomes.
- [x] AC-02: Keep similar codes and mentions in diagnostic details from triggering a spurious state diagnosis. Verify the non-retryable result on a synthetic store.
- [x] AC-03: Check the emitted operation evaluation through Wellpulse and a private Planfile ticket with linked feedback, restart and replay.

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
