# Ticket 039: Continue Reflex ingestion after malformed source evidence (PLF-29788)

- **ID**: ticket-039
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-24

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION: continue repairing the verified Reflex to URTLog observation path under workspace PLF-25979. A malformed source location terminated both fact ingestion commands before the next verified Monag observation.

## Acceptance criteria

- Reject invalid source locations with a bounded diagnostic, without journaling or advising on the invalid observation.
- Process subsequent observations, related proposals and chronological recovery in a mixed batch. Preserve the failure exit and replay receipts.
- Verify both public ingest commands with a real normalized observation from Monag and run the project tests.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 56/100 |
| Complexity | M |
| Estimated effort | 57 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
