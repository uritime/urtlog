# Ticket 067: Preserve settled plan status after receipt retention

- **ID**: ticket-067
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-11-29

## Goal and scope

Session scope covers unattended plan and event tracking through URTLog. Retain the last terminal receipt for each causal event when priority retention keeps a plan but archives its result. Keep local archive bytes and event identities intact.

## Acceptance criteria

- [x] AC-01: A retained plan with an archived terminal receipt stays settled after restart.
- [x] AC-02: Chain sequence resolves outcomes across live records and multiple archives. Archive verification failures leave the projection retryable.
- [x] AC-03: Run the project tests and governance checks before submitting for independent validation.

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
