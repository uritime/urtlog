# Ticket 119: Correct capability registry analysis search availability finding

- **ID**: ticket-119
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-01

## Goal and scope

Correct `docs/analysis/capability-registry-standard.md` (ticket-116): the
`UnifiedRegistry.search()` availability rule for `uri` entries is an intentional
fail-closed rule from ticket-002, not a probable defect. Record the owner
decision to extend `wellmanifest/account-runtime` instead of creating a new
registry repository. Document version 2.

## Acceptance criteria

- [x] AC-01: The finding is corrected, the owner decision is recorded and the
      document passes `wellmanifest/docs` deliverable checks.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 48/100 |
| Complexity | M |
| Estimated effort | 44 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
