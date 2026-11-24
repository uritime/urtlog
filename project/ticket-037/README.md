# Ticket 037: Bind URTLog adoption to the observed merge and attestation checks (PLF-29785)

- **ID**: ticket-037
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-24

## Goal and scope

The user requested verified WellManifest adoption. Both checks introduced by URTLog PR 36 ran successfully on the candidate and on main. Join this measured update to the application regression expectations.

## Acceptance criteria

- Bind S1 to the pinned domain checker, S2 to the schema-verifying consumer and S3 to the CI definition.
- Keep all four outstanding S4 requirements visible in the strict audit.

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
