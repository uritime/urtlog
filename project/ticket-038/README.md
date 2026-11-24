# Ticket 038: Test both reviewed URTLog domain levels and schema drift (PLF-29785)

- **ID**: ticket-038
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-24

## Goal and scope

The user requested verified adoption. Integrate the domain evidence from ticket-037 and add negative tests to the normal URTLog suite for the consumer check introduced in PR 36.

## Acceptance criteria

- Assert the two observed S3 levels and the outstanding S4 requirements.
- Reject a changed revision, schema URI or digest before running the domain checker.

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
| Estimated effort | 52 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
