# Ticket 035: Guard measured WellManifest adoption against regressions in ordinary URTLog tests (PLF-29785)

- **ID**: ticket-035
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-24

## Goal and scope

Exercise the actual repository standard-pack checker from the ordinary pytest entry point. Integrate the measured evidence from ticket-034, whose immutable local commit is the input to this ticket. The user requested fixing the adoption gaps in this session.

## Acceptance criteria

- Detect a removed declaration or a mismatched local projection.
- Assert all seven independently measured levels exactly. Update the expectation when the adoption record has newly reviewed evidence, and keep the four outstanding S4 requirements visible.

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
