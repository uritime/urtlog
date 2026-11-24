# Ticket 036: Verify pinned merge and attestation domains in URTLog pull requests and main (PLF-29785)

- **ID**: ticket-036
- **Owner**: agent:codex
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-24

## Goal and scope

The user requested continued URTLog fixes and verified WellManifest adoption. Connect the two domain suites to URTLog CI under Planfile PLF-29785.

## Acceptance criteria

- Run both canonical domain suites on pull requests and pushes to main.
- Reject a wrong source revision or digest in URTLog’s adoption record before running a suite.
- Keep the host protection requirement open until the target ruleset requires the controls.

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
