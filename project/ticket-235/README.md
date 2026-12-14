# Ticket 235: Add scope-configurable ticket preprocessing, continuous fluctuation audit, and Liquid d1:3b drift advisor on UriBus

- **ID**: ticket-235
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-14

## Goal and scope

Add hierarchical `wellmanifest/scope` standards configuration, lossless Matryoshka ticket preprocessing (`uritime.uribus.ticket-envelope/v1`, `ticket-brief/v1`), continuous short- vs long-term traffic/drift auditing (`proc://uribus/audit/fluctuations`), and fail-open Liquid D1 (`d1:3b`) drift advisory on UriBus.

## Acceptance criteria

- [x] AC-01: Scope standards inheritance and immutable safety floor pass validation and fail-closed tests.
- [x] AC-02: Lossless ticket preprocessing, continuous fluctuation audit, and `d1:3b` advisory pass full pytest suite (`707 passed`) and `./project/governance-check.sh`.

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
