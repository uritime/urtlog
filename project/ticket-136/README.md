# Ticket 136: export declared uribus handlers before registry search to prevent catalog limit starvation

- **ID**: ticket-136
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-01

## Goal and scope

Export declared read-only UriBus handlers before the `registry.search` (`url`,
`urn`, `uri`) pass in `export_resource_access_catalog` so declared invocable
UriBus operations are not truncated by catalog `limit=256`.

## Acceptance criteria

- [x] AC-01: Declared read-only UriBus handlers are registered into the catalog before `registry.search` fills remaining capacity up to `limit`.
- [x] AC-02: Regression test verifies `proc://uribus/*` handlers remain present even when registry URN count exceeds `limit`.
- [x] AC-03: `tests/test_resource_access_export.py`, `./project/governance-check.sh`, and `wellman check` pass.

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
