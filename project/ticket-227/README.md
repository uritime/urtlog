# Ticket 227: Normalize FixPlesk sensor statuses on URTLog ingest

- **ID**: ticket-227
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-13

## Goal and scope

Normalizes non-canonical `kind="sensor"` statuses (`warning`, `warn`, `failed`, `error`, `succeeded`, `passed`, `healthy`, `info`) emitted in FixPlesk `uribus.jsonl` during `urtlog ingest --source fixplesk`, mapping them into `urtlog.dsl._SENSOR_STATUSES` (`degraded`, `alert`, `ok`) while preserving `metadata.raw_status` and keeping `intent` records untouched.

## Acceptance criteria

- [x] AC-01: `adapt_fixplesk_uribus_jsonl` normalizes `kind="sensor"` `warning`/`failed` records cleanly and preserves `raw_status` in `metadata`.
- [x] AC-02: `kind="intent", status="planned"` records pass through unchanged.
- [x] AC-03: Unit tests, `ruff check`, and `governance-check.sh --base origin/main` pass cleanly.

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
