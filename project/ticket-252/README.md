# Ticket 252: normalize fixplesk pentest log-event status and timestamp in ops_ingest (PLF-29802)

- **ID**: ticket-252
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-14

## Goal and scope

Normalize uppercase/pentest statuses (`INFO`, `WARN`, `FAIL`, `PASS`, `SKIP`, unknown fallback) and `timestamp` / `event_type` fields in `adapt_fixplesk_uribus_jsonl` so FixPlesk recovery `events.jsonl` streams ingest without `ValueError: invalid status: INFO` (PLF-29802).

## Acceptance criteria

- [x] AC-01: Fallback branch in `adapt_fixplesk_uribus_jsonl` normalizes `INFO`/`WARN`/`FAIL` statuses and reads `timestamp`/`event_type`.
- [x] AC-02: Unit test verifies `wellmanifest.pentest/log-event/v1` events parse cleanly with normalized status and `raw_status` metadata.
- [x] AC-03: `ruff`, `pytest`, and `./project/governance-check.sh` pass cleanly.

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
