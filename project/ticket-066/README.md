# Ticket 066: Preserve priority event sources during max-events retention compaction

- **ID**: ticket-066
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Add `preserve_sources` / `--preserve-source` to `urtlog.retention` (`RetentionPolicy`,
`compact_store`, `compact_state_dir`, and CLI `--preserve-source`) so bounded
`--max-events` compaction preserves priority sources such as `operation-evaluator`
before evicting excess high-volume telemetry rows, while respecting the overall
`max_events` cap when preserved rows alone meet or exceed it.

## Acceptance criteria

- [x] AC-01: `RetentionPolicy`, `compact_store`, `compact_state_dir`, and `python -m urtlog.retention --preserve-source` retain priority-source rows ahead of noisy bursts while keeping chronological order and the `max_events` cap.
- [x] AC-02: `tests/test_retention.py`, `./project/governance-check.sh`, and `wellman check` pass with `wc -l src/urtlog/retention.py tests/test_retention.py <= 500`.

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
