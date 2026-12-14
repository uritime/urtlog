# Ticket 251: discover koru runs and fixplesk uribus jsonl streams in ops_ingest (PLF-29802)

- **ID**: ticket-251
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-14

## Goal and scope

Discover `.koru/runs/*/events.jsonl` and `*.uribus.jsonl` / `.subactor/recovery/*.uribus.jsonl` streams when `adapt_koru_events_jsonl` and `adapt_fixplesk_uribus_jsonl` receive repository or workspace directories (for PLF-29802).

## Acceptance criteria

- [x] AC-01: `_iter_jsonl_files` supports Koru `.koru/runs/*/events.jsonl` and FixPlesk `*.uribus.jsonl` / `uribus.jsonl` directory discovery while excluding `.worktrees` and `.git`.
- [x] AC-02: Unit tests verify directory-level ingestion populates `koru_events` and `fixplesk_events` cleanly.
- [x] AC-03: Governance, ruff, and pytest checks pass on the ticket branch.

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
