# Ticket 056: Add fail-closed SHS and TwinPilot observation ingestion adapters

- **ID**: ticket-056
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-28

## Goal and scope

Add fail-closed adapters `adapt_shs_incidents` and `adapt_twinpilot_observations` in
`src/urtlog/shs_twinpilot.py`, re-exported from `src/urtlog/adapters.py` and
`src/urtlog/__init__.py`, and wired into `urtlog ingest --source shs|twinpilot`
so `heyasa` and ecosystem observers can ingest SHS router `/incidents` / watchdog
snapshots and `twinpilot.observations/v1` receipts with redaction, `parent_run_id`
correlation, and idempotent replay.

## Acceptance criteria

- [x] AC-01: `tests/test_shs_twinpilot.py` verifies SHS incidents, SHS watchdog snapshots, TwinPilot linked observations, secret/query redaction, fail-closed validation, and CLI `ingest` idempotency.
- [x] AC-02: `PYTHONPATH=src:. pytest -q`, `./project/governance-check.sh --actor agent`, and `wellman check` pass with 0 errors.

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
| Estimated effort | 60 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
