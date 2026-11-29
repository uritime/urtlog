# Ticket 065: Make record_operation_evaluation idempotent across volatile timestamp and duration retries

- **ID**: ticket-065
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Make `record_operation_evaluation` in `src/urtlog/evaluation.py` compute a
deterministic `event_id` from semantic evaluation identity
(`subject_event_id`, `target_urn`, `repository`, `executor`, `outcome`,
`failure_class`, `failure_fingerprint`, `owner_principal`, `actor`) instead of
volatile `at_us` and `duration_ms`, so client retries after HTTP timeouts or
service restarts are deduplicated via `INSERT ... ON CONFLICT(event_id) DO NOTHING`.

## Acceptance criteria

- [x] AC-01: `tests/test_evaluation.py` verifies identical `event_id` and `attempts == 1` across retries with different `at_us` and `duration_ms`, distinct `event_id` on outcome transition, and intact circuit-breaker tripping for distinct attempts.
- [x] AC-02: `PYTHONPATH=src pytest -q`, `./project/governance-check.sh --actor agent`, and `wellman check` pass with 0 errors.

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
