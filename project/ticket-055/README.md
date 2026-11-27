# Ticket 055: Trip circuit breaker on total zero-progress streak and classify new host blockers

- **ID**: ticket-055
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-27

## Goal and scope

Ensure `evaluate_circuit_breaker` in `src/urtlog/evaluation.py` trips on the total
trailing `progress_delta <= 0` streak (`total_zero_progress_streak` >= `max_total_zero_progress`,
default `max(max_zero_progress_repeats + 1, 3)`) even when the failure fingerprint changes
between attempts, and classify host blockers observed in live production (`code2dsl` budget
overflows, unpinned work-start locks, and quarantine branch collisions).

## Acceptance criteria

- [x] AC-01: `tests/test_evaluation.py` verifies classification of the new blockers and circuit-breaker tripping + reset across changing failure fingerprints.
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
