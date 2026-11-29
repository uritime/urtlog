# Ticket 074: Classify reserved-work ownership and snapshot-changed plan blockers as state_corruption

- **ID**: ticket-074
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Classify `project has reserved work or unresolved ownership` and
`project_plan_snapshot_changed` blockers under `state_corruption` in
`src/urtlog/evaluation.py` (`_FAILURE_RULES`) and add circuit-breaker unit
coverage in `tests/test_evaluation.py` so `willman` routes them to
`run_deterministic_repair` instead of falling back to `unknown`.

## Acceptance criteria

- [x] AC-01: `tests/test_evaluation.py` verifies both live blocker strings classify as `state_corruption`, set `next_action == "run_deterministic_repair"`, and trip `evaluate_circuit_breaker` immediately.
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
