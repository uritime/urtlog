# Ticket 063: Classify closed and merged issue targets as policy_conflict

- **ID**: ticket-063
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Classify `issue_closed` and `selected_issue_source_merged` blockers under
`policy_conflict` in `src/urtlog/evaluation.py` (`_FAILURE_RULES`) and add
circuit-breaker coverage in `tests/test_evaluation.py` so closed or already-merged
issue targets escalate to the owner instead of falling back to `unknown`.

## Acceptance criteria

- [x] AC-01: Unit tests in `tests/test_evaluation.py` verify `ISSUE_CLOSED` and `selected_issue_source_merged` classify as `policy_conflict` and trip `evaluate_circuit_breaker` with `escalate_owner`.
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
