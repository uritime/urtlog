# Ticket 059: Keep succeeded failure_class none and classify willman adapter blockers

- **ID**: ticket-059
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-28

## Goal and scope

Ensure `build_operation_evaluation` in `src/urtlog/evaluation.py` sets `failure_class="none"`
and empty `failure_fingerprint` whenever `outcome == "succeeded"` and `failure_class is None`
(even when `reason_code="ok"`), and classify the seven live `willman` production blockers
observed in URTLog into `state_corruption` and `policy_conflict`.

Note: `ticket-059` supersedes closed PR `#56` (`ticket-057`), whose orphaned remote branch was removed to satisfy `GOV-BRANCH-LIFECYCLE-002`.

## Acceptance criteria

- [x] AC-01: `tests/test_evaluation.py` covers `succeeded` with `reason_code="ok"` and all seven `willman` blockers.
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
