# Ticket 075: Split shs_twinpilot into shs_adapter and twinpilot_adapter with facade

- **ID**: ticket-075
- **Owner**: agent:gemini
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Split `src/urtlog/shs_twinpilot.py` (564 lines) into `src/urtlog/shs_adapter.py` (SHS incident and watchdog adapters) and `src/urtlog/twinpilot_adapter.py` (TwinPilot observation adapter), preserving all exports behind a thin `# wellmanifest: facade` at `src/urtlog/shs_twinpilot.py` (`<= 45` lines) with paired tests in `tests/test_shs_twinpilot_split.py`.

## Acceptance criteria

- [x] AC-01: `wellman refactor-check --root . --package src/urtlog` reports zero findings on `shs_twinpilot.py`, `shs_adapter.py`, `twinpilot_adapter.py`, and `tests/test_shs_twinpilot_split.py`.
- [x] AC-02: Full `urtlog` pytest suite passes without regressions.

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
| Estimated effort | 57 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
