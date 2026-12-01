# Ticket 138: Support score and noul question types in proc uribus decision d1

- **ID**: ticket-138
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-01

## Goal and scope

Extend `UrtDecisionAdvisor.decide_choice_questions` (`proc://uribus/decision/d1`)
to accept typed `choice`, `score` (`2..10` options), and `noul` (`["true", "false"]`
or default) questions alongside bounded list-of-strings `options`, enabling Willmux
`SystemOneDecisionRouter` 3-question D1 calls through UriBus without fail-open fallback.

## Acceptance criteria

- [x] AC-01: `proc://uribus/decision/d1` validates and forwards `choice`, `score`, and `noul` questions with dict or bounded list options while preserving fail-closed probability checks and `advisory_only=True`.
- [x] AC-02: Invalid question types, >10 score options, invalid `noul` options, and duplicate option keys are rejected.
- [x] AC-03: `tests/test_uribus_task_bridge.py` (`<= 500` lines), `tests/test_tellmesh_decisions.py`, `./project/governance-check.sh --base origin/main`, and `wellman check` pass.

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
