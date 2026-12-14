# Ticket 249: Single-question fast D1 drift triage and teacher calibration in preprocess

- **ID**: ticket-249
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-14

## Goal and scope

Optimize live `d1:3b` drift triage latency and close teacher calibration recording in `proc://uribus/ticket/preprocess`:
- `src/urtlog/uribus_ticket_preprocess.py`: default `advise_drift_with_d1()` to single `drift_action` question (opt-in `include_confidence_tier=True`, derived `fit_score`, fallback timeout 12s), record `deepseek_teacher` calibration samples on escalated calls (with `auto_record_teacher_sample=False` opt-out), and forward `escalate_to_llm` / `auto_record_teacher_sample` in `preprocess_ticket_context()`.
- `tests/test_uribus_conformal_cascade.py`: verify 1-question fast path, derived `fit_score`, and preprocess teacher sample recording + opt-out.

## Acceptance criteria

- [x] AC-01: `advise_drift_with_d1()` sends 1 question (`drift_action`) by default, derives `fit_score`, and honors `include_confidence_tier=True`.
- [x] AC-02: `proc://uribus/ticket/preprocess` records `deepseek_teacher` calibration samples on escalation and respects `auto_record_teacher_sample=False`.
- [x] AC-03: Full pytest suite, `./project/governance-check.sh`, and `wellman check` pass.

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
