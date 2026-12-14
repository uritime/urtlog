# Ticket 237: Add conformal set-size calibration and deepseek-1017 escalation cascade to UriBus D1 drift advisor

- **ID**: ticket-237
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-14

## Goal and scope

Add finite-sample split-conformal calibration (`src/urtlog/uribus_conformal_cascade.py`)
and loopback-only fail-open escalation to `deepseek-v4.1-flash-1017` (`max_tokens >= 512`)
inside `advise_drift_with_d1()` (`src/urtlog/uribus_ticket_preprocess.py`) when the Liquid
`d1:3b` prediction set is ambiguous (`set_size != 1`) or contains an abstention label.

## Acceptance criteria

- [x] AC-01: `src/urtlog/uribus_conformal_cascade.py` implements `split_conformal_quantile`, `build_conformal_set`, and `escalate_drift_to_deepseek` with loopback-only validation, `max_tokens >= 512`, secret-free guards, and `advisory_only=True`, `grants_authority=False`.
- [x] AC-02: `advise_drift_with_d1()` preserves full backward compatibility while attaching `conformal` metadata and optional narrowed `llm_escalation`.
- [x] AC-03: Full `uritime/urtlog` pytest suite and `governance_check.py --actor ci` pass with 0 errors.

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
