# Ticket 248: Wire TRIZ bridge teacher calibration and audit D1 scoring

- **ID**: ticket-248
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-14

## Goal and scope

Close the advisory TRIZ bridge -> conformal D1 -> DeepSeek teacher calibration loop in `uritime/urtlog`:
- `src/urtlog/uribus_triz_bridge.py`: record `deepseek_teacher` / `decision_cascade` calibration samples on `proc://uribus/triz/bridge` (with `auto_record_teacher_sample=False` opt-out) and return `calibration_sample`.
- `src/urtlog/uribus_audit_loop.py`: add opt-in `triz_consult_d1` (`--triz-consult-d1`) and `triz_escalate_llm` (`--triz-escalate-llm`) flags and surface `conformal`/`d1_advice`/`llm_escalation`/`calibration_sample` in `triz_guidance`.
- `tests/test_uribus_triz_bridge.py` & `tests/test_uribus_audit_loop.py`: verify calibration recording, opt-out, explicit outcome, and audit forwarding.

## Acceptance criteria

- [x] AC-01: `proc://uribus/triz/bridge` records `deepseek_teacher` and `decision_cascade` samples in `conformal_calibration_samples` and honors `auto_record_teacher_sample=False`.
- [x] AC-02: `uribus_audit_loop` forwards `triz_consult_d1` / `triz_escalate_llm` and includes optional TRIZ conformal/calibration fields in `triz_guidance`.
- [x] AC-03: Full pytest suite, `./project/governance-check.sh`, and `wellman check` pass cleanly.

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
