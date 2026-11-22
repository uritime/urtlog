# Ticket 016: Record live D1 shadow production metrics and PLF-011 Jetson read-only URI probe (PLF-29702)

- **ID**: ticket-016
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-22

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION for implementing and publishing the `PLF-29702`
("Use the D1 decision advisor when choosing the next operation for a ticket") and
`PLF-011` (`oqllm/jetson-orin-img` read-only URI decision probe) documentation
deliverables in `uritime/urtlog`.

Update `docs/README.md` and create the `wellmanifest/docs` compact v2 analysis
report `docs/ANALYSIS/D1_SHADOW_PRODUCTION_AND_JETSON_READONLY_EVAL.md` recording
live `heyasa` D1 shadow telemetry (abstention rate, verified menu widening to
`6/6`, bounded `latency_ms` after `heyasa/heyasa#1019`) and the 3-scenario
`PLF-011` Jetson publication-block read-only probe over `:11437`, verified via
`check.py --prepare` and `check.py --complete`.

## Acceptance criteria

- [x] AC-01: `docs/README.md` indexes `ANALYSIS/D1_SHADOW_PRODUCTION_AND_JETSON_READONLY_EVAL.md`.
- [x] AC-02: `docs/ANALYSIS/D1_SHADOW_PRODUCTION_AND_JETSON_READONLY_EVAL.md` satisfies all `wellmanifest.docs/document/v2` rules (`check.py --prepare` before writing and `check.py --complete` returning `ok: true, ready: true`).
- [x] AC-03: Full pytest suite, `./project/governance-check.sh`, and `wellman check` pass cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 48/100 |
| Complexity | M |
| Estimated effort | 47 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
