# Ticket 103: Publish nvidia host load zombie audit and Heyasa scheduled task latency analysis

- **ID**: ticket-103
- **Owner**: agent:gemini
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-11-30

## Goal and scope

Publish governed `wellmanifest/docs` v2 analysis `docs/ANALYSIS/NVIDIA_HOST_LOAD_AND_SCHEDULED_TASK_LATENCY.md`
(and index entry in `docs/README.md`) measuring Heyasa's two-layer scheduled-task latency
(URTLog/Mesh sub-second layer vs `heyasa.service` dispatcher), `nvidia` host blockers
(including safe `docker stop` of 22 orphaned `ticket-988` lab containers), and `<defunct>` zombie / crash-looping services.

## Acceptance criteria

- [x] AC-01: `docs/ANALYSIS/NVIDIA_HOST_LOAD_AND_SCHEDULED_TASK_LATENCY.md` passes `wellmanifest/docs` `check.py --prepare` and `--complete` (indexed in `docs/README.md`).
- [x] AC-02: Before/after `nvidia` host metrics (`loadavg`, `PSI cpu`, `daemon_ticks.jsonl`) and zombie breakdown match verified session measurements.
- [x] AC-03: `./project/governance-check.sh` (`GOV-PASS`), `wellman check`, and `uritime/urtlog` `pytest` suite pass.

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
