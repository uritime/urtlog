# Ticket 015: Record D1 advisor offline replay evaluation on recorded Heyasa and Willman decisions (PLF-29707)

- **ID**: ticket-015
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-22

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION for implementing and publishing `PLF-29707`
("Evaluate the D1 advisor on recorded task decisions before any execution use")
documentation deliverables in `uritime/urtlog`.

Create `docs/README.md` and the `wellmanifest/docs` compact v2 analysis report
`docs/ANALYSIS/D1_ADVISOR_RECORDED_REPLAY_EVAL.md` recording the live 8 GB GPU
(`NVIDIA GeForce RTX 4060`) offline D1 replay metrics over recorded Willman
`projects.sqlite` jobs and Heyasa `daemon_status` submissions, verified via
`check.py --prepare` and `check.py --complete`.

## Acceptance criteria

- [x] AC-01: `docs/README.md` indexes existing docs and links
  `ANALYSIS/D1_ADVISOR_RECORDED_REPLAY_EVAL.md`.
- [x] AC-02: `docs/ANALYSIS/D1_ADVISOR_RECORDED_REPLAY_EVAL.md` satisfies all
  `wellmanifest.docs/document/v2` rules (`check.py --prepare` before writing
  and `check.py --complete` returning `ok: true, ready: true`).
- [x] AC-03: Full pytest suite, `./project/governance-check.sh`, and
  `wellman check` pass cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
