# Ticket 014: Adopt wellmanifest/docs pin for URTLog analysis deliverables (PLF-29707)

- **ID**: ticket-014
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-22

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION for implementing and publishing `PLF-29707`
("Evaluate the D1 advisor on recorded task decisions before any execution use")
documentation deliverables in `uritime/urtlog`.

Pin `.governance/docs.json` to the reviewed `wellmanifest/docs` standard revision
and policy digest so compact v2 analysis reports under `docs/ANALYSIS/` can be
verified with `check.py --prepare` and `--complete`.

## Acceptance criteria

- [x] AC-01: `.governance/docs.json` pins `uritime/urtlog` to the canonical
  `wellmanifest/docs` `source_revision` and `policy_sha256`.
- [x] AC-02: Full pytest suite, `./project/governance-check.sh`, and
  `wellman check` pass cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
