# Ticket 160: Fix twine dist glob in goal.yaml

- **ID**: ticket-160
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-12-03

## Goal and scope

Fix `strategies.python.publish` in `goal.yaml` to use the single normalized
`dist/uritime_urtlog-{version}*` pattern so `twine upload` does not fail on an
unmatched `dist/uritime-urtlog-{version}*` glob when publishing via `goal -a`.

SESSION_EXECUTION_AUTHORIZATION: Continues the user's confirmed `goal -a`
publication workflow (`tak`) for `uritime-urtlog==0.4.2`. This ticket authorizes
the fix, verification, and requesting protected CI / Validator publication.

## Acceptance criteria

- [x] AC-01: `goal.yaml` `strategies.python.publish` uses `dist/uritime_urtlog-{version}*`.
- [x] AC-02: `wellman check --standard wellmanifest/python` emits 0 `PYTHON-GOAL-*` findings.
- [x] AC-03: `./project/governance-check.sh --base origin/main` passes cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
