# Ticket 157: Add goal.yaml for governed Python distribution lifecycle

- **ID**: ticket-157
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-12-03

## Goal and scope

Add `goal.yaml` in `uritime/urtlog` declaring `governance.delivery.require_goal_a: true`,
`versioning.files` (`VERSION` and `pyproject.toml:version`), and `strategies.python`
publishing settings so `wellman check` (`wellmanifest/python` `PYTHON-GOAL-001/002`)
and `goal -a` pass cleanly.

SESSION_EXECUTION_AUTHORIZATION: The user requested continuation (`kontynuuj`)
for Python `goal -a` / `goal.yaml` rollout after `wellman#138`. This ticket
authorizes adding `goal.yaml`, running governance/standards checks, and
requesting protected CI / independent Validator publication; it is not trusted
review or merge approval.

## Acceptance criteria

- [x] AC-01: `goal.yaml` tracks `VERSION` and `pyproject.toml:version`, enables
  `governance.delivery.require_goal_a: true`, and configures `strategies.python`.
- [x] AC-02: `wellman check --standard wellmanifest/python --json` emits 0
  `PYTHON-GOAL-*` findings (`goal.yaml` contract satisfied).
- [x] AC-03: `./project/governance-check.sh --base origin/main` passes cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
