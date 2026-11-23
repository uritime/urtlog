# Ticket 023: Fetch full history in PyPI publish workflow so the governance pytest gate resolves its base

- **ID**: ticket-023
- **Owner**: agent:claude
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-23

## Goal and scope

The first `v0.4.0` tag run of `publish-pypi.yml` (GitHub Actions run `45226979479`)
failed in `build-and-verify` before anything was uploaded: `pytest -q` loads the
repository governance gate, which raised `GOV-PACKAGING-003: cannot resolve Git base`
because `actions/checkout` made a shallow tag checkout without `origin/main`.
Fetch full history so the gate resolves `merge-base HEAD origin/main`.

A tag run uses the workflow from the tagged commit, so `v0.4.0` is published after this
merges via `workflow_dispatch` (`publish=true`) on `main`; only workflow and ticket files
differ from the tagged release commit, so the built package is unchanged.

## Acceptance criteria

- [x] AC-01: `build-and-verify` checks out with `fetch-depth: 0`; the YAML parses and the gate finds `origin/main`.
- [ ] AC-02: A `workflow_dispatch` run on `main` passes `build-and-verify` (verified after merge).
- [x] AC-03: `./project/governance-check.sh` and `wellman check` pass.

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
| Estimated effort | 44 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
