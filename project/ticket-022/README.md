# Ticket 022: Release uritime-urtlog 0.4.0 with instrument adapters and bridge kernel

- **ID**: ticket-022
- **Owner**: agent:claude
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-23

## Goal and scope

Bump `uritime-urtlog` to `0.4.0` so Heyasa-family projects can depend on the
`urtlog.instrument` adapters and `urtlog.bridge_kernel` merged in ticket-018
(`uritime/urtlog#19`). Publishing follows the `publish-pypi.yml` workflow from
ticket-020: a `v0.4.0` tag on the merge commit builds, tests and uploads to PyPI.
The tag is pushed only after explicit owner approval, because a PyPI version
cannot be reused.

Out of scope: `src/urtlog/server.py` still reports `serverInfo.version` `0.3.0`
(application workstream); `CHANGELOG.md` is governance-owned.

## Acceptance criteria

- [x] AC-01: `VERSION` and `pyproject.toml` both read `0.4.0`; a wheel built from this tree is `uritime_urtlog-0.4.0` and exposes `urtlog.instrument` and `urtlog.bridge_kernel`.
- [x] AC-02: Full `pytest -q`, `./project/governance-check.sh` and `wellman check` pass.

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
| Estimated effort | 51 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
