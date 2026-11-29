# Ticket 083: Add uritime-urtlog CLI script alias in pyproject.toml

- **ID**: ticket-083
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-29

## Goal and scope

Add the `uritime-urtlog = "urtlog.cli:main"` console script entry point alongside `urtlog`, `urtlog-mcp`, and `urtlog-api` in `pyproject.toml` so both `urtlog` and `uritime-urtlog` resolve cleanly after installation.

## Acceptance criteria

- [x] AC-01: `[project.scripts]` in `pyproject.toml` defines `uritime-urtlog = "urtlog.cli:main"` without altering package runtime semantics.
- [x] AC-02: `PYTHONPATH=src pytest -q`, `./project/governance-check.sh --actor agent`, and `wellman check` pass with 0 errors.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 44/100 |
| Complexity | M |
| Estimated effort | 48 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
