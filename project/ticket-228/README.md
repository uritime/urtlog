# Ticket 228: Bump uritime-urtlog version to 0.4.3 for uribus PyPI release

- **ID**: ticket-228
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-13

## Goal and scope

Bump package version in `VERSION` and `pyproject.toml` from `0.4.2` to `0.4.3`
so `uribus` (and downstream `fixplesk[uribus]`) can pin `uritime-urtlog>=0.4.3` on PyPI
instead of a `git+https://` direct URL dependency, carrying the BUS-02 and FixPlesk ingest changes already merged on `main`.

## Acceptance criteria

- [x] AC-01: `VERSION` and `pyproject.toml` are updated cleanly from `0.4.2` to `0.4.3`.
- [x] AC-02: Release, version, resource catalog, and UriBus pytest suites pass cleanly.
- [x] AC-03: `./project/governance-check.sh --base origin/main` passes with 0 errors and 0 warnings.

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
