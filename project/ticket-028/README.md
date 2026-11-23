# Ticket 028: Report the installed package version in MCP serverInfo instead of a hardcoded 0.3.0

- **ID**: ticket-028
- **Owner**: agent:claude
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-23

## Goal and scope

The MCP `initialize` response hardcoded `serverInfo.version` `0.3.0`, so after the `0.4.0`
release (ticket-022) clients saw a stale version. `package_version()` now reads the
source-tree `VERSION` (checkout runs via `PYTHONPATH=src`) and falls back to the installed
`uritime-urtlog` metadata, then `0.0.0+unknown`.

## Acceptance criteria

- [x] AC-01: MCP `initialize` reports `serverInfo.version` equal to `VERSION` (`0.4.0`).
- [x] AC-02: Without a source-tree `VERSION`, the installed package metadata version is used.
- [x] AC-03: Full `pytest -q` (`92 passed`), `./project/governance-check.sh` and `wellman check` pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 56/100 |
| Complexity | M |
| Estimated effort | 59 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
