# Ticket 040: Support local POA registry JSON manifest files and env source config in poa_refresh

- **ID**: ticket-040
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-24

## Goal and scope

Extend `urtlog.poa_refresh` (`src/urtlog/poa_refresh.py`) to ingest bounded,
symlink-safe local `/v1/poa/registry` JSON manifest files (`--source-file`,
`PoaRefreshConfig.source_files`, `URTLOG_POA_SOURCE_FILES`) and env-configured
loopback URLs (`URTLOG_POA_SOURCE_URLS`), reusing the existing TTL and diff-based
expiry boundary (`registry_entries` discovery only, never writing to `poa_current`).

## Acceptance criteria

- [ ] AC-01: `read_poa_file_json` and `sync_poa_file` fail closed on symlinks, non-regular files, and >1 MiB inputs while syncing valid operations and linked URNs.
- [ ] AC-02: CLI `--source-file` plus `URTLOG_POA_SOURCE_FILES` / `URTLOG_POA_SOURCE_URLS` integrate with `refresh_poa_registry`, `--dry-run`, and diff-based expiry.
- [ ] AC-03: Native URTLog test suite, `./project/governance-check.sh`, and `wellman check` pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 52/100 |
| Complexity | M |
| Estimated effort | 51 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
