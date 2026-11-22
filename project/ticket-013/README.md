# Ticket 013: Add registry-import CLI command for POA, catalog, and MCP registries (PLF-29701)

- **ID**: ticket-013
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-11-22

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION for implementing and publishing `PLF-29701`
("Populate the unified registry with all available URI processes").

Add the `urtlog registry-import` CLI subcommand in `src/urtlog/cli.py`, wiring
`poa_refresh.refresh_poa_registry` (verified `/v1/poa/catalog` snapshot plus
loopback `/v1/poa/registry` sources with stale/TTL expiry), local
`PolyglotUriCatalog` files (`--paxlet-registry`, `--dockuri-registry`,
`--taskand-catalog`), and `wellmanifest.mcp/registry/v1` JSON manifests
(`--mcp-registry`) into `UnifiedRegistry`. Support `--dry-run` without creating
state files and `--strict` fail-closed error exit status.

## Acceptance criteria

- [x] AC-01: `urtlog registry-import` imports loopback POA registries and
  verifies the `/v1/poa/catalog` snapshot via `refresh_poa_registry`, making
  published URIs and their effects/metadata queryable via `registry-search`
  subject to ACL clearance filtering.
- [x] AC-02: `urtlog registry-import` imports `--paxlet-registry`,
  `--dockuri-registry`, `--taskand-catalog`, and `--mcp-registry` sources into
  `UnifiedRegistry` cleanly without altering `poa_current`.
- [x] AC-03: `--dry-run` performs full fetch/parse validation without creating
  or mutating SQLite state files, while invalid URLs, malformed manifests, or
  `--strict` source failures return a non-zero exit code.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
